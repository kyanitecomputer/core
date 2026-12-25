// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"time"

	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/tcp/rto"
)

// peerWait is how long a connection sends the same data again without progress
// before it ends, RFC 9293 section 3.8.3.
const peerWait = 100 * time.Second

// resender is the retransmission timer of a TCP connection. Without one, lneto
// sends lost data again only after three duplicate acknowledgments, which do not
// come at the end of a response. It adds to lneto's timer what that leaves out:
//
//   - The handshake gives the first measurement of the round trip.
//   - The timeout, which doubles each time, goes back to normal as soon as the
//     peer acknowledges something new, as in Linux.
//   - A SYN that is repeated because the SYN-ACK got lost is answered.
//   - The attempts end after peerWait, so that a peer that is gone does not
//     hold a socket.
type resender struct {
	rto.Timer
	nanotime func() int64

	// una is the oldest byte in flight, and since when it is that or the peer
	// last said that it has no room. Zero if nothing is in flight.
	una   tcp.Value
	since int64

	// next is the end of what was sent, and timed the acknowledgment that ends
	// the measurement that started at timedAt, zero if there is none.
	next, timed tcp.Value
	timedAt     int64
}

func newResender() tcp.Policy {
	start := time.Now()
	r := &resender{nanotime: func() int64 { return int64(time.Since(start)) + 1 }}
	_ = r.Timer.Configure(r.nanotime) // It fails only without a clock.
	return r
}

// Reset implements [tcp.Policy].
func (r *resender) Reset() {
	r.Timer.Reset()
	*r = resender{Timer: r.Timer, nanotime: r.nanotime}
}

// PreRx implements [tcp.Policy].
func (r *resender) PreRx(h *tcp.Handler, incoming tcp.Frame) bool {
	if _, flags := incoming.OffsetAndFlags(); h.State() == tcp.StateSynRcvd && flags.HasAny(tcp.FlagSYN) {
		h.RequeueControl()
		return false // lneto would answer with a RST.
	}
	return r.Timer.PreRx(h, incoming)
}

// PostRx implements [tcp.Policy].
func (r *resender) PostRx(h *tcp.Handler, prevState tcp.State, accepted tcp.Frame) {
	ack := h.ControlBlock().SendUNA()
	switch {
	case r.timedAt != 0 && !ack.LessThan(r.timed):
		r.ObserveRTT(time.Duration(r.nanotime() - r.timedAt))
		r.timedAt = 0
	case r.since != 0 && r.una.LessThan(ack):
		// Progress, but of data sent twice, which measures nothing.
		r.ObserveRTT(r.SmoothedRTT())
	}
	r.Timer.PostRx(h, prevState, accepted) // Restarts the timer with that.
	if r.since != 0 && accepted.WindowSize() == 0 {
		r.since = r.nanotime()
	}
}

// PreTx implements [tcp.Policy]. It is called for every connection each time the
// stack looks for something to send, so it does not read the clock if nothing is
// in flight.
func (r *resender) PreTx(h *tcp.Handler, outgoing tcp.Frame) (limit tcp.Size, from tcp.Value, retransmit bool) {
	if !r.Running() {
		r.since = 0
		return tcp.TransmitUnlimited, 0, false
	}
	now, una := r.nanotime(), h.ControlBlock().SendUNA()
	if r.since == 0 || una != r.una {
		r.una, r.since = una, now
	}
	if now-r.since > int64(peerWait) {
		h.Abort()
		return tcp.TransmitUnlimited, 0, false
	}
	return r.Timer.PreTx(h, outgoing)
}

// PostTx implements [tcp.Policy].
func (r *resender) PostTx(h *tcp.Handler, outgoing tcp.Frame) {
	r.Timer.PostTx(h, outgoing)
	s := outgoing.Segment(len(outgoing.Payload()))
	if s.LEN() == 0 {
		return
	}
	end := tcp.Add(s.SEQ, s.LEN())
	if r.next != 0 && !r.next.LessThan(end) {
		r.timedAt = 0 // Sent again: the answer may be to either, RFC 6298 section 3.
		return
	}
	r.next = end
	if r.timedAt == 0 {
		r.timed, r.timedAt = end, r.nanotime()
	}
}
