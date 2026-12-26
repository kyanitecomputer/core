// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"errors"
	"io"
	"time"

	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/tcp/rto"
)

// peerWait is how long a connection sends the same data again without progress
// before it ends, RFC 9293 section 3.8.3. The pauses double, so the last attempt
// comes at about half of it, and an outage of up to that long is survived.
const peerWait = 180 * time.Second

// synACKWait is when a SYN-ACK is sent again for the first time. The pauses
// double, until the pool ends the handshake after tcpEstablishedWait.
const synACKWait = time.Second

// resender is the retransmission timer of a TCP connection. Without one, lneto
// sends lost data again only after three duplicate acknowledgments, which do not
// come at the end of a response. It adds to lneto's timer what that leaves out:
//
//   - The handshake gives the first measurement of the round trip.
//   - The timeout, which doubles each time, goes back to normal as soon as the
//     peer acknowledges something new, as in Linux.
//   - A SYN that is repeated because the SYN-ACK got lost is answered. The SYN-ACK
//     is also sent again by itself, for a client that waits for the server to
//     speak first and whose last ACK of the handshake got lost.
//   - When a peer has room again, the data goes on at once, and not when the timer
//     next expires. Its answers to probes are not duplicate acknowledgments.
//   - The attempts end after peerWait, so that a peer that is gone does not
//     hold a socket.
//   - It tells the pool since when a connection that the application closed waits
//     for its peer, and ends it when the pool needs the socket.
type resender struct {
	rto.Timer
	nanotime func() int64
	socket   *socket
	// closedAt is when the application closed the connection, and waitUNA what the
	// peer had acknowledged at the time in socket.waiting.
	closedAt int64
	waitUNA  tcp.Value

	// una is the oldest byte in flight, and since when it is that or the peer
	// last said that it has no room. Zero if nothing is in flight.
	una   tcp.Value
	since int64
	// acked is the highest acknowledgment since then.
	acked tcp.Value

	// next is the end of what was sent, if anything was, and timed the
	// acknowledgment that ends the measurement that started at timedAt, zero if
	// there is none.
	next, timed tcp.Value
	sent        bool
	timedAt     int64

	// full is set while the peer has no room, and reopened from then on until
	// the oldest byte was sent again.
	full, reopened bool

	// synACKAt is when to send the SYN-ACK again, and synACKPause the time to the
	// one after it.
	synACKAt    int64
	synACKPause time.Duration
}

func newResender(nanotime func() int64, s *socket) tcp.Policy {
	r := &resender{nanotime: nanotime, socket: s}
	_ = r.Timer.Configure(r.nanotime) // It fails only without a clock.
	return r
}

// Reset implements [tcp.Policy].
func (r *resender) Reset() {
	r.Timer.Reset()
	*r = resender{Timer: r.Timer, nanotime: r.nanotime, socket: r.socket}
}

// PreRx implements [tcp.Policy].
func (r *resender) PreRx(h *tcp.Handler, incoming tcp.Frame) bool {
	_, flags := incoming.OffsetAndFlags()
	if h.State() == tcp.StateSynRcvd && flags.HasAny(tcp.FlagSYN) {
		h.RequeueControl()
		return false // lneto would answer with a RST.
	}
	tcb := h.ControlBlock()
	if r.full && r.since != 0 && incoming.WindowSize() == 0 && flags == tcp.FlagACK && len(incoming.Payload()) == 0 &&
		incoming.Ack() == tcb.SendUNA() && incoming.Seq() == tcb.RecvNext() {
		r.since = r.nanotime()
		return false // It says nothing new, and three of them would have lneto resend.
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
	case r.since != 0 && r.acked.LessThan(ack):
		// Progress, but of data sent twice, which measures nothing.
		r.ObserveRTT(r.SmoothedRTT())
	}
	if r.acked.LessThan(ack) {
		r.acked = ack
	}
	r.Timer.PostRx(h, prevState, accepted) // Restarts the timer with that.
	full := accepted.WindowSize() == 0
	r.reopened = r.Running() && !full && (r.full || r.reopened)
	r.full = full
	if r.since != 0 && full {
		r.since = r.nanotime()
	}
	r.wait(h)
}

// PreTx implements [tcp.Policy]. It is called for every connection each time the
// stack looks for something to send, so it does not read the clock if nothing is
// in flight.
func (r *resender) PreTx(h *tcp.Handler, outgoing tcp.Frame) (limit tcp.Size, from tcp.Value, retransmit bool) {
	if h.State() == tcp.StateSynRcvd {
		r.resendSYNACK(h)
	}
	if r.wait(h); r.socket.waiting.Load() < 0 && closed(h) && r.end(h) {
		return 0, 0, false
	}
	if !r.Running() {
		r.since = 0
		return tcp.TransmitUnlimited, 0, false
	}
	now, una := r.nanotime(), h.ControlBlock().SendUNA()
	if r.since == 0 || una != r.una {
		r.una, r.since, r.acked = una, now, una
	}
	if now-r.since > int64(peerWait) {
		h.Abort()
		return tcp.TransmitUnlimited, 0, false
	}
	if r.reopened {
		return tcp.TransmitUnlimited, una, true
	}
	return r.Timer.PreTx(h, outgoing)
}

// wait keeps the time in socket.waiting once the application closed the
// connection.
func (r *resender) wait(h *tcp.Handler) {
	una, at := h.ControlBlock().SendUNA(), r.socket.waiting.Load()
	if at < 0 || at > 0 && una == r.waitUNA || !closed(h) {
		return
	}
	now := r.nanotime()
	if at == 0 {
		r.closedAt = now
	}
	r.waitUNA = una
	now = min(now, r.closedAt+int64(lingerWait-closingWait))
	if h.State() == tcp.StateFinWait2 {
		now -= int64(closingWait) // It has everything.
	}
	r.socket.waiting.CompareAndSwap(at, max(now, 1))
}

// end ends the connection, as the pool needs the socket, and reports whether it
// could. A peer that has everything gets no RST, as that could make it drop what
// its application did not read yet.
func (r *resender) end(h *tcp.Handler) bool {
	tcb := h.ControlBlock()
	switch {
	case h.State() == tcp.StateFinWait2:
		h.Abort()
		return true
	case h.State().TxDataOpen() && h.BufferedUnsent() == 0:
		return false // The FIN goes out now.
	}
	seq := tcb.SendNext()
	if r.full {
		seq = tcb.SendUNA() // The peer did not take the byte of the probe.
	}
	tcb.QueueRST(seq)
	return true
}

// errClosing is what lneto returns for a connection that was closed before.
var errClosing = func() error {
	var h tcp.Handler
	buf := make([]byte, 1024)
	if err := errors.Join(h.SetBuffers(buf[:512], buf[512:], 1), h.OpenListen(1, 0), h.Close()); err != nil {
		panic(err)
	}
	return h.Close()
}()

// closed reports whether the application closed the connection for both
// directions. What was written before may still wait for the peer.
func closed(h *tcp.Handler) bool {
	if !h.State().IsSynchronized() {
		return false // The handshake.
	}
	if _, _, err := h.BufferedData(); !errors.Is(err, io.EOF) {
		return false
	}
	if !h.State().TxDataOpen() {
		return true
	}
	_, err := h.Write(nil)
	return errors.Is(err, errClosing)
}

func (r *resender) resendSYNACK(h *tcp.Handler) {
	now := r.nanotime()
	switch {
	case r.synACKAt == 0:
		r.synACKPause = synACKWait
	case now < r.synACKAt:
		return
	default:
		h.RequeueControl()
		r.synACKPause *= 2
	}
	r.synACKAt = now + int64(r.synACKPause)
}

// PostTx implements [tcp.Policy].
func (r *resender) PostTx(h *tcp.Handler, outgoing tcp.Frame) {
	r.Timer.PostTx(h, outgoing)
	s := outgoing.Segment(len(outgoing.Payload()))
	if s.LEN() == 0 {
		return
	}
	if s.SEQ.LessThanEq(r.una) {
		r.reopened = false
	}
	end := tcp.Add(s.SEQ, s.LEN())
	if r.sent && !r.next.LessThan(end) {
		r.timedAt = 0 // Sent again: the answer may be to either, RFC 6298 section 3.
		return
	}
	r.next, r.sent = end, true
	if r.timedAt == 0 {
		r.timed, r.timedAt = end, r.nanotime()
	}
}
