// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package crashrec

import "hash/crc32"

// Writer appends the crash output of this boot to the record. It is written
// for the dying runtime: it neither allocates, locks nor blocks, and each Write
// leaves a record that is valid up to that call, so output that stops halfway
// still reads back as far as it went.
//
// Calls must not overlap. The runtime prints its crash output from one
// goroutine at a time, but anything else sharing the Writer has to be
// serialised by its owner: overlapping calls damage the record, they never
// corrupt anything outside it.
type Writer struct {
	s       *Store
	written bool
	length  int
	sum     uint32
	flags   uint16
	uptime  int64 // from the first write
	dropped int
	one     [1]byte // for WriteByte: checksumming makes its argument escape
}

// Write appends p, up to the space that is left, and reports all of it as
// written: the runtime must not stop printing because the record is full. What
// does not fit is counted by [Writer.Dropped] and flagged in the record.
func (w *Writer) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 {
		return 0, nil
	}
	mem := w.s.mem
	room := capacity(len(mem)) - w.length
	if len(p) > room {
		w.dropped += len(p) - room
		w.flags |= flagTruncated
		p = p[:room]
	}

	start := recOff + hdrSize + w.length
	copy(mem[start:], p)
	w.length += len(p)
	w.sum = crc32.Update(w.sum, castagnoli, p)

	if !w.written {
		w.uptime = int64(w.s.uptime())
	}
	h := header{
		length:  uint32(w.length),
		boot:    w.s.boot,
		uptime:  w.uptime,
		payload: w.sum,
		reset:   w.s.reset.Raw,
		reason:  w.s.reset.Reason,
		flags:   w.flags,
	}
	h.put(mem)
	if !w.written {
		setMagic(mem)
		w.written = true
	}
	return n, nil
}

// WriteByte appends one byte, for a runtime hook that hands over its output a
// byte at a time. Prefer [Writer.Write] with a line, each call updates the
// record.
func (w *Writer) WriteByte(c byte) error {
	w.one[0] = c
	_, err := w.Write(w.one[:])
	return err
}

// Dropped returns how many bytes did not fit.
func (w *Writer) Dropped() int { return w.dropped }

// Len returns how many bytes the record holds.
func (w *Writer) Len() int { return w.length }
