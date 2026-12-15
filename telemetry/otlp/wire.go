// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp

import (
	"math"
	"unicode/utf8"
)

// Protobuf wire types.
const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

// writer appends protobuf wire data to a byte slice.
//
// Messages are written in one pass. A nested message starts with a one byte
// placeholder for its length, which end replaces once the size is known. A
// length below 128 (every attribute, every data point, most log records) is
// patched in place. A longer message shifts its body up by the extra length
// bytes, so the output always carries the shortest varint, as a canonical
// protobuf encoder writes it. The shift is one memmove per long message, so a
// byte moves at most once for each long message around it (three, in a
// request), and no scratch buffer is needed. A fixed-width padded length
// would avoid the move but is not canonical.
//
// The primitives below are marked noinline on purpose: with the appends
// inlined into every caller the encoder is 47 KB of code on 32-bit ARM, and
// 12 KB without. A call per field is cheap next to the append.
type writer struct {
	b []byte
}

// mark is the offset of the first byte after a length placeholder.
type mark int

//go:noinline
func (w *writer) varint(v uint64) {
	for v >= 0x80 {
		w.b = append(w.b, byte(v)|0x80)
		v >>= 7
	}
	w.b = append(w.b, byte(v))
}

//go:noinline
func (w *writer) tag(field int, wt int) {
	w.varint(uint64(field)<<3 | uint64(wt))
}

// begin starts a length-delimited sub-message in field.
//
//go:noinline
func (w *writer) begin(field int) mark {
	w.tag(field, wireBytes)
	w.b = append(w.b, 0)
	return mark(len(w.b))
}

// end writes the length of the sub-message started at m.
func (w *writer) end(m mark) {
	n := len(w.b) - int(m)
	if n < 0x80 {
		w.b[m-1] = byte(n)
		return
	}
	extra := varintLen(uint64(n)) - 1
	for range extra {
		w.b = append(w.b, 0)
	}
	copy(w.b[int(m)+extra:], w.b[m:int(m)+n])
	// Overwrite the placeholder and the room made for the rest of the length.
	v := uint64(n)
	i := int(m) - 1
	for v >= 0x80 {
		w.b[i] = byte(v) | 0x80
		v >>= 7
		i++
	}
	w.b[i] = byte(v)
}

func varintLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

// str writes a string field, replacing invalid UTF-8 with U+FFFD (the
// protobuf string type must hold UTF-8 and receivers reject a message that
// does not). An empty string is omitted.
func (w *writer) str(field int, s string) {
	if s == "" {
		return
	}
	w.strAlways(field, s)
}

// strAlways is str for a oneof member or a repeated element, which is
// written even when empty.
func (w *writer) strAlways(field int, s string) {
	w.tag(field, wireBytes)
	if utf8.ValidString(s) {
		w.varint(uint64(len(s)))
		w.b = append(w.b, s...)
		return
	}
	// The length changes with the replacement, so write the text first.
	// The placeholder is one byte; ensure it grows like a sub-message.
	w.b = append(w.b, 0)
	m := mark(len(w.b))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			w.b = utf8.AppendRune(w.b, utf8.RuneError)
		} else {
			w.b = append(w.b, s[i:i+size]...)
		}
		i += size
	}
	w.end(m)
}

// bytes writes a bytes field. An empty value is omitted.
func (w *writer) bytes(field int, p []byte) {
	if len(p) == 0 {
		return
	}
	w.bytesAlways(field, p)
}

//go:noinline
func (w *writer) bytesAlways(field int, p []byte) {
	w.tag(field, wireBytes)
	w.varint(uint64(len(p)))
	w.b = append(w.b, p...)
}

// uvarint writes a varint field, omitted when zero.
func (w *writer) uvarint(field int, v uint64) {
	if v == 0 {
		return
	}
	w.uvarintAlways(field, v)
}

func (w *writer) uvarintAlways(field int, v uint64) {
	w.tag(field, wireVarint)
	w.varint(v)
}

// fixed64 writes a fixed64 field, omitted when zero.
func (w *writer) fixed64(field int, v uint64) {
	if v == 0 {
		return
	}
	w.fixed64Always(field, v)
}

func (w *writer) fixed64Always(field int, v uint64) {
	w.tag(field, wireFixed64)
	w.raw64(v)
}

//go:noinline
func (w *writer) fixed32(field int, v uint32) {
	if v == 0 {
		return
	}
	w.tag(field, wireFixed32)
	w.b = append(w.b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

//go:noinline
func (w *writer) raw64(v uint64) {
	w.b = append(w.b,
		byte(v), byte(v>>8), byte(v>>16), byte(v>>24),
		byte(v>>32), byte(v>>40), byte(v>>48), byte(v>>56))
}

func (w *writer) double(field int, f float64) {
	w.fixed64Always(field, math.Float64bits(f))
}
