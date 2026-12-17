// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package crashrec_test

import (
	"bytes"
	"testing"

	"src.kyanite.computer/core/crashrec"
)

// FuzzLoad feeds arbitrary memory to the reader: it must never panic, and a
// record it accepts must not survive any single damaged byte.
func FuzzLoad(f *testing.F) {
	mem := make([]byte, 1024)
	s, _, _ := crashrec.Open(mem, crashrec.Config{})
	_, _ = s.Writer().Write([]byte("fatal error: all goroutines are asleep - deadlock!\n"))
	f.Add(mem)
	f.Add(make([]byte, crashrec.MinSize))
	f.Add(bytes.Repeat([]byte{0xff}, 600))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < crashrec.MinSize || len(data) > 8192 {
			return
		}
		prev, err := crashrec.Load(data)
		if err != nil {
			t.Fatal(err)
		}
		if prev.Record != nil && prev.Err != nil {
			t.Fatal("a record and an error")
		}
		if prev.Record != nil {
			end := 64 + 48 + len(prev.Record.Text)
			for i := 64; i < end; i++ {
				damaged := bytes.Clone(data)
				damaged[i] ^= 0x10
				if p, _ := crashrec.Load(damaged); p.Record != nil {
					t.Fatalf("byte %d damaged, the record was still accepted", i)
				}
			}
		}
		if _, _, err := crashrec.Open(bytes.Clone(data), crashrec.Config{}); err != nil {
			t.Fatal(err)
		}
	})
}

// FuzzWriter splits fuzzed text into writes of fuzzed sizes: the record must
// read back as the text, cut where the region ends.
func FuzzWriter(f *testing.F) {
	f.Add([]byte("panic: boom\ngoroutine 1 [running]:\n"), []byte{3, 7, 200})
	f.Add(bytes.Repeat([]byte("x"), 300), []byte{255, 1})
	f.Add([]byte{}, []byte{})

	f.Fuzz(func(t *testing.T, text, cuts []byte) {
		mem := make([]byte, crashrec.MinSize+100)
		s, _, err := crashrec.Open(mem, crashrec.Config{})
		if err != nil {
			t.Fatal(err)
		}
		w := s.Writer()
		rest := text
		for i := 0; len(rest) > 0; i++ {
			n := len(rest)
			if len(cuts) > 0 {
				n = min(n, int(cuts[i%len(cuts)])+1)
			}
			if got, err := w.Write(rest[:n]); got != n || err != nil {
				t.Fatalf("Write = %d, %v, want %d", got, err, n)
			}
			rest = rest[n:]
		}

		prev, err := crashrec.Load(mem)
		if err != nil {
			t.Fatal(err)
		}
		const room = 164
		want := text[:min(len(text), room)]
		switch {
		case len(text) == 0:
			if prev.Record != nil || prev.Err != nil {
				t.Fatalf("prev = %+v for no output", prev)
			}
		case prev.Record == nil || prev.Err != nil:
			t.Fatalf("prev = %+v, want the record", prev)
		case prev.Record.Text != string(want) || prev.Record.Truncated != (len(text) > room):
			t.Fatalf("record %q truncated=%v, want %q", prev.Record.Text, prev.Record.Truncated, want)
		}
	})
}
