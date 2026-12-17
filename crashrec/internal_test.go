// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package crashrec

import (
	"encoding/binary"
	"errors"
	"testing"
)

// The tests build the states a reset can leave in the middle of [Writer.Write],
// which stores the payload, then the header fields and its checksum, and sets
// the magic only after the first write.

func written(t *testing.T, text string) []byte {
	t.Helper()
	mem := make([]byte, 1024)
	s, _, err := Open(mem, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Writer().Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	return mem
}

func setLength(mem []byte, n uint32) {
	binary.LittleEndian.PutUint32(mem[recOff+8:], n)
}

func TestTornWrite(t *testing.T) {
	tests := []struct {
		name     string
		tear     func(mem []byte)
		wantText string // the record that is still valid
		wantErr  bool
	}{
		{
			name: "payload stored, header not yet updated",
			tear: func(mem []byte) { copy(mem[recOff+hdrSize+3:], "def") },
			// the header still describes the three bytes it knew
			wantText: "abc",
		},
		{
			name: "length updated, checksums not",
			tear: func(mem []byte) {
				copy(mem[recOff+hdrSize+3:], "def")
				setLength(mem, 6)
			},
			wantErr: true,
		},
		{
			name: "length and payload checksum updated, header checksum not",
			tear: func(mem []byte) {
				copy(mem[recOff+hdrSize+3:], "def")
				setLength(mem, 6)
				binary.LittleEndian.PutUint32(mem[recOff+24:], crc([]byte("abcdef")))
			},
			wantErr: true,
		},
		{
			name: "first write: fields stored, magic not yet set",
			tear: func(mem []byte) { clearMagic(mem) },
		},
		{
			name: "length beyond the region with a valid header checksum",
			tear: func(mem []byte) {
				setLength(mem, 1<<30)
				sealHeader(mem)
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mem := written(t, "abc")
			tt.tear(mem)
			prev, err := Load(mem)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case tt.wantErr:
				if !errors.Is(prev.Err, ErrCorrupt) || prev.Record != nil {
					t.Errorf("prev = %+v, want ErrCorrupt and no record", prev)
				}
			case tt.wantText != "":
				if prev.Err != nil || prev.Record == nil || prev.Record.Text != tt.wantText {
					t.Errorf("prev = %+v, want the record %q", prev, tt.wantText)
				}
			default:
				if prev.Err != nil || prev.Record != nil {
					t.Errorf("prev = %+v, want nothing", prev)
				}
			}
		})
	}
}

func TestSalvageIsBoundedByTheRegion(t *testing.T) {
	mem := written(t, "abc")
	setLength(mem, 1<<30)
	prev, err := Load(mem)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(prev.Salvaged), capacity(len(mem)); got != want {
		t.Errorf("salvaged %d bytes, want %d", got, want)
	}
}
