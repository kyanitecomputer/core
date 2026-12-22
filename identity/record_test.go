// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sample() *acct {
	return &acct{
		hash: "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5",
		Name: "Ops Team: night/shift", Role: Operator, Enabled: true, MustChange: true, Gen: 0xdeadbeef01,
		Created: time.Unix(1_700_000_000, 0), PasswordChanged: time.Unix(1_700_000_100, 0),
		Keys: []SSHKey{
			{Type: "ssh-ed25519", Blob: []byte{1, 2, 3}, Comment: "laptop", Added: time.Unix(1_700_000_200, 0)},
			{Type: "ecdsa-sha2-nistp256", Blob: bytes.Repeat([]byte{9}, 104)},
		},
	}
}

func TestRecordRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		edit func(*acct)
	}{
		{"all fields", func(*acct) {}},
		{"disabled administrator without keys", func(a *acct) {
			a.Role, a.Enabled, a.MustChange, a.Keys = Administrator, false, false, nil
		}},
		{"no times", func(a *acct) { a.Created, a.PasswordChanged = time.Time{}, time.Time{} }},
		{"no hash", func(a *acct) { a.hash = "" }},
		{"times before 1970", func(a *acct) { a.Created = time.Unix(-5, 0) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := sample()
			tt.edit(a)
			got, err := decodeAccount(a.encode())
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, a) {
				t.Errorf("round trip\n got %+v\nwant %+v", got, a)
			}
		})
	}
}

func TestRecordKeepsFieldsOfALaterVersion(t *testing.T) {
	a := sample()
	later := appendField(nil, 16, []byte("passkey credential"))
	later = appendField(later, 17, []byte("oidc subject"))
	later = appendField(later, 99, nil)
	b := append(a.encode(), later...)
	got, err := decodeAccount(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.extra, later) {
		t.Errorf("extra = %x, want %x", got.extra, later)
	}
	got.hash = "$new"
	again, err := decodeAccount(got.encode())
	if err != nil || !bytes.Equal(again.extra, later) {
		t.Errorf("a change dropped the fields it does not know: %v, %x", err, again.extra)
	}
}

func TestDecodeAccountRefusals(t *testing.T) {
	good := sample().encode()
	field := func(tag uint64, val []byte) []byte { return appendField(nil, tag, val) }
	without := func(tag uint64) []byte {
		a := sample()
		var out []byte
		out = append(out, recordVersion)
		b := a.encode()[1:]
		for len(b) > 0 {
			tg, val, rest, _ := next(b)
			if tg != tag {
				out = appendField(out, tg, val)
			}
			b = rest
		}
		return out
	}
	tests := []struct {
		name string
		rec  []byte
		want error
	}{
		{"empty", nil, ErrCorrupt},
		{"other version", append([]byte{2}, good[1:]...), ErrUnsupported},
		{"version only", []byte{recordVersion}, ErrCorrupt},
		{"truncated", good[:len(good)-3], ErrCorrupt},
		{"too long", append(bytes.Clone(good), make([]byte, maxRecord)...), ErrCorrupt},
		{"length beyond the record", []byte{recordVersion, tagName, 200, 'a'}, ErrCorrupt},
		{"duplicate name", append(bytes.Clone(good), field(tagName, []byte("again"))...), ErrCorrupt},
		{"duplicate hash", append(bytes.Clone(good), field(tagHash, []byte("again"))...), ErrCorrupt},
		{"no name", without(tagName), ErrCorrupt},
		{"no role", without(tagRole), ErrCorrupt},
		{"no flags", without(tagFlags), ErrCorrupt},
		{"no hash field", without(tagHash), ErrCorrupt},
		{"no gen", without(tagGen), ErrCorrupt},
		{"zero gen", append(without(tagGen), field(tagGen, make([]byte, 8))...), ErrCorrupt},
		{"short gen", append(without(tagGen), field(tagGen, []byte{1})...), ErrCorrupt},
		{"role 0", append(without(tagRole), field(tagRole, []byte{0})...), ErrCorrupt},
		{"role 4", append(without(tagRole), field(tagRole, []byte{4})...), ErrCorrupt},
		{"two role bytes", append(without(tagRole), field(tagRole, []byte{1, 1})...), ErrCorrupt},
		{"bad name", append(without(tagName), field(tagName, []byte("a\nb"))...), ErrCorrupt},
		{"flags with trailing bytes", append(without(tagFlags), field(tagFlags, []byte{3, 0})...), ErrCorrupt},
		{"hash with a space", append(without(tagHash), field(tagHash, []byte("a b"))...), ErrCorrupt},
		{"hash too long", append(without(tagHash), field(tagHash, bytes.Repeat([]byte("a"), maxHash+1))...), ErrCorrupt},
		{"bad time", append(without(tagCreated), field(tagCreated, []byte{0x80})...), ErrCorrupt},
		{"key without a blob", append(without(tagKey), field(tagKey, appendField(nil, keyTagType, []byte("ssh-ed25519")))...), ErrCorrupt},
		{"key with an empty blob", append(without(tagKey), field(tagKey, append(appendField(nil, keyTagType, []byte("t")), appendField(nil, keyTagBlob, nil)...))...), ErrCorrupt},
		{"key with a long blob", append(without(tagKey), field(tagKey, append(appendField(nil, keyTagType, []byte("t")), appendField(nil, keyTagBlob, make([]byte, maxKeyBlob+1))...))...), ErrCorrupt},
		{"key with a type twice", append(without(tagKey), field(tagKey, append(appendField(appendField(nil, keyTagType, []byte("t")), keyTagType, []byte("t")), appendField(nil, keyTagBlob, []byte{1})...))...), ErrCorrupt},
		{"key with a spaced type", append(without(tagKey), field(tagKey, append(appendField(nil, keyTagType, []byte("a b")), appendField(nil, keyTagBlob, []byte{1})...))...), ErrCorrupt},
		{"a varint that never ends", []byte{recordVersion, 0xff, 0xff, 0xff}, ErrCorrupt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := decodeAccount(tt.rec); !errors.Is(err, tt.want) {
				t.Errorf("decodeAccount = %v, want %v", err, tt.want)
			}
		})
	}
	if _, err := decodeAccount(good); err != nil {
		t.Errorf("the good record: %v", err)
	}
}

func TestDecodeAccountTooManyKeys(t *testing.T) {
	a := sample()
	a.Keys = nil
	for i := range maxKeysLimit + 1 {
		a.Keys = append(a.Keys, SSHKey{Type: "t", Blob: binary.BigEndian.AppendUint32(nil, uint32(i))})
	}
	if _, err := decodeAccount(a.encode()); !errors.Is(err, ErrCorrupt) {
		t.Errorf("%d keys: %v, want ErrCorrupt", len(a.Keys), err)
	}
}

func TestRecordSize(t *testing.T) {
	a := sample()
	a.Name = strings.Repeat("é", MaxNameLength)
	a.Keys = nil
	if n := len(a.encode()); n > 400 {
		t.Errorf("an account without keys takes %d bytes, more than it should: the 512-byte pages of a RAM store need it small", n)
	}
}

func FuzzDecodeAccount(f *testing.F) {
	f.Add(sample().encode())
	f.Add(append(sample().encode(), appendField(nil, 16, []byte("later"))...))
	f.Add([]byte{recordVersion})
	f.Add([]byte{recordVersion, tagKey, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := decodeAccount(b)
		if err != nil {
			return
		}
		if ValidName(a.Name) != nil || !a.Role.Valid() || a.Gen == 0 {
			t.Fatalf("decoded an account that the model does not allow: %+v", a)
		}
		again, err := decodeAccount(a.encode())
		if err != nil {
			t.Fatalf("re-encoding gave an unreadable record: %v", err)
		}
		if !reflect.DeepEqual(again, a) {
			t.Fatalf("re-encoding changed the account:\n got %+v\nwant %+v", again, a)
		}
	})
}
