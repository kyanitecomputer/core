// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"encoding/binary"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// recordVersion is the version of the record of an account, which is stored
// as one record, so that every change of it is atomic in the storage. A
// record is the version, one byte, and then fields, each a
// tag and a length as unsigned varints and that many bytes of value:
//
//	1  name              UTF-8
//	2  role              1 ReadOnly, 2 Operator, 3 Administrator
//	3  flags             varint: bit 0 enabled, bit 1 password must change
//	4  password hash     PHC string; empty for none
//	5  gen               8 bytes, big endian
//	6  created           varint, Unix seconds
//	7  password changed  varint, Unix seconds
//	8  SSH key           repeated: nested fields 1 type, 2 blob, 3 comment, 4 added (varint)
//
// Tags 16 to 31 are reserved for the links of an account to a passkey, an
// OIDC identity and an LDAP entry, and the rest for what comes later. A
// reader skips the fields it does not know and writes them back as they
// were, so that a record survives a change by a version that does not
// know them; a change that cannot work that way gets a new version, which
// older readers refuse (ErrUnsupported) instead of misreading.
const recordVersion = 1

const (
	tagName       = 1
	tagRole       = 2
	tagFlags      = 3
	tagHash       = 4
	tagGen        = 5
	tagCreated    = 6
	tagPwChanged  = 7
	tagKey        = 8
	keyTagType    = 1
	keyTagBlob    = 2
	keyTagComment = 3
	keyTagAdded   = 4

	flagEnabled    = 1 << 0
	flagMustChange = 1 << 1
)

// maxRecord bounds what is decoded, whatever the configuration.
const maxRecord = 64 << 10

// acct is an account as it is stored.
type acct struct {
	Account
	hash string
	// extra holds the fields of a newer version, as they were read.
	extra []byte
}

func roleCode(r Role) byte {
	switch r {
	case ReadOnly:
		return 1
	case Operator:
		return 2
	case Administrator:
		return 3
	}
	return 0
}

func roleFromCode(c byte) (Role, bool) {
	switch c {
	case 1:
		return ReadOnly, true
	case 2:
		return Operator, true
	case 3:
		return Administrator, true
	}
	return "", false
}

func appendField(dst []byte, tag uint64, val []byte) []byte {
	dst = binary.AppendUvarint(dst, tag)
	dst = binary.AppendUvarint(dst, uint64(len(val)))
	return append(dst, val...)
}

func unixSeconds(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(s int64) time.Time {
	if s == 0 {
		return time.Time{}
	}
	return time.Unix(s, 0)
}

// encode returns the record of a.
func (a *acct) encode() []byte {
	b := []byte{recordVersion}
	b = appendField(b, tagName, []byte(a.Name))
	b = appendField(b, tagRole, []byte{roleCode(a.Role)})
	var flags uint64
	if a.Enabled {
		flags |= flagEnabled
	}
	if a.MustChange {
		flags |= flagMustChange
	}
	b = appendField(b, tagFlags, binary.AppendUvarint(nil, flags))
	b = appendField(b, tagHash, []byte(a.hash))
	b = appendField(b, tagGen, binary.BigEndian.AppendUint64(nil, a.Gen))
	b = appendField(b, tagCreated, binary.AppendVarint(nil, unixSeconds(a.Created)))
	b = appendField(b, tagPwChanged, binary.AppendVarint(nil, unixSeconds(a.PasswordChanged)))
	for _, k := range a.Keys {
		var kb []byte
		kb = appendField(kb, keyTagType, []byte(k.Type))
		kb = appendField(kb, keyTagBlob, k.Blob)
		kb = appendField(kb, keyTagComment, []byte(k.Comment))
		kb = appendField(kb, keyTagAdded, binary.AppendVarint(nil, unixSeconds(k.Added)))
		b = appendField(b, tagKey, kb)
	}
	return append(b, a.extra...)
}

// next splits the first field off b.
func next(b []byte) (tag uint64, val, rest []byte, err error) {
	tag, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, nil, nil, ErrCorrupt
	}
	b = b[n:]
	size, n := binary.Uvarint(b)
	if n <= 0 || size > uint64(len(b)-n) {
		return 0, nil, nil, ErrCorrupt
	}
	b = b[n:]
	return tag, b[:size], b[size:], nil
}

func varint(val []byte) (int64, error) {
	v, n := binary.Varint(val)
	if n <= 0 || n != len(val) {
		return 0, ErrCorrupt
	}
	return v, nil
}

func printable(s string, limit int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit &&
		strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// decodeAccount reads a record. It accepts every field once, except keys, in
// any order, and fails with ErrCorrupt for one that does not hold what the
// model allows, or ErrUnsupported for another version.
func decodeAccount(b []byte) (*acct, error) {
	if len(b) == 0 || len(b) > maxRecord {
		return nil, ErrCorrupt
	}
	if b[0] != recordVersion {
		return nil, ErrUnsupported
	}
	var a acct
	var seen uint64
	for b = b[1:]; len(b) > 0; {
		tag, val, rest, err := next(b)
		if err != nil {
			return nil, err
		}
		if tag >= tagName && tag <= tagPwChanged {
			if seen&(1<<tag) != 0 {
				return nil, ErrCorrupt
			}
			seen |= 1 << tag
		}
		if err := a.field(tag, val, b[:len(b)-len(rest)]); err != nil {
			return nil, err
		}
		b = rest
	}
	const required = 1<<tagName | 1<<tagRole | 1<<tagFlags | 1<<tagHash | 1<<tagGen
	if seen&required != required || a.Gen == 0 || len(a.Keys) > maxKeysLimit {
		return nil, ErrCorrupt
	}
	return &a, nil
}

// maxKeysLimit bounds the keys of a record, whatever the configuration.
const maxKeysLimit = 64

// field sets what the field with tag and val holds; raw is the field as it is
// stored, which is kept when the tag is unknown.
func (a *acct) field(tag uint64, val, raw []byte) error {
	switch tag {
	case tagName:
		if ValidName(string(val)) != nil {
			return ErrCorrupt
		}
		a.Name = string(val)
	case tagRole:
		if len(val) != 1 {
			return ErrCorrupt
		}
		r, ok := roleFromCode(val[0])
		if !ok {
			return ErrCorrupt
		}
		a.Role = r
	case tagFlags:
		f, n := binary.Uvarint(val)
		if n <= 0 || n != len(val) {
			return ErrCorrupt
		}
		a.Enabled, a.MustChange = f&flagEnabled != 0, f&flagMustChange != 0
	case tagHash:
		if len(val) > maxHash || !printable(string(val), maxHash) || strings.ContainsAny(string(val), " ") {
			return ErrCorrupt
		}
		a.hash = string(val)
	case tagGen:
		if len(val) != 8 {
			return ErrCorrupt
		}
		a.Gen = binary.BigEndian.Uint64(val)
	case tagCreated, tagPwChanged:
		s, err := varint(val)
		if err != nil {
			return err
		}
		if tag == tagCreated {
			a.Created = fromUnix(s)
		} else {
			a.PasswordChanged = fromUnix(s)
		}
	case tagKey:
		k, err := decodeKey(val)
		if err != nil {
			return err
		}
		a.Keys = append(a.Keys, k)
	default:
		a.extra = append(a.extra, raw...)
	}
	return nil
}

func decodeKey(b []byte) (SSHKey, error) {
	var k SSHKey
	var seen uint64
	for len(b) > 0 {
		tag, val, rest, err := next(b)
		if err != nil {
			return SSHKey{}, err
		}
		b = rest
		if tag >= 1 && tag <= keyTagAdded {
			if seen&(1<<tag) != 0 {
				return SSHKey{}, ErrCorrupt
			}
			seen |= 1 << tag
		}
		switch tag {
		case keyTagType:
			k.Type = string(val)
		case keyTagBlob:
			k.Blob = slices.Clone(val)
		case keyTagComment:
			k.Comment = string(val)
		case keyTagAdded:
			s, err := varint(val)
			if err != nil {
				return SSHKey{}, err
			}
			k.Added = fromUnix(s)
		}
	}
	const required = 1<<keyTagType | 1<<keyTagBlob
	if seen&required != required || k.Type == "" || !printable(k.Type, maxKeyType) || strings.ContainsAny(k.Type, " ") ||
		len(k.Blob) == 0 || len(k.Blob) > maxKeyBlob || !printable(k.Comment, MaxCommentLength) {
		return SSHKey{}, ErrCorrupt
	}
	return k, nil
}
