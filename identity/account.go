// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Role is what an account may do. The three roles are fixed: every surface
// maps them to its own permissions.
type Role string

// The roles. They are the Redfish role ids, and ADMIN, OPERATOR and READ_ONLY
// of the UserRole of the schema.
const (
	Administrator Role = "Administrator"
	Operator      Role = "Operator"
	ReadOnly      Role = "ReadOnly"
)

// Roles lists the roles from the most to the least privileged.
func Roles() []Role { return []Role{Administrator, Operator, ReadOnly} }

// Valid reports whether r is one of the roles.
func (r Role) Valid() bool { return slices.Contains(Roles(), r) }

// ParseRole returns the role that s names in any letter case.
func ParseRole(s string) (Role, bool) {
	for _, r := range Roles() {
		if strings.EqualFold(s, string(r)) {
			return r, true
		}
	}
	return "", false
}

// Limits of the account model.
const (
	// MaxNameLength is the longest account name, in characters.
	MaxNameLength = 64
	// MaxCommentLength is the longest comment of an SSH key, in characters.
	MaxCommentLength = 64
	// maxKeyType and maxKeyBlob bound what a stored SSH key may claim.
	maxKeyType = 64
	maxKeyBlob = 2048
	// maxHash bounds a stored password hash.
	maxHash = 255
)

// ValidName reports why name cannot be the name of an account. A name is
// 1 to 64 printable characters, as Redfish allows, and case-sensitive. It
// may not begin or end with a space, which a list would not show.
func ValidName(name string) error {
	n := utf8.RuneCountInString(name)
	switch {
	case !utf8.ValidString(name) || n < 1 || n > MaxNameLength:
		return invalidf("the user name must be UTF-8 with 1 to %d characters", MaxNameLength)
	case strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0:
		return invalidf("the user name may only have printable characters")
	case name[0] == ' ' || name[len(name)-1] == ' ':
		return invalidf("the user name may not begin or end with a space")
	}
	return nil
}

// SSHKey is a public key that may log in as an account.
type SSHKey struct {
	// Type is the algorithm, such as "ssh-ed25519".
	Type string
	// Blob is the key in the SSH wire format.
	Blob []byte
	// Comment names the key for the owner; it has no meaning for the login.
	Comment string
	// Added is when the key was added, by the clock of the device.
	Added time.Time
}

// Account is a copy of an account as the store holds it. It never carries the
// password hash.
type Account struct {
	// Name is the user name, unique and case-sensitive.
	Name string
	Role Role
	// Enabled accounts may log in; sessions of others have ended.
	Enabled bool
	// MustChange says the password was set by someone else and has to be
	// replaced by its owner before the account is used for anything else.
	// The store only keeps it: the surfaces enforce it.
	MustChange bool
	// Gen changes whenever the account is created, gets another password
	// or role, or is enabled or disabled, and with it every session or
	// cache that was made for the account before: those with another Gen
	// have ended. It is never zero.
	Gen uint64
	// Created and PasswordChanged are by the clock of the device, which may
	// not have been set yet; they are zero for a record that has none.
	Created         time.Time
	PasswordChanged time.Time
	// Keys are the SSH public keys that may log in as the account. The record
	// has room for them; nothing sets them yet.
	Keys []SSHKey
}

func (a Account) clone() Account {
	a.Keys = slices.Clone(a.Keys)
	for i := range a.Keys {
		a.Keys[i].Blob = slices.Clone(a.Keys[i].Blob)
	}
	return a
}

// String describes the account without anything secret.
func (a Account) String() string {
	state := "enabled"
	if !a.Enabled {
		state = "disabled"
	}
	return fmt.Sprintf("%s (%s, %s)", a.Name, a.Role, state)
}
