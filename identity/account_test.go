// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"plain", "admin", true},
		{"punctuation and space inside", "Ops Team: night/shift", true},
		{"case is kept", "Admin", true},
		{"unicode letters", "Jürgen 管理员", true},
		{"one character", "x", true},
		{"64 characters", strings.Repeat("a", 64), true},
		{"64 multibyte characters", strings.Repeat("é", 64), true},
		{"empty", "", false},
		{"65 characters", strings.Repeat("a", 65), false},
		{"newline", "a\nb", false},
		{"tab", "a\tb", false},
		{"NUL", "a\x00b", false},
		{"non-breaking space", "a\u00a0b", false},
		{"leading space", " a", false},
		{"trailing space", "a ", false},
		{"invalid UTF-8", "a\xffb", false},
		{"unassigned", "a\U000e0080", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidName(tt.in)
			if (err == nil) != tt.ok {
				t.Errorf("ValidName(%q) = %v, ok want %t", tt.in, err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

func TestRoles(t *testing.T) {
	for in, want := range map[string]Role{"Administrator": Administrator, "operator": Operator, "READONLY": ReadOnly} {
		if got, ok := ParseRole(in); !ok || got != want {
			t.Errorf("ParseRole(%q) = %q, %t, want %q", in, got, ok, want)
		}
	}
	if _, ok := ParseRole("root"); ok {
		t.Error("ParseRole accepted an unknown role")
	}
	if Role("root").Valid() || !Administrator.Valid() {
		t.Error("Valid is wrong")
	}
}

// TestRoleCodes pins the codes of the roles in a stored record, which are the
// numbers of the UserRole of the schema.
func TestRoleCodes(t *testing.T) {
	for r, want := range map[Role]byte{ReadOnly: 1, Operator: 2, Administrator: 3} {
		if got := roleCode(r); got != want {
			t.Errorf("roleCode(%s) = %d, want %d", r, got, want)
		}
		if back, ok := roleFromCode(want); !ok || back != r {
			t.Errorf("roleFromCode(%d) = %q, %t", want, back, ok)
		}
	}
	if _, ok := roleFromCode(0); ok {
		t.Error("code 0 is a role")
	}
}
