// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPolicyCheck(t *testing.T) {
	mod := func(f func(*Policy)) Policy {
		p := DefaultPolicy()
		f(&p)
		return p
	}
	tests := []struct {
		name string
		p    Policy
		ok   bool
	}{
		{"default", DefaultPolicy(), true},
		{"longer minimum", mod(func(p *Policy) { p.MinPasswordLength = 20 }), true},
		{"minimum below the floor", mod(func(p *Policy) { p.MinPasswordLength = 11 }), false},
		{"maximum below the minimum", mod(func(p *Policy) { p.MaxPasswordLength = 11 }), false},
		{"maximum above the ceiling", mod(func(p *Policy) { p.MaxPasswordLength = 129 }), false},
		{"lockout", mod(func(p *Policy) {
			p.LockoutThreshold, p.LockoutDuration, p.LockoutCounterResetAfter = 5, time.Minute, time.Minute
		}), true},
		{"reset after longer than the duration", mod(func(p *Policy) {
			p.LockoutThreshold, p.LockoutDuration, p.LockoutCounterResetAfter = 5, time.Minute, 2*time.Minute
		}), false},
		{"reset after zero with lockout", mod(func(p *Policy) { p.LockoutThreshold, p.LockoutCounterResetAfter = 5, 0 }), false},
		{"negative threshold", mod(func(p *Policy) { p.LockoutThreshold = -1 }), false},
		{"fractional seconds", mod(func(p *Policy) { p.LockoutDuration = 1500 * time.Millisecond }), false},
		{"basic state", mod(func(p *Policy) { p.Basic = "Maybe" }), false},
		{"basic disabled", mod(func(p *Policy) { p.Basic = BasicDisabled }), true},
		{"session timeout too short", mod(func(p *Policy) { p.SessionTimeout = time.Second }), false},
		{"session timeout too long", mod(func(p *Policy) { p.SessionTimeout = 48 * time.Hour }), false},
		{"zero value", Policy{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.p.Check()
			if (err == nil) != tt.ok {
				t.Errorf("Check = %v, ok want %t", err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

func TestPolicyRecord(t *testing.T) {
	p := DefaultPolicy()
	p.MinPasswordLength, p.LockoutThreshold, p.Basic, p.SessionTimeout = 16, 3, BasicUnadvertised, time.Hour
	got, err := decodePolicy(p.encode())
	if err != nil || got != p {
		t.Fatalf("round trip = %+v, %v, want %+v", got, err, p)
	}
	future := append(p.encode(), 9, 9, 9)
	if got, err := decodePolicy(future); err != nil || got != p {
		t.Errorf("fields of a later version are ignored: %+v, %v", got, err)
	}
	bad := map[string][]byte{
		"empty":         nil,
		"version":       {2, 0},
		"truncated":     p.encode()[:3],
		"out of range":  {policyVersion, 1, 1, 1, 1, 1, 1, 1},
		"basic unknown": append([]byte{policyVersion}, 24, 40, 0, 120, 120, 9*2, 60),
	}
	for name, b := range bad {
		if _, err := decodePolicy(b); err == nil {
			t.Errorf("%s: decodePolicy accepted %v", name, b)
		}
	}
	if _, err := decodePolicy([]byte{2, 0}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("version 2 = %v, want ErrUnsupported", err)
	}
}

func FuzzDecodePolicy(f *testing.F) {
	f.Add(DefaultPolicy().encode())
	f.Add([]byte{})
	f.Add([]byte{policyVersion, 1, 2, 3})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := decodePolicy(b)
		if err != nil {
			return
		}
		if err := p.Check(); err != nil {
			t.Fatalf("decoded an invalid policy %+v: %v", p, err)
		}
		again, err := decodePolicy(p.encode())
		if err != nil || again != p {
			t.Fatalf("re-encoding changed the policy: %+v -> %+v, %v", p, again, err)
		}
	})
}

func TestCheckPassword(t *testing.T) {
	p := DefaultPolicy()
	tests := []struct {
		name     string
		user, pw string
		ok       bool
	}{
		{"long enough", "root", "correct horse battery", true},
		{"exactly the minimum", "root", strings.Repeat("a", 11) + "b", true},
		{"exactly the maximum", "root", strings.Repeat("ab", 64), true},
		{"no composition rules", "root", "alllowercaseletters", true},
		{"unicode counts characters", "root", strings.Repeat("éàèù", 3), true},
		{"too short", "root", "short one 1", false},
		{"too long", "root", strings.Repeat("ab", 64) + "c", false},
		{"invalid UTF-8", "root", "correct horse \xff battery", false},
		{"the name", "administrator-name", "administrator-name", false},
		{"the name in another case", "AdministratorName", "aDMINISTRATORnAME", false},
		{"the name reversed", "administrator-name", "eman-rotartsinimda", false},
		{"the name reversed in another case", "Administrator-Name", "EMAN-ROTARTSINIMDA", false},
		{"common", "root", "password1234", false},
		{"common in upper case", "root", "PASSWORD1234", false},
		{"common with a symbol", "root", "Password1234!", false},
		{"one character repeated", "root", strings.Repeat("x", 20), false},
		{"mostly one character", "root", strings.Repeat("x", 19) + "y", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.CheckPassword(tt.user, tt.pw)
			if (err == nil) != tt.ok {
				t.Errorf("CheckPassword = %v, ok want %t", err, tt.ok)
			}
			if err != nil && strings.Contains(err.Error(), tt.pw) {
				t.Errorf("the error repeats the password: %v", err)
			}
		})
	}
}

func TestCommonPasswords(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range commonPasswords {
		switch {
		case c != strings.ToLower(c):
			t.Errorf("%q is not in lower case", c)
		case len(c) < MinPasswordFloor:
			t.Errorf("%q is shorter than the shortest password", c)
		case seen[c]:
			t.Errorf("%q twice", c)
		}
		seen[c] = true
	}
	if !slices.Contains(commonPasswords, "administrator") {
		t.Error("list lost its entries")
	}
}
