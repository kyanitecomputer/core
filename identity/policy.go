// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"encoding/binary"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// BasicAuth is whether HTTP Basic authentication is accepted, as Redfish
// reports it.
type BasicAuth string

// The states of BasicAuth.
const (
	BasicEnabled      BasicAuth = "Enabled"
	BasicUnadvertised BasicAuth = "Unadvertised" // accepted, but not offered to clients
	BasicDisabled     BasicAuth = "Disabled"
)

// Limits of the policy.
const (
	// MinPasswordFloor is the shortest password any policy accepts, and
	// MaxPasswordCeiling the longest: longer ones are never hashed.
	MinPasswordFloor   = 12
	MaxPasswordCeiling = 128
	// maxSetting bounds the lockout settings, in seconds and counts.
	maxSetting = 1 << 30
)

// Policy holds the settings that every surface shares. A zero Policy is not
// valid: start from DefaultPolicy.
type Policy struct {
	// MinPasswordLength and MaxPasswordLength count characters, within
	// MinPasswordFloor and MaxPasswordCeiling. There are no rules about
	// which characters a password has.
	MinPasswordLength int
	MaxPasswordLength int
	// LockoutThreshold is the number of failed logins with a user name that
	// lock it for LockoutDuration; 0, the default, never locks, as an
	// attacker could lock out the only administrator from everywhere: failed
	// logins back off instead. The count starts again LockoutCounterResetAfter after the
	// first failure.
	LockoutThreshold         int
	LockoutDuration          time.Duration
	LockoutCounterResetAfter time.Duration
	// Basic is whether HTTP Basic authentication is accepted. A check of the
	// password takes seconds on a BMC, so clients should use sessions.
	Basic BasicAuth
	// SessionTimeout ends a session that was not used for that long.
	SessionTimeout time.Duration
}

// DefaultPolicy returns the policy of a store that has none saved.
func DefaultPolicy() Policy {
	return Policy{
		MinPasswordLength:        MinPasswordFloor,
		MaxPasswordLength:        MaxPasswordCeiling,
		LockoutDuration:          time.Minute,
		LockoutCounterResetAfter: time.Minute,
		Basic:                    BasicEnabled,
		SessionTimeout:           30 * time.Minute,
	}
}

// Check reports why the store cannot use the policy: it wraps ErrInvalid.
func (p Policy) Check() error {
	seconds := func(d time.Duration) bool { return d >= 0 && d <= maxSetting*time.Second && d%time.Second == 0 }
	switch {
	case p.MinPasswordLength < MinPasswordFloor || p.MaxPasswordLength < p.MinPasswordLength || p.MaxPasswordLength > MaxPasswordCeiling:
		return invalidf("the password lengths must satisfy %d <= MinPasswordLength <= MaxPasswordLength <= %d", MinPasswordFloor, MaxPasswordCeiling)
	case p.LockoutThreshold < 0 || p.LockoutThreshold > maxSetting ||
		!seconds(p.LockoutDuration) || !seconds(p.LockoutCounterResetAfter) || !seconds(p.SessionTimeout):
		return invalidf("the lockout settings must be between 0 and 2^30, and durations whole seconds")
	case p.LockoutThreshold > 0 && (p.LockoutCounterResetAfter < time.Second || p.LockoutCounterResetAfter > p.LockoutDuration):
		return invalidf("the lockout counter reset must be at least 1 second and at most the lockout duration")
	case p.Basic != BasicEnabled && p.Basic != BasicUnadvertised && p.Basic != BasicDisabled:
		return invalidf("Basic must be Enabled, Unadvertised or Disabled")
	case p.SessionTimeout < 30*time.Second || p.SessionTimeout > 24*time.Hour:
		return invalidf("the session timeout must be between 30 and 86400 seconds")
	}
	return nil
}

// The policy is stored as one record: the version, then the seven settings
// as varints in the order of the struct, the Basic state as 0, 1 and 2 in the
// order Enabled, Unadvertised and Disabled, and durations in seconds. Fields
// a later version adds come after them and are ignored.
const policyVersion = 1

func (p Policy) encode() []byte {
	basic := slices.Index([]BasicAuth{BasicEnabled, BasicUnadvertised, BasicDisabled}, p.Basic)
	b := []byte{policyVersion}
	for _, v := range []int64{
		int64(p.MinPasswordLength), int64(p.MaxPasswordLength), int64(p.LockoutThreshold),
		int64(p.LockoutDuration / time.Second), int64(p.LockoutCounterResetAfter / time.Second),
		int64(basic), int64(p.SessionTimeout / time.Second),
	} {
		b = binary.AppendVarint(b, v)
	}
	return b
}

func decodePolicy(b []byte) (Policy, error) {
	if len(b) == 0 || len(b) > maxRecord {
		return Policy{}, ErrCorrupt
	}
	if b[0] != policyVersion {
		return Policy{}, ErrUnsupported
	}
	var v [7]int64
	b = b[1:]
	for i := range v {
		x, n := binary.Varint(b)
		if n <= 0 {
			return Policy{}, ErrCorrupt
		}
		v[i], b = x, b[n:]
	}
	modes := []BasicAuth{BasicEnabled, BasicUnadvertised, BasicDisabled}
	if v[5] < 0 || v[5] >= int64(len(modes)) || v[3] < 0 || v[3] > maxSetting || v[4] < 0 || v[4] > maxSetting || v[6] < 0 || v[6] > maxSetting {
		return Policy{}, ErrCorrupt
	}
	p := Policy{
		MinPasswordLength: int(v[0]), MaxPasswordLength: int(v[1]), LockoutThreshold: int(v[2]),
		LockoutDuration: time.Duration(v[3]) * time.Second, LockoutCounterResetAfter: time.Duration(v[4]) * time.Second,
		Basic: modes[v[5]], SessionTimeout: time.Duration(v[6]) * time.Second,
	}
	if err := p.Check(); err != nil {
		return Policy{}, ErrCorrupt
	}
	return p, nil
}

// CheckPassword reports why password cannot be the password of the account
// named name under the policy, or nil: it must be UTF-8 within the lengths,
// differ from the name in any letter case and reversed, and not be a
// common password.
func (p Policy) CheckPassword(name, password string) error {
	n := utf8.RuneCountInString(password)
	switch {
	case !utf8.ValidString(password) || n < p.MinPasswordLength || n > p.MaxPasswordLength:
		return invalidf("the password must be UTF-8 with %d to %d characters", p.MinPasswordLength, p.MaxPasswordLength)
	case strings.EqualFold(password, name) || strings.EqualFold(password, reverse(name)):
		return invalidf("the password may not be the user name, or the user name reversed")
	case common(password):
		return invalidf("the password is too common")
	}
	return nil
}

func reverse(s string) string {
	r := []rune(s)
	slices.Reverse(r)
	return string(r)
}

// common reports whether password is on the list of the commonly used, in
// any letter case, or is one character repeated.
func common(password string) bool {
	low := strings.ToLower(password)
	if slices.Contains(commonPasswords, low) {
		return true
	}
	first, _ := utf8.DecodeRuneInString(low)
	return strings.Count(low, string(first)) == utf8.RuneCountInString(low)
}

// commonPasswords holds, in lower case, the passwords of 12
// characters or more that leaked lists and defaults of BMC and network
// products have most; shorter ones the minimum length rules out.
var commonPasswords = []string{
	"000000000000", "111111111111", "123123123123", "123456123456", "123456789012", "1234567890123",
	"12345678901234", "123456789012345", "147258369147", "1q2w3e4r5t6y", "1q2w3e4r5t6y7u", "1qaz2wsx3edc",
	"abc123456789", "abcdefghijkl", "abcdefghijklm", "adminadmin123", "admin1234567", "admin12345678",
	"admin123456789", "administrator", "administrator1", "administrator123", "asdfghjkl123", "asdfghjklqwer",
	"baseball1234", "cairn1234567", "changeme1234", "changeme12345", "changemenow!", "dragon123456",
	"football1234", "iloveyou1234", "iloveyou12345", "kyanitecairn", "letmein12345", "master123456",
	"monkey123456", "openbmc12345", "p@ssw0rd1234", "p@ssword1234", "passw0rd1234", "password1234",
	"password12345", "password123456", "password123!", "password1234!", "qazwsxedcrfv", "qwerty123456",
	"qwerty1234567", "qwertyuiop12", "qwertyuiop123", "qwertyuiopas", "qwertyuiopasdf", "root12345678",
	"rootroot1234", "superman1234", "superuser1234", "welcome12345", "welcome1234!", "zaq12wsxcde3",
	"zxcvbnm12345", "987654321098", "9876543210987",
}
