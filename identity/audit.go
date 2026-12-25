// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// EventKind is what an audit Event reports.
type EventKind string

// The kinds of Event.
const (
	EventLogin           EventKind = "login"
	EventLoginFailed     EventKind = "login-failed"
	EventAccountCreated  EventKind = "account-created"
	EventAccountDeleted  EventKind = "account-deleted"
	EventAccountChanged  EventKind = "account-changed"
	EventPasswordChanged EventKind = "password-changed"
	EventUnlocked        EventKind = "unlocked"
	EventPolicyChanged   EventKind = "policy-changed"
	// EventSessionEnded is for what keeps the sessions, such as the package
	// session: one was ended by someone else than its owner.
	EventSessionEnded EventKind = "session-ended"
)

// Event is a record for the audit log of the device. It never carries a
// password or a hash.
type Event struct {
	Time time.Time
	Kind EventKind
	// Actor is the account that made a change; empty for the console of
	// the device, and for a login, which is its own actor.
	Actor string
	// Subject is the account that logged in, failed to or was changed. For
	// a failed login it is the name that was sent, shortened and made
	// printable.
	Subject string
	// Source is the network address a login or change came from, empty for
	// the console.
	Source string
	// Detail says more: what changed, or why a login failed.
	Detail string
}

// Reasons in Event.Detail of a failed login.
const (
	ReasonPassword  = "wrong password"
	ReasonUnknown   = "unknown user"
	ReasonDisabled  = "account disabled"
	ReasonThrottled = "throttled after failed logins"
	ReasonLocked    = "locked after failed logins"
	ReasonLong      = "password too long"
	ReasonBusy      = "too many logins at once"
)

// printableName makes a name that someone sent safe for a log line: at most
// MaxNameLength characters, none that is not printable.
func printableName(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == MaxNameLength {
			break
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
