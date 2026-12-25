// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"fmt"
	"time"
)

// Errors of the store. Test for them with errors.Is: most come wrapped with
// what the caller may tell its user.
var (
	// ErrInvalidLogin is the error of every failed login that was not
	// throttled, whatever the reason, so that it does not tell which user
	// names exist.
	ErrInvalidLogin = errors.New("identity: invalid user name or password")
	// ErrThrottled is the error of a login refused because of earlier
	// failures, or of too many changes of the own password; the error is a
	// *ThrottledError that tells when to retry.
	ErrThrottled = errors.New("identity: too many failed logins, retry later")
	// ErrBusy is the error of a login or a change of a password that waited
	// too long for a slot to hash it, as too many arrived at once.
	ErrBusy = errors.New("identity: too many logins or password changes at once")

	// ErrInvalid is the error of a value the store does not accept, such as
	// a name, a password that breaks the policy or a setting.
	ErrInvalid = errors.New("identity: invalid value")
	// ErrNotFound is the error of an account that does not exist.
	ErrNotFound = errors.New("identity: not found")
	// ErrExists is the error of creating an account with a name in use.
	ErrExists = errors.New("identity: the account exists")
	// ErrLimit is the error of creating an account beyond the most the store
	// holds.
	ErrLimit = errors.New("identity: limit reached")
	// ErrLastAdmin is the error of deleting, disabling or demoting the last
	// enabled Administrator, which would leave nobody to manage the others.
	ErrLastAdmin = errors.New("identity: the last enabled Administrator cannot be removed")
	// ErrForbidden is the error of a change the actor may not make: only
	// Administrators change other accounts or their role and state.
	ErrForbidden = errors.New("identity: the account may not make this change")
	// ErrSuperseded is the error of a change made with an account that no
	// longer holds as it was authenticated: it was deleted, or has another
	// Gen. Nothing was changed.
	ErrSuperseded = errors.New("identity: the account of the request changed meanwhile")
	// ErrDamaged is the error of creating an account whose stored record
	// could not be read; RemoveDamaged removes it.
	ErrDamaged = errors.New("identity: the stored record of the account is unreadable")
	// ErrUnsupported is the error of a stored record made by a newer version.
	ErrUnsupported = errors.New("identity: record of an unsupported version")
	// ErrCorrupt is the error of a stored record that does not decode.
	ErrCorrupt = errors.New("identity: corrupt record")
)

// ThrottledError is the error of a login refused without being checked, as
// failed ones came before from that user name or address, or of an account that
// changed its own password too often.
type ThrottledError struct {
	// RetryAfter is how long to wait before the next try can be checked.
	RetryAfter time.Duration

	changes bool // of its own password
}

// Error implements error.
func (e *ThrottledError) Error() string {
	what := ErrThrottled.Error()
	if e.changes {
		what = "identity: the account changed its password too often, retry later"
	}
	return fmt.Sprintf("%s (in %d s)", what, int64((e.RetryAfter+time.Second-1)/time.Second))
}

// Is reports that a ThrottledError is ErrThrottled.
func (e *ThrottledError) Is(target error) bool { return target == ErrThrottled }

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}
