// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"sync/atomic"
	"time"
)

// Hasher makes and checks the password hashes of the store. The store limits
// how many passwords are hashed at a time, throttles failed logins and
// replaces stale hashes at login. A hash is an opaque text without white
// space, which the store keeps as it is.
//
// Cost is counted in units of the Hasher's choice, which only have to be the
// same in Cost, Inspect and Pad: the work of one new hash, of checking a
// stored one, and of doing nothing useful for the same time. The store uses
// them so that logins with an unknown user name, or with an account whose
// hash is weaker than a new one, take as long as the others and do not tell
// which names exist.
//
// A Hasher is safe for concurrent use. passhash.Argon2id is the one a
// device uses.
type Hasher interface {
	// Hash returns the hash of password under a new random salt, at the
	// current cost.
	Hash(password string) (string, error)
	// Verify reports whether password matches hash, a hash for which
	// Inspect reported true.
	Verify(hash, password string) bool
	// Fake returns a hash, as expensive to check as Hash makes, that no
	// password matches.
	Fake() string
	// Cost returns the work of one new hash, or an error if the Hasher is
	// not usable as configured; logins fail with it.
	Cost() (int, error)
	// Inspect reports whether hash is one that Verify can check, which may
	// have been made by an older configuration. It returns the work of
	// checking it, and whether it is weaker than a new hash: the store then
	// replaces it at the next login with the right password.
	Inspect(hash string) (work int, stale, ok bool)
	// Pad spends work units of work for nothing, with the same resources as
	// checking a hash.
	Pad(work int)
}

// slots limits the passwords that are hashed at a time, and those that wait
// to be: the hashes need memory, and a flood of logins must not take more
// CPU than that.
type slots struct {
	free    chan struct{}
	waiting atomic.Int32
	queue   int32
}

func newSlots(n, queue int) *slots {
	return &slots{free: make(chan struct{}, n), queue: int32(queue)}
}

// acquire waits for a slot, or fails with ErrBusy after wait or when the
// queue is full already.
func (s *slots) acquire(wait time.Duration) error {
	if s.waiting.Add(1) > s.queue {
		s.waiting.Add(-1)
		return ErrBusy
	}
	defer s.waiting.Add(-1)
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case s.free <- struct{}{}:
		return nil
	case <-t.C:
		return ErrBusy
	}
}

func (s *slots) release() { <-s.free }
