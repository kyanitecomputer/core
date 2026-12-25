// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"cmp"
	"slices"
	"sync"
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
//
// The addresses that logins come from take turns, so that one that sends many
// at once waits for itself and not everyone for it. Turns are counted in
// rounds, in which every address that waits gets one slot. An address may thus
// be forgotten once it has nothing here: when it comes back, it joins the
// current round and does not pass those that waited in the meantime. When the
// queue is full, the address with the most in it gives up its last one.
type slots struct {
	queue int

	mu      sync.Mutex
	free    int
	waiting []*waiter // in the order they came
	sources map[string]*turns
	round   uint64 // of the latest slot
}

// turns is an address that has a slot or waits for one.
type turns struct {
	entries int
	last    uint64 // round of its latest slot, 0 for none yet
}

type waiter struct {
	source string
	came   uint64    // round at that time
	slot   chan bool // gets whether the waiter has a slot or has to give up
}

func newSlots(n, queue int) *slots {
	return &slots{free: n, queue: queue, sources: map[string]*turns{}}
}

// acquire waits for a slot for source, a SourceKey, or fails with ErrBusy
// after wait or when the queue is full. Every success needs a release.
func (s *slots) acquire(source string, wait time.Duration) error {
	w := &waiter{source: source, slot: make(chan bool, 1)}
	if !s.enter(w) {
		return ErrBusy
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	var ok bool
	select {
	case ok = <-w.slot:
	case <-t.C:
		s.mu.Lock()
		if i := slices.Index(s.waiting, w); i >= 0 {
			s.giveUp(i)
		}
		s.mu.Unlock()
		ok = <-w.slot
	}
	if !ok {
		return ErrBusy
	}
	return nil
}

// enter gives w a free slot or a place in the queue, and reports whether
// there was one.
func (s *slots) enter(w *waiter) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.free == 0 && len(s.waiting) >= s.queue {
		last := s.lastOfMost(w.source)
		if last < 0 {
			return false
		}
		s.giveUp(last)
	}
	t := s.sources[w.source]
	if t == nil {
		t = &turns{}
		s.sources[w.source] = t
	}
	t.entries++
	w.came = s.round
	s.waiting = append(s.waiting, w)
	if s.free > 0 {
		s.free--
		s.next()
	}
	return true
}

// lastOfMost returns the last waiter of the address that has the most in the
// queue, or -1 if none has more than source would have with one more. s.mu
// must be held.
func (s *slots) lastOfMost(source string) int {
	count := map[string]int{source: 1}
	for _, w := range s.waiting {
		count[w.source]++
	}
	last, most := -1, count[source]
	for i, w := range s.waiting {
		if n := count[w.source]; n > most || last >= 0 && w.source == s.waiting[last].source {
			last, most = i, n
		}
	}
	return last
}

// giveUp sends waiter i away without a slot. s.mu must be held.
func (s *slots) giveUp(i int) {
	w := s.waiting[i]
	s.waiting = slices.Delete(s.waiting, i, i+1)
	s.leave(w.source)
	w.slot <- false
}

// next gives a slot to the waiter with the earliest turn and, of several, to
// one of the address that has the fewest here. s.mu must be held, and someone
// must be waiting.
func (s *slots) next() {
	first := 0
	for i, w := range s.waiting {
		f := s.waiting[first]
		if c := cmp.Compare(s.turn(w), s.turn(f)); c < 0 || c == 0 && s.sources[w.source].entries < s.sources[f.source].entries {
			first = i
		}
	}
	w := s.waiting[first]
	s.round = s.turn(w)
	s.sources[w.source].last = s.round
	s.waiting = slices.Delete(s.waiting, first, first+1)
	w.slot <- true
}

// turn returns the round in which w gets a slot, if it is the first waiter of
// its address. s.mu must be held.
func (s *slots) turn(w *waiter) uint64 {
	return max(w.came, s.sources[w.source].last) + 1
}

// leave forgets an address that has nothing here any more. s.mu must be held.
func (s *slots) leave(source string) {
	t := s.sources[source]
	if t.entries--; t.entries == 0 {
		delete(s.sources, source)
	}
}

func (s *slots) release(source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leave(source)
	if len(s.waiting) == 0 {
		s.free++
		return
	}
	s.next()
}
