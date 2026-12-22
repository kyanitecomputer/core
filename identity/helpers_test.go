// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"src.kyanite.computer/core/passhash"
)

const (
	pwAdmin = "correct horse battery"
	pwOther = "another long passphrase"
	pwThird = "third passphrase here!"
)

// cheap returns argon2id at a cost that takes microseconds, for tests.
func cheap(t testing.TB, time, mem uint32) *passhash.Argon2id {
	t.Helper()
	h, err := passhash.New(passhash.Config{Time: time, MemoryKiB: mem})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// countingHasher wraps a hasher to count what the store asks of it, and to
// hold hashes back for a test.
type countingHasher struct {
	Hasher
	verifies, hashes, pads atomic.Int32
	mu                     sync.Mutex
	// gate, if not nil, is received from before every Verify and Hash, and
	// entered is sent to when one starts waiting at it.
	gate, entered chan struct{}
}

// holdBack makes the hashes wait until a value is sent on the gate, and
// returns the gate and the channel that tells one is waiting.
func (c *countingHasher) holdBack() (gate, entered chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gate, c.entered = make(chan struct{}), make(chan struct{})
	return c.gate, c.entered
}

// letThrough ends holdBack for the hashes that start later.
func (c *countingHasher) letThrough() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gate, c.entered = nil, nil
}

func (c *countingHasher) wait() {
	c.mu.Lock()
	gate, entered := c.gate, c.entered
	c.mu.Unlock()
	if gate != nil {
		entered <- struct{}{}
		<-gate
	}
}

func (c *countingHasher) Hash(p string) (string, error) {
	c.hashes.Add(1)
	c.wait()
	return c.Hasher.Hash(p)
}

func (c *countingHasher) Verify(h, p string) bool {
	c.verifies.Add(1)
	c.wait()
	return c.Hasher.Verify(h, p)
}

func (c *countingHasher) Pad(w int) {
	c.pads.Add(1)
	c.Hasher.Pad(w)
}

// auditLog collects the events of a store.
type auditLog struct {
	mu     sync.Mutex
	events []Event
}

func (l *auditLog) add(e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *auditLog) take() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.events
	l.events = nil
	return out
}

// kinds returns the kinds of events, in order.
func kinds(evs []Event) []EventKind {
	var out []EventKind
	for _, e := range evs {
		out = append(out, e.Kind)
	}
	return out
}

// fixture is a store with a cheap hasher over memory.
type fixture struct {
	*Store
	mem   *Memory
	hash  *countingHasher
	audit *auditLog
	cfg   Config
}

// open returns a store on a Memory that tests may reopen, with the changes
// of tweak applied to the default configuration.
func open(t testing.TB, tweak func(*Config)) *fixture {
	t.Helper()
	f := &fixture{mem: &Memory{}, audit: &auditLog{}, hash: &countingHasher{Hasher: cheap(t, 1, 8)}}
	f.cfg = DefaultConfig()
	f.cfg.Storage, f.cfg.Hasher, f.cfg.Audit = f.mem, f.hash, f.audit.add
	if tweak != nil {
		tweak(&f.cfg)
	}
	f.reopen(t)
	return f
}

// reopen builds a new store over the records of the old one.
func (f *fixture) reopen(t testing.TB) {
	t.Helper()
	s, err := New(f.cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.Store = s
}

// admin creates the Administrator "root" from the console.
func (f *fixture) admin(t testing.TB) Account {
	t.Helper()
	return f.create(t, "root", pwAdmin, Administrator)
}

// create makes an account from the console.
func (f *fixture) create(t testing.TB, name, password string, role Role) Account {
	t.Helper()
	a, err := f.Create(NewAccount{Name: name, Password: password, Role: role}, Actor{})
	if err != nil {
		t.Fatalf("Create(%s): %v", name, err)
	}
	return a
}

// tick is a clock that advances by a second at every reading, for tests that
// need distinct times without a bubble.
func tick() func() time.Time {
	var n atomic.Int64
	return func() time.Time { return time.Unix(1_700_000_000+n.Add(1), 0) }
}
