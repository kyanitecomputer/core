// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package session is the one table of the open sessions of a device, for
// every surface that has them, such as Redfish and the web UI.
//
// A session belongs to an account of an identity.Store. It ends when it was
// not used for the time of the account policy, when it is older than
// [Config.Lifetime], when it is ended, and when its account is deleted,
// disabled, or gets another password or role. The session that changed the
// password of its own account stays. Sessions are in RAM only: a restart
// ends them all.
//
// A login never fails because the table is full. An account that has its
// most sessions loses the one it has not used for the longest time. When the
// table is full, the account with the most sessions loses one that way, the
// new one counted, and of several such accounts the one with the lowest role.
// As the table holds at least as many sessions as there can be accounts,
// that account has two or more: nobody loses the last session to someone
// else, and whoever has one valid account cannot keep an administrator out.
//
// The client gets a token of 256 random bits, of which the table keeps only
// the SHA-256.
package session

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"src.kyanite.computer/core/identity"
)

// Defaults of Config.
const (
	DefaultMaxSessions   = 32
	DefaultMaxPerAccount = 8
	DefaultLifetime      = 12 * time.Hour
)

// Kind is the surface a session was opened on. A token is only good for the
// kind it was made for: a browser sends its cookie by itself, and a request to
// Redfish must not pass with it.
type Kind string

// The kinds of sessions.
const (
	Redfish Kind = "redfish"
	Web     Kind = "web"
)

// Session is a copy of an open session.
type Session struct {
	// ID names the session. It is not secret and does not authenticate.
	ID      string
	Account string
	Kind    Kind
	// Source is the address the login came from.
	Source string
	// Created and LastUsed are for display, by the clock of the device,
	// which may be set while the session is open. No limit depends on them.
	Created, LastUsed time.Time
	// Left is how much of Config.Lifetime was left when the table returned
	// the Session.
	Left time.Duration
}

// Accounts are the accounts that have the sessions: an identity.Store.
type Accounts interface {
	Get(name string) (identity.Account, bool)
	Policy() identity.Policy
	Subscribe(fn func(identity.Change)) (cancel func())
	MaxAccounts() int
}

// Config configures a Table.
type Config struct {
	// Accounts are the accounts of the sessions. Required.
	Accounts Accounts
	// MaxSessions is how many sessions are open at most, and MaxPerAccount
	// how many of one account: DefaultMaxSessions and DefaultMaxPerAccount.
	// MaxSessions may not be less than the accounts there can be.
	MaxSessions   int
	MaxPerAccount int
	// Lifetime ends a session that is used all the time: DefaultLifetime.
	// How long an unused one stays is the SessionTimeout of the policy.
	Lifetime time.Duration
	// Now is the clock of the times that are displayed and logged. Default
	// time.Now.
	Now func() time.Time
	// Audit gets an event for each session that someone else than its owner
	// ended. It is called with the table unlocked and must not block for long.
	// Default none.
	Audit func(identity.Event)
}

// DefaultConfig returns the configuration with its defaults and no Accounts.
func DefaultConfig() Config {
	return Config{
		MaxSessions:   DefaultMaxSessions,
		MaxPerAccount: DefaultMaxPerAccount,
		Lifetime:      DefaultLifetime,
		Now:           time.Now,
	}
}

// Normalize fills the unset fields with their defaults and reports whether
// the configuration is usable.
func (c *Config) Normalize() error {
	d := DefaultConfig()
	c.MaxSessions = cmp.Or(c.MaxSessions, d.MaxSessions)
	c.MaxPerAccount = cmp.Or(c.MaxPerAccount, d.MaxPerAccount)
	c.Lifetime = cmp.Or(c.Lifetime, d.Lifetime)
	if c.Now == nil {
		c.Now = d.Now
	}
	if c.Audit == nil {
		c.Audit = func(identity.Event) {}
	}
	switch {
	case c.Accounts == nil:
		return errors.New("session: no Accounts")
	case c.MaxPerAccount < 1 || c.MaxPerAccount > c.MaxSessions || c.Lifetime < 0:
		return errors.New("session: limits out of range")
	case c.MaxSessions < c.Accounts.MaxAccounts():
		return fmt.Errorf("session: %d sessions for %d accounts: a login could end the only session of another account",
			c.MaxSessions, c.Accounts.MaxAccounts())
	}
	return nil
}

// Table holds the open sessions. It is safe for concurrent use.
//
// A session is checked when a request comes in, not while the response is
// written. Whoever writes one for long, such as an event stream or a
// console, has to check the session again from time to time, or be told when
// it ends: otherwise the response outlasts it.
type Table struct {
	cfg    Config
	start  time.Time // of the monotonic clock
	cancel func()

	// mu may be held while the accounts are asked, but they call the table
	// only when they are unlocked.
	mu   sync.Mutex
	open []*entry // in the order they were opened
}

type digest = [sha256.Size]byte

type entry struct {
	Session
	token digest
	gen   uint64 // of the account
	// opened and used are times of Table.clock.
	opened, used time.Duration
}

// New returns an empty Table.
func New(cfg Config) (*Table, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	t := &Table{cfg: cfg, start: time.Now()}
	t.cancel = cfg.Accounts.Subscribe(t.changed)
	return t, nil
}

// Close stops the table from following the accounts. It is not usable after.
func (t *Table) Close() { t.cancel() }

// clock returns the time of the limits. It is monotonic, so that setting the
// clock of the device neither ends nor prolongs a session.
func (t *Table) clock() time.Duration { return time.Since(t.start) }

// Login is a login that opens a session.
type Login struct {
	// Account is the account as identity.Store.Authenticate returned it.
	Account identity.Account
	Kind    Kind
	Source  string
	// Replaces is the token of a session of the same Kind that the client
	// brought and that the new one replaces, if it is still open.
	Replaces string
}

// Open opens a session and returns it with its token. It fails with
// identity.ErrSuperseded if the account changed since the password was
// checked, and never because there are too many sessions.
func (t *Table) Open(l Login) (Session, string, error) {
	var secret [32]byte
	var id [8]byte
	_, _ = rand.Read(secret[:])
	_, _ = rand.Read(id[:])
	token := hex.EncodeToString(secret[:])

	s, displaced, err := t.add(l, hex.EncodeToString(id[:]), sha256.Sum256([]byte(token)))
	if err != nil {
		return Session{}, "", err
	}
	if displaced != nil {
		t.ended(displaced.Account, identity.Actor{Name: s.Account, Source: s.Source},
			fmt.Sprintf("session %s displaced by a new login", displaced.ID))
	}
	return s, token, nil
}

func (t *Table) add(l Login, id string, token digest) (s Session, displaced *entry, err error) {
	defer t.lock()()
	// Under the lock: a change that is saved after this waits in changed for
	// the lock, and then finds the new session.
	acc, ok := t.cfg.Accounts.Get(l.Account.Name)
	if !ok || !acc.Enabled || acc.Gen != l.Account.Gen {
		return Session{}, nil, identity.ErrSuperseded
	}
	if old := t.byToken(l.Replaces, l.Kind); old != nil {
		t.remove(old)
	}
	if displaced = t.victim(acc.Name); displaced != nil {
		t.remove(displaced)
	}
	now, wall := t.clock(), t.cfg.Now()
	e := &entry{
		ID: id, Account: acc.Name, Kind: l.Kind, Source: strings.Clone(l.Source), Created: wall, LastUsed: wall,
		token: token, gen: acc.Gen, opened: now, used: now,
	}
	t.open = append(t.open, e)
	return t.copy(e), displaced, nil
}

// victim returns the session that has to end for another one of the account
// named name, or nil if there is room. t.mu must be held.
func (t *Table) victim(name string) *entry {
	count := map[string]int{}
	for _, e := range t.open {
		count[e.Account]++
	}
	if count[name] < t.cfg.MaxPerAccount && len(t.open) < t.cfg.MaxSessions {
		return nil
	}
	if count[name] < t.cfg.MaxPerAccount {
		count[name]++
		most := 0
		for _, n := range count {
			most = max(most, n)
		}
		name = ""
		lowest := -1
		for _, e := range t.open {
			if count[e.Account] != most {
				continue
			}
			if r := t.rank(e.Account); r > lowest || r == lowest && e.used < t.oldest(name).used {
				name, lowest = e.Account, r
			}
		}
	}
	return t.oldest(name)
}

// rank returns how low the role of the account is, 0 for the highest.
func (t *Table) rank(name string) int {
	acc, ok := t.cfg.Accounts.Get(name)
	if i := slices.Index(identity.Roles(), acc.Role); ok && i >= 0 {
		return i
	}
	return len(identity.Roles())
}

// oldest returns the session of the account that was not used for the
// longest time. t.mu must be held.
func (t *Table) oldest(name string) *entry {
	var o *entry
	for _, e := range t.open {
		if e.Account == name && (o == nil || e.used < o.used) {
			o = e
		}
	}
	return o
}

// Authenticate returns the open session of kind k with the token, and its
// account as it is now, and counts as a use of the session.
func (t *Table) Authenticate(token string, k Kind) (Session, identity.Account, bool) {
	unlock := t.lock()
	e := t.byToken(token, k)
	if e == nil {
		unlock()
		return Session{}, identity.Account{}, false
	}
	// The use is when the request came in, however long the accounts take.
	now, wall := t.clock(), t.cfg.Now()
	for {
		name, gen := e.Account, e.gen
		t.mu.Unlock()
		// Unlocked, as the accounts may be waiting for the flash.
		acc, ok := t.cfg.Accounts.Get(name)
		t.mu.Lock()
		switch {
		case !ok || !acc.Enabled || !slices.Contains(t.open, e):
			t.mu.Unlock()
			return Session{}, identity.Account{}, false
		case acc.Gen == e.gen:
			defer t.mu.Unlock()
			if now >= e.used {
				e.used, e.LastUsed = now, wall
			}
			return t.copy(e), acc, true
		case gen == e.gen:
			// Refused but not ended: the change may be one of the password by
			// this session, which changed is about to keep.
			t.mu.Unlock()
			return Session{}, identity.Account{}, false
		}
	}
}

// Get returns the open session with the ID. It is not a use of the session.
func (t *Table) Get(id string) (Session, bool) {
	defer t.lock()()
	if e := t.byID(id); e != nil {
		return t.copy(e), true
	}
	return Session{}, false
}

// List returns the open sessions, the oldest first.
func (t *Table) List() []Session {
	defer t.lock()()
	out := make([]Session, len(t.open))
	for i, e := range t.open {
		out[i] = t.copy(e)
	}
	return out
}

// End ends the session with the ID for by, and reports whether it was open.
// Whether by may do that is for the caller to decide.
func (t *Table) End(id string, by identity.Actor) bool {
	unlock := t.lock()
	e := t.byID(id)
	if e != nil {
		t.remove(e)
	}
	unlock()
	if e != nil && by.Name != e.Account {
		t.ended(e.Account, by, fmt.Sprintf("session %s ended", e.ID))
	}
	return e != nil
}

// EndToken ends the session of kind k with the token, as a logout does, and
// reports whether it was open.
func (t *Table) EndToken(token string, k Kind) bool {
	defer t.lock()()
	e := t.byToken(token, k)
	if e != nil {
		t.remove(e)
	}
	return e != nil
}

// changed ends the sessions that an account had before a change, except the
// one that gave its own account a new password, also if the same change gave
// it another role: Authenticate returns the new one.
func (t *Table) changed(c identity.Change) {
	unlock := t.lock()
	// As it is now: another change may have been made, and even told, since.
	acc, ok := t.cfg.Accounts.Get(c.Name)
	own := c.Password && c.By.Name == c.Name && c.By.Gen == c.Previous
	n := 0
	t.open = slices.DeleteFunc(t.open, func(e *entry) bool {
		// A later Gen is not for this change to judge: the one that ends it
		// is told as well, and may be about to keep the session.
		if e.Account != c.Name || e.gen != c.Previous {
			return false
		}
		if own && e.ID == c.By.Session && ok && acc.Enabled && acc.Gen == c.Gen {
			e.gen = c.Gen
			return false
		}
		n++
		return true
	})
	unlock()
	if n > 0 {
		t.ended(c.Name, c.By, fmt.Sprintf("account changed, %d ended", n))
	}
}

// ended reports sessions of the account that by ended. t.mu must not be held.
func (t *Table) ended(account string, by identity.Actor, detail string) {
	t.cfg.Audit(identity.Event{
		Time: t.cfg.Now(), Kind: identity.EventSessionEnded,
		Actor: by.Name, Subject: account, Source: by.Source, Detail: detail,
	})
}

// lock locks the table, ends the sessions whose time is over, and returns the
// function that unlocks it.
func (t *Table) lock() (unlock func()) {
	// Before the lock, as the accounts may be waiting for the flash.
	idle := t.cfg.Accounts.Policy().SessionTimeout
	t.mu.Lock()
	now := t.clock()
	t.open = slices.DeleteFunc(t.open, func(e *entry) bool {
		return now-e.used >= idle || now-e.opened >= t.cfg.Lifetime
	})
	return t.mu.Unlock
}

// byToken returns the open session of kind k with the token, or nil. t.mu
// must be held.
func (t *Table) byToken(token string, k Kind) *entry {
	if !validToken(token) {
		return nil
	}
	h := sha256.Sum256([]byte(token))
	for _, e := range t.open {
		if e.token == h && e.Kind == k {
			return e
		}
	}
	return nil
}

func (t *Table) byID(id string) *entry {
	for _, e := range t.open {
		if e.ID == id {
			return e
		}
	}
	return nil
}

func (t *Table) remove(e *entry) {
	t.open = slices.DeleteFunc(t.open, func(o *entry) bool { return o == e })
}

func (t *Table) copy(e *entry) Session {
	s := e.Session
	s.Left = max(0, t.cfg.Lifetime-(t.clock()-e.opened))
	return s
}

// validToken reports whether s has the form of a token: 64 lowercase hex
// digits. A client may send anything, which is not worth a hash.
func validToken(s string) bool {
	return len(s) == 2*sha256.Size && strings.Trim(s, "0123456789abcdef") == ""
}
