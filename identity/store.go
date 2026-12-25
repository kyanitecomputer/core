// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package identity is the one account store of a device: every surface that
// has users, such as Redfish, the web UI and SSH, checks them against it and
// changes them through it, so that what they allow cannot drift apart.
//
// An account has a name, one of three fixed roles, an argon2id password hash,
// and flags (enabled, password must change). Passwords follow one policy: 12
// to 128 characters, no rules about which, not the user name and not a common
// password. A password set by an administrator for someone else must be
// changed by its owner. At most 32 accounts exist, and the last enabled
// Administrator cannot be deleted, disabled or demoted.
//
// Failed logins slow down further ones with the same user name and from the
// same address, with a delay that doubles up to a cap. The delay of the name
// does not hold for the addresses the account logged in from in the last week,
// so that others cannot keep its owner out there; about 20 addresses that
// guess all the time do keep him out everywhere else. A lockout, which holds
// for every address, exists only if an administrator turns it on in the Policy,
// as Redfish's AccountService allows. The state of this is in RAM: after a
// restart no address is known.
//
// Every account is one record in a [Storage], replaced whole, so that a
// change either happens or does not, also when power fails. The format is
// versioned and has room for what comes later: SSH keys, passkeys, OIDC and
// LDAP links.
//
// Anything that keeps something for an account, such as a session, holds its
// [Account.Gen] and ends when it changes, which [Store.Subscribe] tells.
// Logins and changes are reported as audit [Event]s to the sink of the
// [Config], which never gets a password or a hash.
package identity

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Defaults of Config.
const (
	DefaultMaxAccounts = 32
	// DefaultMaxRecord keeps a record in one 4096-byte unit of the flash
	// journal with the header and the key of Scree (12 + 14 + 29 bytes), and
	// takes 8 RSA-2048 keys with long comments.
	DefaultMaxRecord = 3584
	DefaultHashSlots = 2
	DefaultHashQueue = 8
	DefaultHashWait  = 5 * time.Second
	// DefaultFailureMemory is how long after its last failure a user name or
	// an address is forgotten.
	DefaultFailureMemory = 15 * time.Minute
	DefaultMaxTracked    = 512
)

// Config configures a Store.
type Config struct {
	// Storage keeps the records. Required.
	Storage Storage
	// Hasher makes and checks the password hashes. Required.
	Hasher Hasher
	// Now is the clock. Default time.Now. Failed logins are timed with it
	// too, so it should be monotonic: a time.Now.
	Now func() time.Time
	// Audit gets the events. It is called after the change it reports,
	// without the store locked, and must not block for long. Default none.
	Audit func(Event)

	// BeginErase, if set, is called before the hash of a password is replaced
	// in Storage or removed from it, and what it returns after that: flash may
	// keep the old one readable, and offline a weak password can be guessed
	// from it. It is called with the store locked and must not block or call
	// it. Begin of a cfgstore.Eraser is made for this.
	//
	// The erase itself comes later, but keeps the flash busy for seconds. A
	// change of an account that comes then waits for a part of it with the store
	// locked, and all logins wait with it.
	BeginErase func() (end func())

	// MaxAccounts and MaxRecord (in bytes, of an account) are the limits of
	// the model; the defaults are DefaultMaxAccounts and DefaultMaxRecord.
	MaxAccounts int
	MaxRecord   int

	// HashSlots passwords are hashed at a time, as each takes memory and a
	// core: DefaultHashSlots. HashQueue more may wait for one for HashWait
	// before they fail with ErrBusy. The addresses they come from take turns,
	// and the one with the most waiting gives way when the queue is full.
	HashSlots int
	HashQueue int
	HashWait  time.Duration

	// AccountBackoff and SourceBackoff slow down the logins after failed
	// ones, per user name (apart for each address its account is known from)
	// and per source address. The defaults allow a few
	// typos: 3 free failures and a second doubling up to 15 seconds per user
	// name, and 5 and up to 5 minutes per address.
	AccountBackoff Backoff
	SourceBackoff  Backoff
	// FailureMemory is how long the failures of a user name or an address are
	// counted after the last one: DefaultFailureMemory. At most MaxTracked
	// of each are kept: DefaultMaxTracked.
	FailureMemory time.Duration
	MaxTracked    int
}

// DefaultConfig returns the configuration with its defaults and no Storage or
// Hasher.
func DefaultConfig() Config {
	return Config{
		Now:            time.Now,
		MaxAccounts:    DefaultMaxAccounts,
		MaxRecord:      DefaultMaxRecord,
		HashSlots:      DefaultHashSlots,
		HashQueue:      DefaultHashQueue,
		HashWait:       DefaultHashWait,
		AccountBackoff: Backoff{Free: 3, Base: time.Second, Max: 15 * time.Second},
		SourceBackoff:  Backoff{Free: 5, Base: time.Second, Max: 5 * time.Minute},
		FailureMemory:  DefaultFailureMemory,
		MaxTracked:     DefaultMaxTracked,
	}
}

// Normalize fills the unset fields with their defaults and reports whether
// the configuration is usable.
func (c *Config) Normalize() error {
	d := DefaultConfig()
	if c.Now == nil {
		c.Now = d.Now
	}
	c.MaxAccounts = cmp.Or(c.MaxAccounts, d.MaxAccounts)
	c.MaxRecord = cmp.Or(c.MaxRecord, d.MaxRecord)
	c.HashSlots = cmp.Or(c.HashSlots, d.HashSlots)
	c.HashQueue = cmp.Or(c.HashQueue, d.HashQueue)
	c.HashWait = cmp.Or(c.HashWait, d.HashWait)
	c.AccountBackoff = cmp.Or(c.AccountBackoff, d.AccountBackoff)
	c.SourceBackoff = cmp.Or(c.SourceBackoff, d.SourceBackoff)
	c.FailureMemory = cmp.Or(c.FailureMemory, d.FailureMemory)
	c.MaxTracked = cmp.Or(c.MaxTracked, d.MaxTracked)
	switch {
	case c.Storage == nil:
		return errors.New("identity: no Storage")
	case c.Hasher == nil:
		return errors.New("identity: no Hasher")
	case c.MaxAccounts < 1 || c.MaxAccounts > 256 || c.MaxRecord < 256 || c.MaxRecord > maxRecord:
		return errors.New("identity: limits out of range")
	case c.HashSlots < 1 || c.HashQueue < 0 || c.HashWait < 0 || c.MaxTracked < 1 || c.FailureMemory < 0:
		return errors.New("identity: hashing or failure limits out of range")
	}
	for _, b := range []Backoff{c.AccountBackoff, c.SourceBackoff} {
		if b.Free < 0 || b.Base <= 0 || b.Max < b.Base {
			return errors.New("identity: bad Backoff")
		}
	}
	return nil
}

// Store is the account store. It is safe for concurrent use.
type Store struct {
	cfg   Config
	slots *slots

	mu       sync.Mutex
	accts    map[string]*acct // records are replaced, never changed
	damaged  []string         // keys of records that could not be read
	policy   Policy
	throttle *throttle
	lockedAt map[string]time.Time // when failed logins last locked an account
	fake     string               // the hash checked for unknown names
	// ownChanges is until when the changes of its own password use up the
	// OwnChangeBurst of an account.
	ownChanges map[string]time.Time
	// rehashAfter is when a login may try to save a new hash again after
	// saving one failed.
	rehashAfter time.Time
	subs        []*func(Change) // replaced, never changed
}

// An account may change its own password OwnChangeBurst times at once and then
// every OwnChangeInterval, as each time writes to the flash. The change that
// Account.MustChange asks for is always possible and does not count, nor does
// one by another Administrator or the console.
const (
	OwnChangeBurst    = 4
	OwnChangeInterval = 15 * time.Minute
)

// rehashCooldown is how long logins do not save a new hash after saving one
// failed: each try costs a hash and a write.
const rehashCooldown = 5 * time.Minute

// New returns the store of the accounts in cfg.Storage. A record that cannot
// be read does not stop it, see Damaged: an account is missing, and instead of
// the policy the default one holds with Basic disabled. An error is a Storage
// that cannot be read.
func New(cfg Config) (*Store, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	s := &Store{
		cfg:      cfg,
		slots:    newSlots(cfg.HashSlots, cfg.HashQueue),
		accts:    map[string]*acct{},
		policy:   DefaultPolicy(),
		throttle: newThrottle(cfg),
		lockedAt: map[string]time.Time{},

		ownChanges: map[string]time.Time{},
	}
	recs, err := cfg.Storage.Load()
	if err != nil {
		return nil, fmt.Errorf("identity: load: %w", err)
	}
	for _, key := range slices.Sorted(maps.Keys(recs)) {
		switch {
		case key == PolicyKey:
			p, err := decodePolicy(recs[key])
			if err != nil {
				s.damaged = append(s.damaged, key)
				s.policy.Basic = BasicDisabled // it may have been
				continue
			}
			s.policy = p
		case isAccountKey(key):
			a, err := decodeAccount(recs[key])
			if err != nil || accountKey(a.Name) != key {
				s.damaged = append(s.damaged, key)
				continue
			}
			s.accts[a.Name] = a
		}
	}
	return s, nil
}

// nameHash returns the part of the key of an account that depends on its
// name.
func nameHash(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:12])
}

// Damaged returns the keys of the stored records that could not be read, and
// that a version of the store that understands them may still read: they
// are left as they are until RemoveDamaged, or for PolicyKey UpdatePolicy.
func (s *Store) Damaged() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.damaged)
}

// RemoveDamaged removes the records that could not be read, so that their
// accounts can be created again, and returns how many it removed. That of the
// policy it replaces with the policy in force: without one Basic would be
// enabled at the next start.
func (s *Store) RemoveDamaged() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.damaged, isAccountKey) {
		defer s.beginErase()()
	}
	for i, key := range s.damaged {
		var err error
		if key == PolicyKey {
			err = s.cfg.Storage.Put(key, s.policy.encode())
		} else {
			err = s.cfg.Storage.Delete(key)
		}
		if err != nil {
			s.damaged = s.damaged[i:]
			return i, err
		}
	}
	n := len(s.damaged)
	s.damaged = nil
	return n, nil
}

// Policy returns the policy of the store.
func (s *Store) Policy() Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy
}

// List returns the accounts, the oldest first.
func (s *Store) List() []Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Account, 0, len(s.accts))
	for _, a := range s.accts {
		out = append(out, a.Account.clone())
	}
	slices.SortFunc(out, func(a, b Account) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// Get returns the account named name.
func (s *Store) Get(name string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.accts[name]; a != nil {
		return a.Account.clone(), true
	}
	return Account{}, false
}

// MaxAccounts returns how many accounts the store holds at most: those of the
// Config, or more if it loaded more.
func (s *Store) MaxAccounts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(s.cfg.MaxAccounts, len(s.accts))
}

// HasEnabledAdmin reports whether an enabled Administrator exists, which is
// what network management waits for.
func (s *Store) HasEnabledAdmin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return adminCount(s.accts) > 0
}

func adminCount(m map[string]*acct) int {
	n := 0
	for _, a := range m {
		if a.Enabled && a.Role == Administrator {
			n++
		}
	}
	return n
}

// Locked reports whether failed logins have locked the user name, which only
// happens when the policy has a LockoutThreshold.
func (s *Store) Locked(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.throttle.locked(name, s.cfg.Now())
}

func newGen() uint64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])
		if g := binary.BigEndian.Uint64(b[:]); g != 0 {
			return g
		}
	}
}
