// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Actor is who asks for a change, for the store to check what they may do and
// to name them in the audit log.
type Actor struct {
	// Name is the account that makes the change. Empty is the console of the
	// device, or the system itself, which may do everything: whoever is
	// there has physical access.
	Name string
	// Gen, if not zero, is the Gen the account had when the request was
	// authenticated; the change fails with ErrSuperseded if it has another by
	// the time it is made, as the account was deleted, got another password
	// or role, or was disabled.
	Gen uint64
	// Source is the address the request came from, for the audit log.
	Source string
	// Session is the ID of the session the request came in, empty if none:
	// it outlasts a change of the password of its own account.
	Session string
}

// Change tells what keeps something for an account, such as sessions, that
// the account got another Gen or was deleted.
type Change struct {
	Name string
	// Previous is the Gen before the change, and Gen the one after it, zero
	// for a deleted account.
	Previous, Gen uint64
	// Password says that the account got a new password.
	Password bool
	By       Actor
}

// Subscribe has fn called after every change that ends what was made for an
// account before: it was saved, the store is unlocked, and the call that
// made it waits for fn. Changes made at the same time may be told in any
// order, so fn should ask the store for the account as it is. It must not
// make a change itself. cancel ends the subscription.
func (s *Store) Subscribe(fn func(Change)) (cancel func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := &fn
	s.subs = append(slices.Clone(s.subs), sub)
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.subs = slices.DeleteFunc(slices.Clone(s.subs), func(o *func(Change)) bool { return o == sub })
	}
}

// authorize reports whether by may change the account named target: an
// Administrator may change any, others only their own when own says so. s.mu
// must be held.
func (s *Store) authorize(by Actor, target string, own bool) error {
	if by.Name == "" {
		return nil
	}
	a := s.accts[by.Name]
	switch {
	case a == nil || !a.Enabled || by.Gen != 0 && a.Gen != by.Gen:
		return ErrSuperseded
	case a.Role == Administrator, own && by.Name == target:
		return nil
	}
	return ErrForbidden
}

// pending is what a change reports once the store is unlocked again.
type pending struct {
	events []Event
	change *Change
}

func (s *Store) event(p *pending, kind EventKind, by Actor, subject, detail string) {
	p.events = append(p.events, Event{
		Time: s.cfg.Now(), Kind: kind, Actor: by.Name, Subject: subject, Source: by.Source, Detail: detail,
	})
}

// flush reports what a change made. s.mu must not be held.
func (s *Store) flush(p *pending) {
	if s.cfg.Audit != nil {
		for _, e := range p.events {
			s.cfg.Audit(e)
		}
	}
	if p.change == nil {
		return
	}
	s.mu.Lock()
	subs := s.subs
	s.mu.Unlock()
	for _, fn := range subs {
		(*fn)(*p.change)
	}
}

// save writes a to the storage. s.mu must be held.
func (s *Store) save(a *acct) error {
	rec := a.encode()
	if len(rec) > s.cfg.MaxRecord {
		return fmt.Errorf("%w: the record of the account would be %d bytes, the most is %d", ErrLimit, len(rec), s.cfg.MaxRecord)
	}
	return s.cfg.Storage.Put(accountKey(a.Name), rec)
}

// beginErase tells that a password hash is about to leave the storage, and
// returns what to call once it did. s.mu must be held.
func (s *Store) beginErase() (end func()) {
	if s.cfg.BeginErase == nil {
		return func() {}
	}
	return s.cfg.BeginErase()
}

// hashPassword hashes a new password in one of the slots of the logins.
func (s *Store) hashPassword(password string, by Actor) (string, error) {
	from := SourceKey(by.Source)
	if err := s.slots.acquire(from, s.cfg.HashWait); err != nil {
		return "", err
	}
	defer s.slots.release(from)
	return s.cfg.Hasher.Hash(password)
}

func notFound(name string) error {
	return fmt.Errorf("%w: the account %q", ErrNotFound, printableName(name))
}

// NewAccount describes an account to create.
type NewAccount struct {
	Name     string
	Password string
	Role     Role
	// Disabled creates the account disabled.
	Disabled bool
	// MustChange says whether the password must be changed at the first
	// login; when nil it must be if someone other than the console makes it.
	MustChange *bool
}

// Create adds an account, which only an Administrator or the console may do.
// The password is hashed in one of the slots of the logins, so Create fails
// with ErrBusy when too many wait for one.
func (s *Store) Create(n NewAccount, by Actor) (Account, error) {
	if err := ValidName(n.Name); err != nil {
		return Account{}, err
	}
	if !n.Role.Valid() {
		return Account{}, invalidf("the role must be Administrator, Operator or ReadOnly")
	}
	s.mu.Lock()
	err := s.canCreate(n, by)
	s.mu.Unlock()
	if err != nil {
		return Account{}, err
	}
	hash, err := s.hashPassword(n.Password, by)
	if err != nil {
		return Account{}, err
	}
	var p pending
	a, err := func() (Account, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.canCreate(n, by); err != nil {
			return Account{}, err
		}
		now := s.cfg.Now()
		rec := &acct{hash: hash,
			Name: n.Name, Role: n.Role, Enabled: !n.Disabled, Gen: newGen(), Created: now, PasswordChanged: now,
			MustChange: by.Name != ""}
		if n.MustChange != nil {
			rec.MustChange = *n.MustChange
		}
		if err := s.save(rec); err != nil {
			return Account{}, err
		}
		s.accts[n.Name] = rec
		s.event(&p, EventAccountCreated, by, n.Name, "role="+string(n.Role))
		return rec.Account.clone(), nil
	}()
	s.flush(&p)
	return a, err
}

// canCreate checks what can be checked of a creation without hashing the
// password. s.mu must be held.
func (s *Store) canCreate(n NewAccount, by Actor) error {
	if err := s.authorize(by, n.Name, false); err != nil {
		return err
	}
	switch {
	case s.accts[n.Name] != nil:
		return fmt.Errorf("%w: %q", ErrExists, printableName(n.Name))
	case slices.Contains(s.damaged, accountKey(n.Name)):
		return ErrDamaged
	case len(s.accts) >= s.cfg.MaxAccounts:
		return fmt.Errorf("%w: at most %d accounts", ErrLimit, s.cfg.MaxAccounts)
	}
	return s.policy.CheckPassword(n.Name, n.Password)
}

// Edit says what to change of an account: what is not nil.
type Edit struct {
	Role    *Role
	Enabled *bool
	// Password is the new password. The old one is not asked for; see
	// ChangePassword for that.
	Password *string
	// MustChange sets the flag. When nil, a new Password sets it if someone
	// other than its owner or the console sets it, and clears it if the
	// owner does.
	MustChange *bool
	// Unlock forgets the failed logins of the user name, and ends its lockout.
	Unlock bool
}

// Update changes an account and returns it before and after. An
// Administrator may change any account in every way; others only the password
// of their own. All of it changes or none, and the last enabled Administrator
// stays one. A new password is hashed in one of the slots of the logins, so
// Update fails with ErrBusy when too many wait for one.
//
// While MustChange is set, only another password ends it for the account
// itself, whatever its role: the one it has fails with ErrInvalid, as who set
// it would keep access, and clearing the flag alone with ErrForbidden. No
// other change compares the passwords. An account that changes its own password
// more often than OwnChangeBurst allows gets a *ThrottledError.
func (s *Store) Update(name string, e Edit, by Actor) (before, after Account, err error) {
	if e.Role != nil && !e.Role.Valid() {
		return Account{}, Account{}, invalidf("the role must be Administrator, Operator or ReadOnly")
	}
	own := e.Role == nil && e.Enabled == nil && e.MustChange == nil && !e.Unlock
	var hash string
	compared := false
	if e.Password != nil {
		var old string
		s.mu.Lock()
		err := s.canUpdate(name, e, by, own)
		if err == nil && s.owesChange(name, by) {
			old, compared = s.accts[name].hash, true
		}
		s.mu.Unlock()
		if err != nil {
			return Account{}, Account{}, err
		}
		if compared {
			if err := s.differs(old, *e.Password, by); err != nil {
				return Account{}, Account{}, err
			}
		}
		if hash, err = s.hashPassword(*e.Password, by); err != nil {
			return Account{}, Account{}, err
		}
	}
	var p pending
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		err = s.canUpdate(name, e, by, own)
		if err == nil && e.Password != nil && !compared && s.owesChange(name, by) {
			err = ErrSuperseded // the flag was set meanwhile
		}
		if err == nil {
			before, after, err = s.apply(&p, name, e, hash, by)
		}
	}()
	s.flush(&p)
	return before, after, err
}

func (s *Store) canUpdate(name string, e Edit, by Actor, own bool) error {
	if err := s.authorize(by, name, own); err != nil {
		return err
	}
	if s.accts[name] == nil {
		return notFound(name)
	}
	if e.Password != nil {
		if err := s.policy.CheckPassword(name, *e.Password); err != nil {
			return err
		}
		if s.countsAsOwn(name, by) {
			full := s.ownChanges[name].Add(-(OwnChangeBurst - 1) * OwnChangeInterval)
			if wait := full.Sub(s.cfg.Now()); wait > 0 {
				return &ThrottledError{RetryAfter: wait, changes: true}
			}
		}
		return nil
	}
	if e.MustChange != nil && !*e.MustChange && s.owesChange(name, by) {
		return fmt.Errorf("%w: the password must be changed", ErrForbidden)
	}
	return nil
}

// countsAsOwn reports whether a new password of the account named name that by
// sets counts for OwnChangeBurst. s.mu must be held.
func (s *Store) countsAsOwn(name string, by Actor) bool {
	return by.Name == name && !s.owesChange(name, by)
}

// owesChange reports whether by is the account named name and must change its
// password. s.mu must be held.
func (s *Store) owesChange(name string, by Actor) bool {
	return by.Name != "" && by.Name == name && s.accts[name].MustChange
}

// differs fails with ErrInvalid if password is the one of hash.
func (s *Store) differs(hash, password string, by Actor) error {
	from := SourceKey(by.Source)
	if err := s.slots.acquire(from, s.cfg.HashWait); err != nil {
		return err
	}
	defer s.slots.release(from)
	if s.cfg.Hasher.Verify(hash, password) {
		return invalidf("the password must be changed: the new one is the one the account has")
	}
	return nil
}

// apply makes the change e of the account named name, which canUpdate
// allowed. s.mu must be held.
func (s *Store) apply(p *pending, name string, e Edit, hash string, by Actor) (before, after Account, err error) {
	old := s.accts[name]
	n := *old
	var details []string
	if e.Role != nil && *e.Role != n.Role {
		n.Role = *e.Role
		details = append(details, "role="+string(n.Role))
	}
	if e.Enabled != nil && *e.Enabled != n.Enabled {
		n.Enabled = *e.Enabled
		details = append(details, fmt.Sprintf("enabled=%t", n.Enabled))
	}
	if e.Password != nil {
		n.hash, n.PasswordChanged = hash, s.cfg.Now()
	}
	if want := s.mustChange(e, name, by); want != n.MustChange {
		n.MustChange = want
		details = append(details, fmt.Sprintf("must-change=%t", want))
	}
	same := n.Role == old.Role && n.Enabled == old.Enabled
	if e.Password != nil || !same {
		n.Gen = newGen()
	}
	list := with(s.accts, name, &n)
	if adminCount(s.accts) > 0 && adminCount(list) == 0 {
		return Account{}, Account{}, ErrLastAdmin
	}
	if e.Password != nil {
		defer s.beginErase()()
	}
	if e.Password != nil || len(details) > 0 {
		if err := s.save(&n); err != nil {
			return Account{}, Account{}, err
		}
		if e.Password != nil && s.countsAsOwn(name, by) {
			from := s.cfg.Now()
			if t := s.ownChanges[name]; t.After(from) {
				from = t
			}
			s.ownChanges[name] = from.Add(OwnChangeInterval)
		}
		s.accts[name] = &n
		if n.Gen != old.Gen {
			keep := ""
			if by.Name == name && same {
				keep = by.Source
			}
			s.throttle.forgetKnown(old.Name, keep, s.cfg.Now())
			p.change = &Change{Name: old.Name, Previous: old.Gen, Gen: n.Gen, Password: e.Password != nil, By: by}
		}
	}
	if e.Password != nil {
		s.event(p, EventPasswordChanged, by, name, "")
	}
	if len(details) > 0 {
		s.event(p, EventAccountChanged, by, name, strings.Join(details, " "))
	}
	if e.Unlock {
		s.throttle.forget(name)
		s.event(p, EventUnlocked, by, name, "")
	}
	return old.Account.clone(), n.Account.clone(), nil
}

// mustChange returns the value of the flag after e is made to the account
// named name.
func (s *Store) mustChange(e Edit, name string, by Actor) bool {
	switch {
	case e.MustChange != nil:
		return *e.MustChange
	case e.Password != nil:
		return by.Name != "" && by.Name != name
	}
	return s.accts[name].MustChange
}

// with returns the accounts with the one named name replaced by a, or
// removed if a is nil, to see what they would be.
func with(m map[string]*acct, name string, a *acct) map[string]*acct {
	out := make(map[string]*acct, len(m))
	maps.Copy(out, m)
	if a == nil {
		delete(out, name)
	} else {
		out[name] = a
	}
	return out
}

// ChangePassword gives the account by.Name the password to, if from is its
// password as the owner knows it. A failure counts as a failed login from
// by.Source, and is delayed like one, so that whoever has only a session cannot
// guess the password. The new password is the owner's own, so it need not be
// changed.
func (s *Store) ChangePassword(from, to string, by Actor) error {
	acc, err := s.Authenticate(by.Name, from, by.Source)
	if errors.Is(err, ErrInvalidLogin) {
		// Also what a login gets whose account changed during the check.
		acc, _ = s.Get(by.Name)
	} else if err != nil {
		return err
	}
	if by.Gen != 0 && acc.Gen != by.Gen {
		return ErrSuperseded
	}
	if err != nil {
		return err
	}
	by.Gen = acc.Gen
	_, _, err = s.Update(by.Name, Edit{Password: &to}, by)
	return err
}

// Delete removes the account named name, which only an Administrator or the
// console may do, unless it is the last enabled Administrator.
func (s *Store) Delete(name string, by Actor) error {
	var p pending
	err := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.authorize(by, name, false); err != nil {
			return err
		}
		old := s.accts[name]
		if old == nil {
			return notFound(name)
		}
		if adminCount(s.accts) > 0 && adminCount(with(s.accts, name, nil)) == 0 {
			return ErrLastAdmin
		}
		defer s.beginErase()()
		if err := s.cfg.Storage.Delete(accountKey(name)); err != nil {
			return err
		}
		delete(s.accts, name)
		delete(s.lockedAt, name)
		delete(s.ownChanges, name)
		s.throttle.forget(name)
		s.throttle.forgetKnown(name, "", s.cfg.Now())
		s.event(&p, EventAccountDeleted, by, name, "")
		p.change = &Change{Name: old.Name, Previous: old.Gen, By: by}
		return nil
	}()
	s.flush(&p)
	return err
}

// Unlock forgets the failed logins of the user name and ends its lockout.
func (s *Store) Unlock(name string, by Actor) error {
	var p pending
	err := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.authorize(by, name, false); err != nil {
			return err
		}
		s.throttle.forget(name)
		s.event(&p, EventUnlocked, by, name, "")
		return nil
	}()
	s.flush(&p)
	return err
}

// UpdatePolicy changes the policy with fn, which gets the current one, all
// in one step so that concurrent changes of different settings do not undo
// each other. Only an Administrator or the console may. fn runs with the
// store locked and must not call it. Turning lockout off unlocks every user
// name.
func (s *Store) UpdatePolicy(fn func(*Policy), by Actor) error {
	var p pending
	err := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.authorize(by, "", false); err != nil {
			return err
		}
		pol := s.policy
		fn(&pol)
		if err := pol.Check(); err != nil {
			return err
		}
		if pol == s.policy && !slices.Contains(s.damaged, PolicyKey) {
			return nil
		}
		if err := s.cfg.Storage.Put(PolicyKey, pol.encode()); err != nil {
			return err
		}
		s.damaged = slices.DeleteFunc(s.damaged, func(key string) bool { return key == PolicyKey })
		s.event(&p, EventPolicyChanged, by, "", policyDiff(s.policy, pol))
		s.policy = pol
		if pol.LockoutThreshold == 0 {
			s.throttle.unlockAll()
		}
		return nil
	}()
	s.flush(&p)
	return err
}

func policyDiff(a, b Policy) string {
	var d []string
	for _, f := range []struct {
		name string
		same bool
	}{
		{"MinPasswordLength", a.MinPasswordLength == b.MinPasswordLength},
		{"MaxPasswordLength", a.MaxPasswordLength == b.MaxPasswordLength},
		{"LockoutThreshold", a.LockoutThreshold == b.LockoutThreshold},
		{"LockoutDuration", a.LockoutDuration == b.LockoutDuration},
		{"LockoutCounterResetAfter", a.LockoutCounterResetAfter == b.LockoutCounterResetAfter},
		{"Basic", a.Basic == b.Basic},
		{"SessionTimeout", a.SessionTimeout == b.SessionTimeout},
	} {
		if !f.same {
			d = append(d, f.name)
		}
	}
	return strings.Join(d, " ")
}
