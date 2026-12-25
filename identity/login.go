// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"time"
	"unicode/utf8"
)

// Authenticate checks the password of the account named name, for a login
// from source, the address it comes from ("" for the console), and returns
// the account. It fails with ErrInvalidLogin for an unknown or disabled name
// or a wrong password, without telling which, with a
// *ThrottledError (ErrThrottled) while earlier failures of the name or the
// address delay the next try, and with ErrBusy when too many logins wait. The
// addresses take turns, so one that sends many logins does not keep out the
// others.
//
// A login counts as a failure of its name and of its address before its
// password is hashed, and the count is taken back when the password is right,
// so that logins sent together do not get more tries; a login that is refused
// as busy or throttled is not counted. A login with the right password
// forgets the failures of its name, but not of its address: with an account of
// his own an attacker would clear them. For a week after it the failures of
// others with the name do not delay its address, which has a count of its own
// with the name.
//
// A name that no account has is checked against Hasher.Fake, as expensive as
// a new hash, and a failed login with an account whose hash takes less work
// has the Hasher pad the missing work, so all take as long. An account whose
// hash Inspect calls stale gets a new one at its next login with the right
// password.
func (s *Store) Authenticate(name, password, source string) (Account, error) {
	cost, err := s.cfg.Hasher.Cost()
	if err != nil {
		return Account{}, err
	}
	var p pending
	acc, err := s.login(&p, name, password, source, cost)
	s.flush(&p)
	return acc, err
}

func (s *Store) login(p *pending, name, password, source string, cost int) (Account, error) {
	fail := func(reason string) {
		s.event(p, EventLoginFailed, Actor{Source: source}, printableName(name), reason)
	}
	s.mu.Lock()
	now := s.cfg.Now()
	pol := s.policy
	res, wait, locked := s.throttle.reserve(name, source, now, pol)
	if res == nil {
		s.mu.Unlock()
		reason := ReasonThrottled
		if locked {
			reason = ReasonLocked
		}
		fail(reason)
		return Account{}, &ThrottledError{RetryAfter: wait}
	}
	if len(password) > 4*pol.MaxPasswordLength || utf8.RuneCountInString(password) > pol.MaxPasswordLength {
		s.throttle.fail(res)
		if res.locked && s.accts[name] != nil {
			s.lockedAt[s.accts[name].Name] = now
		}
		s.mu.Unlock()
		fail(ReasonLong)
		return Account{}, ErrInvalidLogin
	}
	acc := s.accts[name]
	hash := s.fakeHash(cost)
	if acc != nil {
		hash = acc.hash
	}
	s.mu.Unlock()

	from := SourceKey(source)
	if err := s.slots.acquire(from, s.cfg.HashWait); err != nil {
		s.mu.Lock()
		s.throttle.undo(res)
		s.mu.Unlock()
		fail(ReasonBusy)
		return Account{}, err
	}
	defer s.slots.release(from)
	h := s.cfg.Hasher
	work, stale, valid := h.Inspect(hash)
	ok := valid && h.Verify(hash, password)
	var rehash string
	switch {
	case ok && acc != nil && acc.Enabled && stale && !now.Before(s.rehashCooldown()):
		rehash, _ = h.Hash(password)
	case !ok && work < cost:
		h.Pad(cost - work)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.accts[name]
	switch {
	case acc == nil:
		s.throttle.fail(res)
		fail(ReasonUnknown)
	case !ok:
		s.throttle.fail(res)
		if res.locked && cur != nil {
			s.lockedAt[cur.Name] = s.cfg.Now()
		}
		fail(ReasonPassword)
	case cur == nil || cur.Gen != acc.Gen:
		s.throttle.undo(res)
		fail(ReasonPassword)
	case !cur.Enabled:
		s.throttle.fail(res)
		fail(ReasonDisabled)
	default:
		s.throttle.succeed(cur.Name, res, s.cfg.Now())
		if rehash != "" && cur.hash == hash {
			cur = s.rehashed(cur, rehash)
		}
		s.event(p, EventLogin, Actor{Source: source}, name, "")
		return cur.Account.clone(), nil
	}
	return Account{}, ErrInvalidLogin
}

// Throttled reports whether Authenticate would refuse a login of name from
// source without checking its password. What answers a login from an earlier
// one, see Recheck, must ask first, or the delay after failed logins does not
// hold for guesses at the password of that one.
func (s *Store) Throttled(name, source string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.throttle.refuses(name, source, s.cfg.Now(), s.policy)
}

// Recheck returns the account of an earlier login as it is now, and whether
// that login still stands: a is what Authenticate returned, and since a time
// of Config.Now from before it was called. It does not once the account was
// deleted or disabled, got another password or role, must change the password
// or no longer has to, or was locked, also if the lockout is over. Recheck
// checks no password, and leaves the failed logins as they are.
func (s *Store) Recheck(a Account, since time.Time) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.accts[a.Name]
	if cur == nil || cur.Gen != a.Gen || !cur.Enabled || cur.MustChange != a.MustChange {
		return Account{}, false
	}
	if at, ok := s.lockedAt[a.Name]; ok && !at.Before(since) || s.throttle.locked(a.Name, s.cfg.Now()) {
		return Account{}, false
	}
	return cur.Account.clone(), true
}

// rehashCooldown returns when a login may save a new hash again.
func (s *Store) rehashCooldown() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rehashAfter
}

// rehashed saves cur with the hash, which replaces a stale one, and returns
// the account as it is then. A hash that cannot be saved is tried again only
// after rehashCooldown. s.mu must be held.
func (s *Store) rehashed(cur *acct, hash string) *acct {
	n := *cur
	n.hash = hash
	defer s.beginErase()()
	if err := s.save(&n); err != nil {
		s.rehashAfter = s.cfg.Now().Add(rehashCooldown)
		return cur
	}
	s.accts[n.Name] = &n
	return &n
}

// fakeHash returns the hash to check the password of an unknown user name
// against, as expensive to check as a new hash. s.mu must be held.
func (s *Store) fakeHash(cost int) string {
	if work, _, ok := s.cfg.Hasher.Inspect(s.fake); !ok || work != cost {
		s.fake = s.cfg.Hasher.Fake()
	}
	return s.fake
}
