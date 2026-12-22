// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Backoff sets how failed logins slow down the next ones from the same user
// name or the same address: the first Free failures cost nothing, each of the
// next ones makes the user name or address wait Base, then twice as long, up
// to Max, before another login is checked. A login that arrives sooner is
// refused at once, without being checked, and does not count.
type Backoff struct {
	Free int
	Base time.Duration
	Max  time.Duration
}

func (b Backoff) delay(fails int) time.Duration {
	n := fails - b.Free
	if n <= 0 {
		return 0
	}
	d := b.Base
	for i := 1; i < n && d < b.Max; i++ {
		d *= 2
	}
	return min(d, b.Max)
}

// entry is what is known of the failed logins of a user name or an address.
type entry struct {
	// fails counts the failures and the pending logins, which are running;
	// last is when the latest of both began, and failed when the latest
	// failure did.
	fails, pending int
	last, failed   time.Time
	until          time.Time

	// The lockout of a user name, which the policy turns on: failures in
	// the window that started at winStart.
	winStart    time.Time
	winCount    int
	lockedUntil time.Time
}

const (
	// knownFor is how long after its last login with an account an address is
	// known for it: a week, to outlast a weekend.
	knownFor = 7 * 24 * time.Hour
	// maxKnown bounds the known addresses of an account.
	maxKnown = 8
)

// known is an address that an account logged in from, and the failed logins
// with that name from there.
type known struct {
	source string
	at     time.Time // of the last login
	entry  entry
}

// throttle counts failed logins per user name, whether an account has it or
// not, so that a refusal does not tell which names exist, and per address. It
// is in RAM: a restart forgets it.
//
// The delay of a name would let anyone with a few addresses keep the owner
// out. It therefore does not hold for an address the account is known from,
// which has a count of its own for the name instead. The delay of the
// address, and a lockout, hold for everybody. Whoever shares an address with
// the owner can notice the difference, and so that the account exists.
type throttle struct {
	names, sources map[string]*entry
	known          map[string][]*known // by the name of an existing account
	account, addr  Backoff
	memory         time.Duration
	max            int
}

func newThrottle(c Config) *throttle {
	return &throttle{
		names: map[string]*entry{}, sources: map[string]*entry{}, known: map[string][]*known{},
		account: c.AccountBackoff, addr: c.SourceBackoff, memory: c.FailureMemory, max: c.MaxTracked,
	}
}

// reservation is a login counted as a failure before its password is hashed,
// so that logins that arrive meanwhile are throttled, and that is taken back
// if the login did not fail through its client.
type reservation struct {
	// name is counted for the lockout, and for the delay unless known is.
	name, src *entry
	known     *known
	at        time.Time

	locked             bool
	lockUntil          time.Time
	winStart           time.Time
	countBefore        int
	nameKey, sourceKey string
}

// nameKey returns what the failed logins with a user name are kept by: the
// name, or its hash if it is longer than any account can have, as whoever
// logs in chooses the length.
func nameKey(name string) string {
	if len(name) > utf8.UTFMax*MaxNameLength {
		return "\x00" + nameHash(name) // no name of an account begins so
	}
	return name
}

// SourceKey returns what addresses are counted by: the address, or the /64 of
// an IPv6 address, which a host has many of. A source that is not an address
// is counted as it is, and an empty one, the console, is not counted. What
// limits something else per client counts by it too.
func SourceKey(source string) string {
	if a, err := netip.ParseAddr(source); err == nil {
		a = a.Unmap().WithZone("")
		if a.Is6() {
			p, _ := a.Prefix(64)
			return p.String()
		}
		return a.String()
	}
	if ap, err := netip.ParseAddrPort(source); err == nil {
		return SourceKey(ap.Addr().String())
	}
	if len(source) > 64 {
		return strings.Clone(source[:64])
	}
	return source
}

// refresh forgets the failures of e that are older than the memory, unless the
// name is locked.
func (t *throttle) refresh(e *entry, now time.Time) {
	if e != nil && !e.last.IsZero() && now.Sub(e.last) >= t.memory && !now.Before(e.lockedUntil) {
		*e = entry{}
	}
}

// refusal returns how much longer a login of name from the address sk is
// refused, and whether a lockout does it. k is what is known of the address
// for the account, if anything.
func (t *throttle) refusal(name, sk string, k *known, now time.Time, p Policy) (wait time.Duration, locked bool) {
	ne, se := t.names[name], t.sources[sk]
	t.refresh(ne, now)
	t.refresh(se, now)
	delayed := []*entry{ne, se}
	if k != nil {
		t.refresh(&k.entry, now)
		delayed[0] = &k.entry
	}
	for _, e := range delayed {
		if e != nil {
			wait = max(wait, e.until.Sub(now))
		}
	}
	if ne != nil && now.Before(ne.lockedUntil) {
		if d := ne.lockedUntil.Sub(now); d >= wait {
			wait, locked = d, true
		}
	}
	return min(wait, max(t.account.Max, t.addr.Max, p.LockoutDuration)), locked
}

// knownAt returns what is known of the address sk for the account name, or
// nil.
func (t *throttle) knownAt(name, sk string, now time.Time) *known {
	for _, k := range t.known[name] {
		if k.source == sk && now.Sub(k.at) < knownFor {
			return k
		}
	}
	return nil
}

// refuses reports whether reserve would refuse a login of name from source.
func (t *throttle) refuses(name, source string, now time.Time, p Policy) bool {
	sk := SourceKey(source)
	wait, _ := t.refusal(nameKey(name), sk, t.knownAt(name, sk, now), now, p)
	return wait > 0
}

// reserve counts a login of name from source as a failure, or refuses it:
// wait says for how long, and locked whether a lockout of the name does.
func (t *throttle) reserve(name, source string, now time.Time, p Policy) (res *reservation, wait time.Duration, locked bool) {
	nk, sk := nameKey(name), SourceKey(source)
	k := t.knownAt(name, sk, now)
	if wait, locked = t.refusal(nk, sk, k, now, p); wait > 0 {
		return nil, wait, locked
	}
	res = &reservation{known: k, at: now, nameKey: nk, sourceKey: sk}
	if k != nil {
		t.count(&k.entry, t.account, now)
	}
	if k == nil || p.LockoutThreshold > 0 {
		if res.name = t.names[nk]; res.name == nil {
			res.name = t.add(t.names, nk, now)
		}
	}
	if ne := res.name; ne != nil {
		if k == nil {
			t.count(ne, t.account, now)
		}
		t.lockWindow(ne, res, now, p)
	}
	if res.src = t.sources[sk]; res.src == nil {
		res.src = t.add(t.sources, sk, now)
	}
	if res.src != nil {
		t.count(res.src, t.addr, now)
	}
	return res, 0, false
}

// count counts a login that begins as a failure; take or confirm ends it.
func (t *throttle) count(e *entry, b Backoff, now time.Time) {
	e.fails++
	e.pending++
	e.last = now
	if d := b.delay(e.fails); d > 0 {
		e.until = now.Add(d)
	}
}

// confirm ends the login of count, from began on, as a failure.
func (t *throttle) confirm(e *entry, began time.Time) {
	e.pending = max(e.pending-1, 0)
	if began.After(e.failed) {
		e.failed = began
	}
}

// take ends the login of count as none. Once no other is running the delay is
// again that of the last failure, so that a success does not start it anew.
func (t *throttle) take(e *entry, b Backoff) {
	e.fails, e.pending = max(e.fails-1, 0), max(e.pending-1, 0)
	if e.pending == 0 {
		e.last = e.failed
	}
	e.until = time.Time{}
	if d := b.delay(e.fails); d > 0 {
		e.until = e.last.Add(d)
	}
}

// lockWindow counts the failure in the lockout window of the name, and locks
// it when that reaches the threshold.
func (t *throttle) lockWindow(e *entry, res *reservation, now time.Time, p Policy) {
	if p.LockoutThreshold == 0 {
		return
	}
	if e.winCount == 0 || !now.Before(e.winStart.Add(p.LockoutCounterResetAfter)) {
		e.winStart, e.winCount = now, 0
	}
	res.winStart, res.countBefore = e.winStart, e.winCount
	e.winCount++
	if res.known != nil {
		e.last = now
	}
	if e.winCount >= p.LockoutThreshold {
		e.lockedUntil = now.Add(p.LockoutDuration)
		e.winCount = 0
		res.locked, res.lockUntil = true, e.lockedUntil
	}
}

// add returns a new entry in m for key, or nil when m is full of lockouts:
// first those past the memory go, then the one that failed longest ago, one
// whose delay still runs only if all do.
func (t *throttle) add(m map[string]*entry, key string, now time.Time) *entry {
	if key == "" {
		return nil
	}
	if len(m) >= t.max {
		var victim string
		for k, e := range m {
			if now.Before(e.lockedUntil) {
				continue
			}
			if now.Sub(e.last) >= t.memory {
				delete(m, k)
				continue
			}
			if victim != "" {
				v := m[victim]
				runs, vRuns := now.Before(e.until), now.Before(v.until)
				if runs && !vRuns || runs == vRuns && !e.last.Before(v.last) {
					continue
				}
			}
			victim = k
		}
		if len(m) >= t.max {
			if victim == "" {
				return nil
			}
			delete(m, victim)
		}
	}
	e := &entry{}
	// A copy, as a name may be a part of a longer string that would stay in
	// memory: of Basic credentials, with the password.
	m[strings.Clone(key)] = e
	return e
}

// undo takes back what res counted, for a login that did not fail through its
// client.
func (t *throttle) undo(res *reservation) {
	if res.known != nil {
		t.take(&res.known.entry, t.account)
	}
	if e := res.name; e != nil && t.names[res.nameKey] == e {
		if res.known == nil {
			t.take(e, t.account)
		}
		switch {
		case res.locked && e.lockedUntil.Equal(res.lockUntil):
			e.lockedUntil, e.winCount = time.Time{}, res.countBefore
		case !res.locked && e.winCount > 0 && e.winStart.Equal(res.winStart):
			e.winCount--
		}
	}
	t.takeSource(res)
	t.drop(t.names, res.nameKey, res.name)
}

func (t *throttle) takeSource(res *reservation) {
	if e := res.src; e != nil && t.sources[res.sourceKey] == e {
		t.take(e, t.addr)
		t.drop(t.sources, res.sourceKey, e)
	}
}

// drop removes the entry e of key if it holds nothing, so that logins that
// did not count do not push out the others.
func (t *throttle) drop(m map[string]*entry, key string, e *entry) {
	if e != nil && m[key] == e && e.fails == 0 && e.winCount == 0 && e.lockedUntil.IsZero() {
		delete(m, key)
	}
}

// fail is called after a login that its client failed.
func (t *throttle) fail(res *reservation) {
	if res.known != nil {
		t.confirm(&res.known.entry, res.at)
	} else if res.name != nil {
		t.confirm(res.name, res.at)
	}
	if res.src != nil {
		t.confirm(res.src, res.at)
	}
}

// succeed is called after a login with the right password of the account
// name: its failure is taken back, and the address is known for the account
// from now on. The failures of the name are forgotten, as is its lockout;
// those that count for the delay stay if the address was known, as others made
// them. The address keeps the failures it had, so that an attacker with an
// account of his own cannot clear them.
func (t *throttle) succeed(name string, res *reservation, now time.Time) {
	t.takeSource(res)
	if res.known == nil {
		delete(t.names, res.nameKey)
	} else {
		res.known.entry = entry{}
		if e := t.names[res.nameKey]; e != nil {
			e.lockedUntil, e.winCount = time.Time{}, 0
			t.drop(t.names, res.nameKey, e)
		}
	}
	t.know(name, res.sourceKey, now)
}

// know makes the address sk known for the account name, in place of the one
// not used for longest if there are too many.
func (t *throttle) know(name, sk string, now time.Time) {
	if sk == "" {
		return
	}
	if k := t.knownAt(name, sk, now); k != nil {
		k.at = now
		return
	}
	list := slices.DeleteFunc(t.known[name], func(k *known) bool { return now.Sub(k.at) >= knownFor })
	if len(list) >= maxKnown {
		i := 0
		for j, k := range list {
			if k.at.Before(list[i].at) {
				i = j
			}
		}
		list = slices.Delete(list, i, i+1)
	}
	t.known[name] = append(list, &known{source: strings.Clone(sk), at: now})
}

// forgetKnown ends what is known for the account name, but for the address
// keep: the owner who changes his password while others guess at it would
// otherwise shut himself out. An empty keep keeps none.
func (t *throttle) forgetKnown(name, keep string, now time.Time) {
	k := t.knownAt(name, SourceKey(keep), now)
	delete(t.known, name)
	if k != nil {
		t.known[name] = []*known{k}
	}
}

// forget forgets the failures of a user name, and its lockout.
func (t *throttle) forget(name string) {
	delete(t.names, nameKey(name))
	for _, k := range t.known[name] {
		k.entry = entry{}
	}
}

// locked reports whether a lockout of the name is in force.
func (t *throttle) locked(name string, now time.Time) bool {
	e := t.names[nameKey(name)]
	return e != nil && now.Before(e.lockedUntil)
}

// unlockAll ends every lockout, and the count towards one, as when lockout is
// turned off.
func (t *throttle) unlockAll() {
	for _, e := range t.names {
		e.lockedUntil, e.winCount = time.Time{}, 0
	}
}
