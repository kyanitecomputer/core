// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package session

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"src.kyanite.computer/core/identity"
)

const password = "correct horse battery"

// plain is an identity.Hasher that costs nothing.
type plain struct{}

func (plain) Hash(p string) (string, error)            { return "h:" + p, nil }
func (plain) Verify(h, p string) bool                  { return h == "h:"+p }
func (plain) Fake() string                             { return "none" }
func (plain) Cost() (int, error)                       { return 1, nil }
func (plain) Inspect(string) (work int, stale, _ bool) { return 1, false, true }
func (plain) Pad(int)                                  {}

type fixture struct {
	*Table
	t     testing.TB
	id    *identity.Store
	mu    sync.Mutex
	audit []identity.Event
}

func (f *fixture) log(e identity.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audit = append(f.audit, e)
}

// ended returns the audit events of ended sessions since the last call.
func (f *fixture) ended() []identity.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.DeleteFunc(f.audit, func(e identity.Event) bool { return e.Kind != identity.EventSessionEnded })
	f.audit = nil
	return out
}

// newFixture returns a table on a store with the Administrator "root" and the
// ReadOnly accounts names.
func newFixture(t testing.TB, tweak func(*Config), names ...string) *fixture {
	t.Helper()
	f := &fixture{t: t}
	icfg := identity.DefaultConfig()
	icfg.Storage, icfg.Hasher, icfg.Audit = &identity.Memory{}, plain{}, f.log
	var err error
	if f.id, err = identity.New(icfg); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Accounts, cfg.Audit = f.id, f.log
	if tweak != nil {
		tweak(&cfg)
	}
	if f.Table, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	f.create("root", identity.Administrator)
	for _, n := range names {
		f.create(n, identity.ReadOnly)
	}
	return f
}

func (f *fixture) create(name string, role identity.Role) {
	f.t.Helper()
	if _, err := f.id.Create(identity.NewAccount{Name: name, Password: password, Role: role}, identity.Actor{}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) account(name string) identity.Account {
	f.t.Helper()
	a, ok := f.id.Get(name)
	if !ok {
		f.t.Fatalf("no account %q", name)
	}
	return a
}

func (f *fixture) login(name string) (Session, string) {
	f.t.Helper()
	s, token, err := f.Open(Login{Account: f.account(name), Kind: Redfish, Source: "10.0.0.1"})
	if err != nil {
		f.t.Fatalf("Open(%s): %v", name, err)
	}
	return s, token
}

func (f *fixture) update(name string, e identity.Edit, by identity.Actor) {
	f.t.Helper()
	if _, _, err := f.id.Update(name, e, by); err != nil {
		f.t.Fatalf("Update(%s): %v", name, err)
	}
}

func (f *fixture) works(token string) bool {
	_, _, ok := f.Authenticate(token, Redfish)
	return ok
}

func TestSession(t *testing.T) {
	f := newFixture(t, nil)
	s, token := f.login("root")
	if !validToken(token) || len(s.ID) != 16 || s.Account != "root" || s.Kind != Redfish || s.Source != "10.0.0.1" {
		t.Fatalf("Open = %+v, token %q", s, token)
	}
	got, acc, ok := f.Authenticate(token, Redfish)
	if !ok || got.ID != s.ID || acc.Name != "root" || acc.Role != identity.Administrator {
		t.Fatalf("Authenticate = %+v, %+v, %t", got, acc, ok)
	}
	for _, bad := range []string{"", token[:63], token + "0", strings.ToUpper(token), strings.Repeat("0", 64), strings.Repeat("x", 64)} {
		if f.works(bad) {
			t.Errorf("token %q was accepted", bad)
		}
	}
	if _, _, ok := f.Authenticate(token, Web); ok || f.EndToken(token, Web) {
		t.Error("the token of a Redfish session is good for the web")
	}
	if g, ok := f.Get(s.ID); !ok || g.ID != s.ID || len(f.List()) != 1 {
		t.Errorf("Get = %+v, %t; %d in List", g, ok, len(f.List()))
	}
	if !f.EndToken(token, Redfish) || f.EndToken(token, Redfish) || f.works(token) {
		t.Error("the session outlasts its logout")
	}
	if ev := f.ended(); len(ev) != 0 {
		t.Errorf("a logout was logged: %+v", ev)
	}
}

func TestTimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, nil)
		_, unused := f.login("root")
		_, used := f.login("root")
		began := time.Now()
		for time.Since(began) < DefaultLifetime-10*time.Minute {
			time.Sleep(10 * time.Minute)
			s, _, ok := f.Authenticate(used, Redfish)
			if !ok || s.Left != DefaultLifetime-time.Since(began) {
				t.Fatalf("after %v: %+v, %t", time.Since(began), s, ok)
			}
			if time.Since(began) == 20*time.Minute && len(f.List()) != 2 {
				t.Fatal("the unused session ended before the timeout")
			}
			if time.Since(began) == 30*time.Minute && (len(f.List()) != 1 || f.works(unused)) {
				t.Fatal("the unused session is open after the timeout")
			}
		}
		time.Sleep(10*time.Minute - 1)
		if !f.works(used) {
			t.Fatal("the session ended before its lifetime")
		}
		time.Sleep(time.Nanosecond)
		if f.works(used) {
			t.Fatal("the session is open after its lifetime")
		}

		_, token := f.login("root")
		time.Sleep(time.Minute)
		if err := f.id.UpdatePolicy(func(p *identity.Policy) { p.SessionTimeout = 30 * time.Second }, identity.Actor{}); err != nil {
			t.Fatal(err)
		}
		if f.works(token) {
			t.Error("a shorter timeout does not hold for an open session")
		}
	})
}

// TestClockSet sets the clock of the device years ahead and back.
func TestClockSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var step time.Duration
		f := newFixture(t, func(c *Config) { c.Now = func() time.Time { return time.Now().Add(step).Round(0) } })
		_, token := f.login("root")
		for _, step = range []time.Duration{20 * 365 * 24 * time.Hour, -20 * 365 * 24 * time.Hour} {
			s, _, ok := f.Authenticate(token, Redfish)
			if !ok || s.Left != DefaultLifetime {
				t.Fatalf("clock set by %v: %+v, %t", step, s, ok)
			}
			if want := time.Now().Add(step); !s.LastUsed.Equal(want) {
				t.Errorf("LastUsed = %v, want %v", s.LastUsed, want)
			}
		}
		time.Sleep(30 * time.Minute)
		if f.works(token) {
			t.Error("setting the clock back prolonged the session")
		}
	})
}

func TestPerAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, nil, "low")
		_, other := f.login("low")
		var tokens []string
		for range DefaultMaxPerAccount {
			time.Sleep(time.Second)
			_, tok := f.login("root")
			tokens = append(tokens, tok)
		}
		time.Sleep(time.Second)
		f.works(tokens[0]) // the oldest, but no longer the least recently used
		s, tok := f.login("root")
		for i, old := range tokens {
			if got := f.works(old); got != (i != 1) {
				t.Errorf("session %d open: %t", i, got)
			}
		}
		if !f.works(tok) || !f.works(other) {
			t.Error("the new session or that of another account ended")
		}
		ev := f.ended()
		if len(ev) != 1 || ev[0].Subject != "root" || ev[0].Actor != "root" || !strings.Contains(ev[0].Detail, "displaced") || strings.Contains(ev[0].Detail, s.ID) {
			t.Errorf("audit = %+v", ev)
		}
	})
}

// TestFull fills the table from low accounts: the administrator gets in,
// stays in, and the last session of nobody ends.
func TestFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		low := []string{"a", "b", "c", "d", "e"}
		f := newFixture(t, nil, low...)
		flood := func() {
			for range 10 {
				for _, n := range low {
					time.Sleep(time.Second)
					f.login(n)
				}
			}
		}
		flood()
		if n := len(f.List()); n != DefaultMaxSessions {
			t.Fatalf("%d sessions", n)
		}
		_, admin := f.login("root")
		flood()
		if !f.works(admin) {
			t.Error("low accounts displaced the administrator")
		}
		// Five of the six accounts reach 32/6 or more, the tie goes against
		// the lowest role.
		for range 5 {
			time.Sleep(time.Second)
			f.login("root")
		}
		count := func(name string) (n int) {
			for _, s := range f.List() {
				if s.Account == name {
					n++
				}
			}
			return n
		}
		flood()
		if n := count("root"); n < DefaultMaxSessions/6 {
			t.Errorf("the administrator kept %d of 6 sessions", n)
		}
	})
}

func TestTieGoesToTheLowestRole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.MaxPerAccount = 16 }, "low")
		for range 16 {
			f.login("root")
		}
		time.Sleep(time.Second) // those of root are the least recently used
		for range 15 {
			f.login("low")
		}
		f.create("mid", identity.Operator)
		f.login("mid")
		time.Sleep(time.Second)
		f.login("low") // 16 and 16
		n := map[string]int{}
		for _, s := range f.List() {
			n[s.Account]++
		}
		if n["root"] != 16 || n["low"] != 15 || n["mid"] != 1 {
			t.Errorf("sessions = %v", n)
		}
	})
}

func TestReplaces(t *testing.T) {
	f := newFixture(t, nil, "low")
	_, old := f.login("low")
	open := func(l Login) error {
		_, _, err := f.Open(l)
		return err
	}
	if err := open(Login{Account: f.account("root"), Kind: Web, Replaces: old}); err != nil || !f.works(old) {
		t.Errorf("err %v, or a web login ended a Redfish session", err)
	}
	stale := f.account("root")
	stale.Gen++
	if err := open(Login{Account: stale, Kind: Redfish, Replaces: old}); !errors.Is(err, identity.ErrSuperseded) || !f.works(old) {
		t.Errorf("err %v, or a failed login ended the session", err)
	}
	if err := open(Login{Account: f.account("root"), Kind: Redfish, Replaces: old}); err != nil || f.works(old) {
		t.Errorf("err %v, or the replaced session is open", err)
	}
	if ev := f.ended(); len(ev) != 0 {
		t.Errorf("audit = %+v", ev)
	}
}

func TestEnd(t *testing.T) {
	f := newFixture(t, nil, "low")
	s, token := f.login("low")
	if f.End("nope", identity.Actor{}) {
		t.Error("ended a session that does not exist")
	}
	if !f.End(s.ID, identity.Actor{Name: "root", Source: "10.0.0.9"}) || f.works(token) {
		t.Error("the session is open")
	}
	ev := f.ended()
	if len(ev) != 1 || ev[0].Subject != "low" || ev[0].Actor != "root" || ev[0].Source != "10.0.0.9" || !strings.Contains(ev[0].Detail, s.ID) {
		t.Errorf("audit = %+v", ev)
	}
	s, _ = f.login("low")
	f.End(s.ID, identity.Actor{Name: "low"})
	if ev := f.ended(); len(ev) != 0 {
		t.Errorf("ending an own session was logged: %+v", ev)
	}
}

// TestAccountChanges ends the sessions with every change that gives the
// account another Gen, and only those of that account.
func TestAccountChanges(t *testing.T) {
	pw, role, off := "another long passphrase", identity.Operator, false
	root := func(f *fixture) identity.Actor {
		return identity.Actor{Name: "root", Gen: f.account("root").Gen, Source: "10.0.0.9"}
	}
	for name, change := range map[string]func(f *fixture) error{
		"password": func(f *fixture) error {
			_, _, err := f.id.Update("low", identity.Edit{Password: &pw}, root(f))
			return err
		},
		"role": func(f *fixture) error {
			_, _, err := f.id.Update("low", identity.Edit{Role: &role}, root(f))
			return err
		},
		"disabled": func(f *fixture) error {
			_, _, err := f.id.Update("low", identity.Edit{Enabled: &off}, root(f))
			return err
		},
		"deleted": func(f *fixture) error { return f.id.Delete("low", root(f)) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, nil, "low")
			_, a := f.login("low")
			_, b := f.login("low")
			_, admin := f.login("root")
			if err := change(f); err != nil {
				t.Fatal(err)
			}
			if n := len(f.List()); n != 1 || !f.works(admin) || f.works(a) || f.works(b) {
				t.Errorf("%d sessions are open", n)
			}
			ev := f.ended()
			if len(ev) != 1 || ev[0].Actor != "root" || ev[0].Subject != "low" || ev[0].Source != "10.0.0.9" || !strings.Contains(ev[0].Detail, "2 ended") {
				t.Errorf("audit = %+v", ev)
			}
		})
	}
	t.Run("must change", func(t *testing.T) {
		f := newFixture(t, nil, "low")
		_, a := f.login("low")
		yes := true
		f.update("low", identity.Edit{MustChange: &yes}, identity.Actor{})
		if _, acc, ok := f.Authenticate(a, Redfish); !ok || !acc.MustChange {
			t.Errorf("Authenticate = %+v, %t, want the account as it is now", acc, ok)
		}
	})
}

func TestOwnPassword(t *testing.T) {
	pw := "another long passphrase"
	setup := func(t *testing.T) (f *fixture, by identity.Actor, own, other string) {
		f = newFixture(t, nil, "low")
		s, own := f.login("low")
		_, other = f.login("low")
		return f, identity.Actor{Name: "low", Gen: f.account("low").Gen, Session: s.ID}, own, other
	}
	t.Run("keeps its session", func(t *testing.T) {
		f, by, own, other := setup(t)
		f.update("low", identity.Edit{Password: &pw}, by)
		if !f.works(own) || f.works(other) {
			t.Error("want only the session that changed the password")
		}
		if ev := f.ended(); len(ev) != 1 || !strings.Contains(ev[0].Detail, "1 ended") {
			t.Errorf("audit = %+v", ev)
		}
	})
	t.Run("told after a later change", func(t *testing.T) {
		f, by, own, _ := setup(t)
		f.Close()
		var told []identity.Change
		defer f.id.Subscribe(func(c identity.Change) { told = append(told, c) })()
		off := false
		f.update("low", identity.Edit{Password: &pw}, by)
		f.update("low", identity.Edit{Enabled: &off}, identity.Actor{})
		on := true
		f.update("low", identity.Edit{Enabled: &on}, identity.Actor{})
		_, later := f.login("low")
		for _, i := range []int{1, 2, 0} {
			f.changed(told[i])
		}
		if f.works(own) || len(f.List()) != 1 {
			t.Error("the session outlasted the account being disabled")
		}
		if !f.works(later) {
			t.Error("a change told late ended a session opened after it")
		}
	})
	t.Run("while an earlier change is told late", func(t *testing.T) {
		f, _, _, _ := setup(t)
		f.Close()
		var told []identity.Change
		defer f.id.Subscribe(func(c identity.Change) { told = append(told, c) })()
		role := identity.Operator
		f.update("low", identity.Edit{Role: &role}, identity.Actor{})
		s, later := f.login("low")
		f.update("low", identity.Edit{Password: &pw}, identity.Actor{Name: "low", Gen: f.account("low").Gen, Session: s.ID})
		f.changed(told[0])
		f.changed(told[1])
		if !f.works(later) || len(f.List()) != 1 {
			t.Error("want only the session that changed the password")
		}
	})
	t.Run("with a role", func(t *testing.T) {
		f := newFixture(t, nil)
		f.create("second", identity.Administrator)
		s, own := f.login("root")
		role := identity.Operator
		f.update("root", identity.Edit{Password: &pw, Role: &role}, identity.Actor{Name: "root", Gen: f.account("root").Gen, Session: s.ID})
		if _, acc, ok := f.Authenticate(own, Redfish); !ok || acc.Role != role {
			t.Errorf("Authenticate = %+v, %t, want the session with the new role", acc, ok)
		}
	})
	for name, tweak := range map[string]func(*identity.Actor){
		"no session":      func(a *identity.Actor) { a.Session = "" },
		"another account": func(a *identity.Actor) { a.Name, a.Gen = "root", 0 },
		"no generation":   func(a *identity.Actor) { a.Gen = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			f, by, own, other := setup(t)
			tweak(&by)
			f.update("low", identity.Edit{Password: &pw}, by)
			if f.works(own) || f.works(other) {
				t.Error("a session outlasted the change")
			}
		})
	}
	// The store makes no such changes; none may revive a session that ended.
	for name, tweak := range map[string]func(*identity.Change){
		"of another actor":      func(c *identity.Change) { c.By.Name = "root" },
		"of another generation": func(c *identity.Change) { c.Previous++; c.By.Gen++ },
	} {
		t.Run(name, func(t *testing.T) {
			f, by, own, _ := setup(t)
			f.Close()
			f.update("low", identity.Edit{Password: &pw}, by)
			c := identity.Change{Name: "low", Previous: by.Gen, Gen: f.account("low").Gen, Password: true, By: by}
			tweak(&c)
			f.changed(c)
			if f.works(own) {
				t.Error("the session was kept")
			}
		})
	}
	t.Run("role of its own", func(t *testing.T) {
		f := newFixture(t, nil)
		f.create("second", identity.Administrator)
		s, own := f.login("root")
		role := identity.Operator
		f.update("root", identity.Edit{Role: &role}, identity.Actor{Name: "root", Gen: f.account("root").Gen, Session: s.ID})
		if f.works(own) {
			t.Error("the session outlasted the change of role")
		}
	})
}

// pausing calls between once Get has read an account.
type pausing struct {
	*identity.Store
	between func()
}

func (p *pausing) Get(name string) (identity.Account, bool) {
	a, ok := p.Store.Get(name)
	if fn := p.between; fn != nil {
		p.between = nil
		fn()
	}
	return a, ok
}

// TestChangeDuringLogin saves a change right after Open has read the
// account.
func TestChangeDuringLogin(t *testing.T) {
	acct := &pausing{}
	f := newFixture(t, nil, "low")
	f.Close()
	acct.Store = f.id
	tab, err := New(Config{Accounts: acct})
	if err != nil {
		t.Fatal(err)
	}
	low := f.account("low")
	done := make(chan error)
	acct.between = func() {
		go func() { done <- f.id.Delete("low", identity.Actor{}) }()
		for ok := true; ok; _, ok = f.id.Get("low") {
			runtime.Gosched()
		}
	}
	_, _, err = tab.Open(Login{Account: low, Kind: Redfish})
	if err := <-done; err != nil {
		t.Error(err)
	}
	if n := len(tab.List()); err != nil || n != 0 {
		t.Errorf("err %v, %d sessions of a deleted account", err, n)
	}
}

// TestOwnPasswordDuringRequest changes the password by a session while
// another request of the session is authenticated.
func TestOwnPasswordDuringRequest(t *testing.T) {
	acct := &pausing{}
	f := newFixture(t, nil, "low")
	f.Close()
	acct.Store = f.id
	tab, err := New(Config{Accounts: acct})
	if err != nil {
		t.Fatal(err)
	}
	s, token, err := tab.Open(Login{Account: f.account("low"), Kind: Redfish})
	if err != nil {
		t.Fatal(err)
	}
	acct.between = func() {
		pw := "another long passphrase"
		f.update("low", identity.Edit{Password: &pw}, identity.Actor{Name: "low", Gen: f.account("low").Gen, Session: s.ID})
	}
	if _, acc, ok := tab.Authenticate(token, Redfish); !ok || acc.Gen != f.account("low").Gen {
		t.Errorf("Authenticate = %+v, %t", acc, ok)
	}
}

// TestSlowAccounts takes a request in just before its session times out and
// answers it after.
func TestSlowAccounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		acct := &pausing{}
		f := newFixture(t, nil)
		acct.Store = f.id
		tab, err := New(Config{Accounts: acct})
		if err != nil {
			t.Fatal(err)
		}
		_, token, err := tab.Open(Login{Account: f.account("root"), Kind: Redfish})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(29 * time.Minute)
		acct.between = func() { time.Sleep(5 * time.Minute) }
		if _, _, ok := tab.Authenticate(token, Redfish); !ok {
			t.Error("a request that came in time was refused")
		}
		time.Sleep(25 * time.Minute)
		if len(tab.List()) != 0 {
			t.Error("the wait prolonged the session")
		}
	})
}

func TestConcurrent(t *testing.T) {
	names := []string{"a", "b", "c", "d"}
	f := newFixture(t, nil, names...)
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Go(func() {
			for i := range 200 {
				acc, ok := f.id.Get(n)
				if !ok {
					continue
				}
				s, token, err := f.Open(Login{Account: acc, Kind: Redfish})
				if err != nil {
					continue
				}
				f.works(token)
				if i%3 == 0 {
					f.End(s.ID, identity.Actor{Name: n})
				}
			}
		})
		wg.Go(func() {
			for i := range 100 {
				pw := fmt.Sprintf("password number %d", i)
				_, _, _ = f.id.Update(n, identity.Edit{Password: &pw}, identity.Actor{})
				f.List()
			}
			_ = f.id.Delete(n, identity.Actor{})
		})
	}
	wg.Wait()
	if n := len(f.List()); n != 0 {
		t.Errorf("%d sessions of deleted accounts", n)
	}
}

func TestNormalize(t *testing.T) {
	id := newFixture(t, nil).id
	for name, tweak := range map[string]func(*Config){
		"no accounts":            func(c *Config) { c.Accounts = nil },
		"fewer than accounts":    func(c *Config) { c.MaxSessions = id.MaxAccounts() - 1 },
		"negative per account":   func(c *Config) { c.MaxPerAccount = -1 },
		"per account over total": func(c *Config) { c.MaxPerAccount = c.MaxSessions + 1 },
		"negative lifetime":      func(c *Config) { c.Lifetime = -1 },
	} {
		cfg := DefaultConfig()
		cfg.Accounts = id
		tweak(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := Config{Accounts: id}
	if err := c.Normalize(); err != nil || c.MaxSessions != 32 || c.MaxPerAccount != 8 || c.Lifetime != 12*time.Hour {
		t.Errorf("defaults = %+v, %v", c, err)
	}
}
