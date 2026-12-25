// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package session

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"src.kyanite.computer/core/identity"
)

// FuzzTable runs logins, uses, logouts and account changes against a list of
// what was opened, and checks after each step what holds for every table.
func FuzzTable(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 0, 2, 1, 0, 3, 1})
	f.Add([]byte(strings.Repeat("\x00\x00\x00\x01\x00\x02\x00\x03\x00\x04", 9)))
	f.Add([]byte("\x00\x00\x00\x00\x04\x00\x05\x00\x01\x00\x06\x40"))
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 400 {
			return
		}
		synctest.Test(t, func(t *testing.T) { runOps(t, ops) })
	})
}

// opened is a login the test made.
type opened struct {
	s            Session
	token        string
	gen          uint64
	at, lastUsed time.Time
	ended        bool
}

func runOps(t *testing.T, ops []byte) {
	names := []string{"root", "a", "b", "c", "d", "e"}
	fx := newFixture(t, nil, names[1:]...)
	var all []*opened
	for ; len(ops) >= 2; ops = ops[2:] {
		op, arg := ops[0]%7, int(ops[1])
		name := names[arg%len(names)]
		var o *opened
		if len(all) > 0 {
			o = all[len(all)-1-arg%len(all)]
		}
		before := fx.counts()
		displaced := 0 // how many sessions may end without a reason of their own
		if op == 0 && (before[name] >= DefaultMaxPerAccount || len(fx.List()) >= DefaultMaxSessions) {
			displaced = 1
		}
		switch {
		case op == 0:
			now := time.Now()
			s, token := fx.login(name)
			all = append(all, &opened{s: s, token: token, gen: fx.account(name).Gen, at: now, lastUsed: now})
			for n, had := range before {
				if n != name && had == 1 && fx.counts()[n] == 0 {
					t.Fatalf("a login of %s ended the only session of %s", name, n)
				}
			}
			if _, ok := fx.Get(s.ID); !ok {
				t.Fatal("a new session is not open")
			}
		case op == 1 && o != nil:
			if fx.works(o.token) {
				o.lastUsed = time.Now()
			}
		case op == 2 && o != nil:
			fx.EndToken(o.token, Redfish)
			o.ended = true
		case op == 3 && o != nil:
			fx.End(o.s.ID, identity.Actor{Name: "root"})
			o.ended = true
		case op == 4:
			pw := "another long passphrase"
			fx.update(name, identity.Edit{Password: &pw}, identity.Actor{})
		case op == 5 && o != nil:
			// By a session that may be over: only an open one is kept.
			pw := "yet another passphrase"
			gen := fx.account(o.s.Account).Gen
			_, open := fx.Get(o.s.ID)
			fx.update(o.s.Account, identity.Edit{Password: &pw}, identity.Actor{Name: o.s.Account, Gen: gen, Session: o.s.ID})
			if _, still := fx.Get(o.s.ID); still != open {
				t.Fatalf("own session open before: %t, after: %t", open, still)
			}
			if open {
				o.gen = fx.account(o.s.Account).Gen
			}
		case op == 6:
			time.Sleep(time.Duration(arg) * 10 * time.Second)
		}

		list := fx.List()
		if len(list) > DefaultMaxSessions {
			t.Fatalf("%d sessions", len(list))
		}
		for n, c := range fx.counts() {
			if c > DefaultMaxPerAccount {
				t.Fatalf("%d sessions of %s", c, n)
			}
		}
		open := map[string]bool{}
		for _, s := range list {
			open[s.ID] = true
		}
		for _, o := range all {
			over := o.ended || o.gen != fx.account(o.s.Account).Gen ||
				time.Since(o.lastUsed) >= 30*time.Minute || time.Since(o.at) >= DefaultLifetime
			if over && open[o.s.ID] {
				t.Fatalf("session %+v is open after its end", o)
			}
			if !over && !open[o.s.ID] {
				if displaced--; displaced < 0 {
					t.Fatalf("session %+v ended for no reason", o)
				}
			}
			o.ended = over || !open[o.s.ID]
		}
	}
}

func (f *fixture) counts() map[string]int {
	n := map[string]int{}
	for _, s := range f.List() {
		n[s.Account]++
	}
	return n
}

func FuzzToken(f *testing.F) {
	f.Add("")
	f.Add(strings.Repeat("0", 64))
	f.Add(strings.Repeat("\x00", 64))
	fx := newFixture(f, nil)
	_, good := fx.login("root")
	f.Fuzz(func(t *testing.T, token string) {
		if !fx.works(good) {
			_, good = fx.login("root")
		}
		if token != good && (fx.works(token) || fx.EndToken(token, Redfish)) {
			t.Fatalf("token %q was accepted", token)
		}
	})
}
