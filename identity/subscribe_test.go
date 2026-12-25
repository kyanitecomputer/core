// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"slices"
	"testing"
)

func TestSubscribe(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	low := f.create(t, "low", "a long passphrase", ReadOnly)
	f.audit.take()

	var got []Change
	cancel := f.Subscribe(func(c Change) {
		// Saved and unlocked, and in the audit log already.
		if a, _ := f.Get(c.Name); a.Gen != c.Gen {
			t.Errorf("told %+v, the account has %d", c, a.Gen)
		}
		if len(f.audit.take()) == 0 {
			t.Errorf("told %+v before the audit log", c)
		}
		got = append(got, c)
	})
	other := 0
	defer f.Subscribe(func(Change) { other++ })()

	by := Actor{Name: "low", Gen: low.Gen, Source: "10.0.0.1", Session: "s1"}
	pw, role, off, yes := "another long passphrase", Operator, false, true
	update := func(e Edit, by Actor) Account {
		t.Helper()
		_, a, err := f.Update("low", e, by)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := update(Edit{Password: &pw}, by)
	b := update(Edit{Role: &role}, Actor{})
	c := update(Edit{Enabled: &off}, Actor{})
	update(Edit{MustChange: &yes}, Actor{}) // ends nothing
	if err := f.Delete("low", Actor{}); err != nil {
		t.Fatal(err)
	}
	if err := f.Delete("low", Actor{}); err == nil {
		t.Fatal("deleted twice")
	}
	want := []Change{
		{Name: "low", Previous: low.Gen, Gen: a.Gen, Password: true, By: by},
		{Name: "low", Previous: a.Gen, Gen: b.Gen},
		{Name: "low", Previous: b.Gen, Gen: c.Gen},
		{Name: "low", Previous: c.Gen},
	}
	if !slices.Equal(got, want) {
		t.Errorf("told %+v\nwant %+v", got, want)
	}

	cancel()
	cancel()
	f.create(t, "low", "a long passphrase", ReadOnly)
	update(Edit{Role: &role}, Actor{})
	if len(got) != len(want) || other != len(want)+1 {
		t.Errorf("after cancel: %d told, the other got %d", len(got), other)
	}
}

func TestMaxAccounts(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	f.create(t, "low", "a long passphrase", ReadOnly)
	f.cfg.MaxAccounts = 1
	f.reopen(t)
	if n := f.MaxAccounts(); n != 2 {
		t.Errorf("MaxAccounts = %d with 2 accounts loaded", n)
	}
}
