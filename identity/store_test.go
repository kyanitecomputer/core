// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	ok := func(c *Config) { c.Storage, c.Hasher = &Memory{}, cheap(t, 1, 8) }
	tests := []struct {
		name string
		edit func(*Config)
		ok   bool
	}{
		{"defaults", ok, true},
		{"no storage", func(c *Config) { ok(c); c.Storage = nil }, false},
		{"no hasher", func(c *Config) { ok(c); c.Hasher = nil }, false},
		{"too many accounts", func(c *Config) { ok(c); c.MaxAccounts = 257 }, false},
		{"record too small", func(c *Config) { ok(c); c.MaxRecord = 100 }, false},
		{"negative slots", func(c *Config) { ok(c); c.HashSlots = -1 }, false},
		{"backoff without a delay", func(c *Config) { ok(c); c.AccountBackoff = Backoff{Free: 1, Max: time.Second} }, false},
		{"backoff cap below the base", func(c *Config) { ok(c); c.SourceBackoff = Backoff{Base: time.Minute, Max: time.Second} }, false},
		{"backoff without free failures", func(c *Config) { ok(c); c.SourceBackoff = Backoff{Base: time.Second, Max: time.Minute} }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c Config
			tt.edit(&c)
			if err := c.Normalize(); (err == nil) != tt.ok {
				t.Errorf("Normalize = %v, ok want %t", err, tt.ok)
			}
		})
	}
	var c Config
	ok(&c)
	if err := c.Normalize(); err != nil || c.MaxAccounts != DefaultMaxAccounts || c.Now == nil || c.HashSlots != DefaultHashSlots {
		t.Errorf("Normalize did not fill the defaults: %v %+v", err, c)
	}
	if _, err := New(Config{}); err == nil {
		t.Error("New accepted an empty Config")
	}
}

func TestCreateAndGet(t *testing.T) {
	f := open(t, func(c *Config) { c.Now = tick() })
	a := f.admin(t)
	want := Account{Name: "root", Role: Administrator, Enabled: true}
	if a.Name != want.Name || a.Role != want.Role || !a.Enabled || a.Gen == 0 || a.Created.IsZero() || a.PasswordChanged.IsZero() {
		t.Fatalf("Create returned %+v", a)
	}
	if a.MustChange {
		t.Error("an account made at the console must not have to change its password")
	}
	got, ok := f.Get("root")
	if !ok || got.Gen != a.Gen {
		t.Errorf("Get = %+v, %t", got, ok)
	}
	if _, ok := f.Get("ROOT"); ok {
		t.Error("names are case-sensitive")
	}
	if !f.HasEnabledAdmin() {
		t.Error("HasEnabledAdmin = false")
	}
	f.create(t, "ops", pwOther, Operator)
	f.create(t, "Ops", pwThird, ReadOnly)
	var names []string
	for _, a := range f.List() {
		names = append(names, a.Name)
	}
	if !slices.Equal(names, []string{"root", "ops", "Ops"}) {
		t.Errorf("List = %v, want the order of creation", names)
	}
	if evs := f.audit.take(); !slices.Equal(kinds(evs), []EventKind{EventAccountCreated, EventAccountCreated, EventAccountCreated}) || evs[0].Subject != "root" || evs[0].Detail != "role=Administrator" {
		t.Errorf("events = %+v", evs)
	}
}

func TestCreateRefusals(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	tests := []struct {
		name string
		n    NewAccount
		want error
	}{
		{"exists", NewAccount{Name: "root", Password: pwOther, Role: Operator}, ErrExists},
		{"bad name", NewAccount{Name: "a\nb", Password: pwOther, Role: Operator}, ErrInvalid},
		{"bad role", NewAccount{Name: "x", Password: pwOther, Role: "Root"}, ErrInvalid},
		{"short password", NewAccount{Name: "x", Password: "short", Role: Operator}, ErrInvalid},
		{"password is the name", NewAccount{Name: "operator-user", Password: "OPERATOR-USER", Role: Operator}, ErrInvalid},
		{"common password", NewAccount{Name: "x", Password: "password1234", Role: Operator}, ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := f.hash.hashes.Load()
			if _, err := f.Create(tt.n, Actor{}); !errors.Is(err, tt.want) {
				t.Errorf("Create = %v, want %v", err, tt.want)
			}
			if f.hash.hashes.Load() != before {
				t.Error("a refusal that could be seen before hashing hashed")
			}
		})
	}
	if n := len(f.List()); n != 1 {
		t.Errorf("%d accounts after the refusals, want 1", n)
	}
}

func TestAccountLimit(t *testing.T) {
	f := open(t, nil)
	for i := range DefaultMaxAccounts {
		f.create(t, fmt.Sprintf("user%02d", i), pwAdmin+fmt.Sprint(i), ReadOnly)
	}
	_, err := f.Create(NewAccount{Name: "one-more", Password: pwOther, Role: ReadOnly}, Actor{})
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("account %d: %v, want ErrLimit", DefaultMaxAccounts+1, err)
	}
	if err := f.Delete("user00", Actor{}); err != nil {
		t.Fatal(err)
	}
	f.create(t, "one-more", pwOther, ReadOnly)
}

// TestMustChangeIsNotBypassed has an Administrator who must change the
// password, as an Administrator may change everything else.
func TestMustChangeIsNotBypassed(t *testing.T) {
	f := open(t, nil)
	admin := f.admin(t)
	get := func() Account {
		a, _ := f.Get("root")
		return a
	}
	if _, _, err := f.Update("root", Edit{MustChange: new(true)}, Actor{}); err != nil {
		t.Fatal(err)
	}
	self := Actor{Name: "root", Gen: admin.Gen}
	for _, tt := range []struct {
		name string
		edit Edit
		want error
	}{
		{"clear the flag", Edit{MustChange: new(false)}, ErrForbidden},
		{"the same password", Edit{Password: new(pwAdmin)}, ErrInvalid},
		{"the same password and clear the flag", Edit{Password: new(pwAdmin), MustChange: new(false)}, ErrInvalid},
	} {
		if _, _, err := f.Update("root", tt.edit, self); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, err, tt.want)
		}
		if a := get(); !a.MustChange || a.Gen != admin.Gen {
			t.Fatalf("%s: changed the account: %+v", tt.name, a)
		}
	}
	if err := f.ChangePassword(pwAdmin, pwAdmin, Actor{Name: "root"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("ChangePassword to the same: %v, want ErrInvalid", err)
	}
	if err := f.ChangePassword(pwAdmin, pwOther, Actor{Name: "root"}); err != nil {
		t.Fatal(err)
	}
	if a := get(); a.MustChange {
		t.Error("another password left the flag")
	}
	// Without the flag, and for the console, the password may stay.
	if err := f.ChangePassword(pwOther, pwOther, Actor{Name: "root"}); err != nil {
		t.Errorf("the same password when no change is required: %v", err)
	}
	if _, _, err := f.Update("root", Edit{MustChange: new(true)}, Actor{}); err != nil {
		t.Fatal(err)
	}
	if _, a, err := f.Update("root", Edit{Password: new(pwOther)}, Actor{}); err != nil || a.MustChange {
		t.Errorf("the same password set on the console: %+v, %v", a, err)
	}
}

func TestMustChangeRules(t *testing.T) {
	f := open(t, nil)
	root := f.admin(t)
	adminActor := Actor{Name: "root", Gen: root.Gen}
	a, err := f.Create(NewAccount{Name: "ops", Password: pwOther, Role: Operator}, adminActor)
	if err != nil || !a.MustChange {
		t.Fatalf("created by an administrator: %+v, %v; the password must be changed", a, err)
	}
	a, err = f.Create(NewAccount{Name: "kept", Password: pwThird, Role: Operator, MustChange: new(false)}, adminActor)
	if err != nil || a.MustChange {
		t.Fatalf("created with MustChange false: %+v, %v", a, err)
	}

	ops, _ := f.Get("ops")
	newPW := "ops chose this password"
	if _, a, err := f.Update("ops", Edit{Password: &newPW}, Actor{Name: "ops", Gen: ops.Gen}); err != nil || a.MustChange {
		t.Fatalf("the owner changes its password: %+v, %v; the flag must clear", a, err)
	}
	reset := "reset by the administrator"
	if _, a, err := f.Update("ops", Edit{Password: &reset}, adminActor); err != nil || !a.MustChange {
		t.Fatalf("an administrator resets it: %+v, %v; the flag must be set", a, err)
	}
	if _, a, err := f.Update("ops", Edit{Password: &newPW}, Actor{}); err != nil || a.MustChange {
		t.Fatalf("the console sets it: %+v, %v; the flag must clear", a, err)
	}
	if _, a, err := f.Update("ops", Edit{MustChange: new(true)}, adminActor); err != nil || !a.MustChange {
		t.Fatalf("explicit flag: %+v, %v", a, err)
	}
	if _, a, err := f.Update("ops", Edit{Enabled: new(false)}, adminActor); err != nil || !a.MustChange {
		t.Fatalf("a change that is not a password keeps the flag: %+v, %v", a, err)
	}
}

func TestSelfServiceAndPermissions(t *testing.T) {
	f := open(t, nil)
	root := f.admin(t)
	ops := f.create(t, "ops", pwOther, Operator)
	ro := f.create(t, "ro", pwThird, ReadOnly)
	opsActor := Actor{Name: "ops", Gen: ops.Gen}
	pw := "a brand new passphrase"

	if _, _, err := f.Update("ops", Edit{Password: &pw}, opsActor); err != nil {
		t.Errorf("own password: %v", err)
	}
	opsActor.Gen = 0
	tests := []struct {
		name string
		do   func() error
		want error
	}{
		{"password of another", func() error { _, _, err := f.Update("ro", Edit{Password: &pw}, opsActor); return err }, ErrForbidden},
		{"own role", func() error { _, _, err := f.Update("ops", Edit{Role: new(Administrator)}, opsActor); return err }, ErrForbidden},
		{"own enabled flag", func() error { _, _, err := f.Update("ops", Edit{Enabled: new(true)}, opsActor); return err }, ErrForbidden},
		{"own must-change flag", func() error { _, _, err := f.Update("ops", Edit{MustChange: new(false)}, opsActor); return err }, ErrForbidden},
		{"unlock", func() error { return f.Unlock("ro", opsActor) }, ErrForbidden},
		{"create", func() error {
			_, err := f.Create(NewAccount{Name: "n", Password: pwThird, Role: ReadOnly}, opsActor)
			return err
		}, ErrForbidden},
		{"delete another", func() error { return f.Delete("ro", opsActor) }, ErrForbidden},
		{"delete itself", func() error { return f.Delete("ops", opsActor) }, ErrForbidden},
		{"policy", func() error { return f.UpdatePolicy(func(p *Policy) { p.MinPasswordLength = 20 }, opsActor) }, ErrForbidden},
		{"an actor that is gone", func() error {
			return f.Delete("ro", Actor{Name: "ghost"})
		}, ErrSuperseded},
		{"an actor of another generation", func() error {
			return f.Delete("ro", Actor{Name: "root", Gen: root.Gen + 1})
		}, ErrSuperseded},
		{"an administrator", func() error {
			_, _, err := f.Update("ro", Edit{Password: &pw}, Actor{Name: "root", Gen: root.Gen})
			return err
		}, nil},
	}
	_ = ro
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.do(); !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
	if _, err := f.Create(NewAccount{Name: "n", Password: pwThird, Role: ReadOnly}, Actor{Name: "root"}); err != nil {
		t.Errorf("create by an administrator that gives no Gen: %v", err)
	}
}

func TestChangePasswordNeedsTheOld(t *testing.T) {
	f := open(t, nil)
	f.create(t, "ops", pwOther, Operator)
	f.create(t, "root", pwAdmin, Administrator)
	pw := "the new password!"
	if err := f.ChangePassword("not the password", pw, Actor{Name: "ops", Source: "10.0.0.1"}); !errors.Is(err, ErrInvalidLogin) {
		t.Fatalf("with a wrong old password: %v", err)
	}
	if err := f.ChangePassword(pwOther, "short", Actor{Name: "ops", Source: "10.0.0.1"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("with a weak new password: %v", err)
	}
	if err := f.ChangePassword(pwOther, pw, Actor{Name: "ops", Gen: 1}); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("for an account that changed since: %v", err)
	}
	if err := f.ChangePassword(pwOther, pw, Actor{Name: "ops", Source: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Authenticate("ops", pwOther, ""); err == nil {
		t.Error("the old password still works")
	}
	if a, err := f.Authenticate("ops", pw, ""); err != nil || a.MustChange {
		t.Errorf("the new password: %+v, %v", a, err)
	}
}

// TestChangePasswordIsNoOracle: guesses at the old password wait like failed
// logins, with which they are counted.
func TestChangePasswordIsNoOracle(t *testing.T) {
	f := open(t, nil)
	f.create(t, "ops", pwOther, Operator)
	by := Actor{Name: "ops", Source: "10.0.0.1"}
	var err error
	for n := 0; !errors.Is(err, ErrThrottled); n++ {
		if n > 20 {
			t.Fatal("20 guesses in a row were checked")
		}
		err = f.ChangePassword("not the password", "the new password!", by)
	}
	if err := f.ChangePassword(pwOther, "the new password!", by); !errors.Is(err, ErrThrottled) {
		t.Errorf("the right one during the delay: %v", err)
	}
	if _, err := f.Authenticate("ops", pwOther, by.Source); !errors.Is(err, ErrThrottled) {
		t.Errorf("a login during the delay: %v", err)
	}
}

func TestLastAdministrator(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	second := f.create(t, "second", pwOther, Administrator)
	f.create(t, "ops", pwThird, Operator)
	console := Actor{}

	if err := f.Delete("root", console); err != nil {
		t.Fatalf("deleting one of two administrators: %v", err)
	}
	tests := []struct {
		name string
		do   func() error
	}{
		{"delete", func() error { return f.Delete("second", console) }},
		{"disable", func() error { _, _, err := f.Update("second", Edit{Enabled: new(false)}, console); return err }},
		{"demote", func() error { _, _, err := f.Update("second", Edit{Role: new(Operator)}, console); return err }},
		{"disable and demote in one step", func() error {
			_, _, err := f.Update("second", Edit{Enabled: new(false), Role: new(ReadOnly)}, console)
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.do(); !errors.Is(err, ErrLastAdmin) {
				t.Errorf("error = %v, want ErrLastAdmin", err)
			}
		})
	}
	if got, _ := f.Get("second"); got.Gen != second.Gen || !got.Enabled || got.Role != Administrator {
		t.Errorf("a refused change altered the account: %+v", got)
	}
	if _, _, err := f.Update("ops", Edit{Role: new(Administrator)}, console); err != nil {
		t.Fatal(err)
	}
	if err := f.Delete("second", console); err != nil {
		t.Errorf("with another administrator: %v", err)
	}
	if err := f.Delete("ops", console); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("the other one is now the last: %v", err)
	}
}

func TestGenChanges(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	a := f.create(t, "ops", pwOther, Operator)
	pw := "a new passphrase for ops"
	tests := []struct {
		name    string
		edit    Edit
		changes bool
	}{
		{"password", Edit{Password: &pw}, true},
		{"role", Edit{Role: new(ReadOnly)}, true},
		{"role to the same", Edit{Role: new(ReadOnly)}, false},
		{"disable", Edit{Enabled: new(false)}, true},
		{"disable again", Edit{Enabled: new(false)}, false},
		{"enable", Edit{Enabled: new(true)}, true},
		{"must change", Edit{MustChange: new(true)}, false},
		{"unlock", Edit{Unlock: true}, false},
	}
	last := a.Gen
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, after, err := f.Update("ops", tt.edit, Actor{})
			if err != nil {
				t.Fatal(err)
			}
			if before.Gen != last {
				t.Errorf("before.Gen = %d, want %d", before.Gen, last)
			}
			if changed := after.Gen != before.Gen; changed != tt.changes {
				t.Errorf("Gen changed = %t, want %t", changed, tt.changes)
			}
			last = after.Gen
		})
	}
}

func TestPolicyUpdates(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	f.audit.take()
	if err := f.UpdatePolicy(func(p *Policy) { p.MinPasswordLength = 20; p.Basic = BasicDisabled }, Actor{}); err != nil {
		t.Fatal(err)
	}
	if got := f.Policy(); got.MinPasswordLength != 20 || got.Basic != BasicDisabled {
		t.Errorf("Policy = %+v", got)
	}
	if evs := f.audit.take(); len(evs) != 1 || evs[0].Kind != EventPolicyChanged || evs[0].Detail != "MinPasswordLength Basic" {
		t.Errorf("events = %+v", evs)
	}
	if err := f.UpdatePolicy(func(p *Policy) { p.MinPasswordLength = 5 }, Actor{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a policy below the floor: %v", err)
	}
	if f.Policy().MinPasswordLength != 20 {
		t.Error("a refused policy was applied")
	}
	if err := f.UpdatePolicy(func(*Policy) {}, Actor{}); err != nil || len(f.audit.take()) != 0 {
		t.Errorf("no change must not be reported: %v", err)
	}
	if _, err := f.Create(NewAccount{Name: "ops", Password: "only sixteen char", Role: Operator}, Actor{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a 17-character password under a minimum of 20: %v", err)
	}
	if _, err := f.Create(NewAccount{Name: "ops", Password: "exactly twenty chars", Role: Operator}, Actor{}); err != nil {
		t.Errorf("a 20-character password: %v", err)
	}
	f.reopen(t)
	if got := f.Policy(); got.MinPasswordLength != 20 {
		t.Errorf("the policy was not kept: %+v", got)
	}
}

func TestAuditNeverHasSecrets(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	newPW := "super secret new password"
	if _, _, err := f.Update("root", Edit{Password: &newPW}, Actor{}); err != nil {
		t.Fatal(err)
	}
	_, _ = f.Authenticate("root", "wrong secret guess", "192.0.2.7:4000")
	_, _ = f.Authenticate("root", newPW, "192.0.2.7:4000")
	h, _ := f.mem.Load()
	var hashes []string
	for k, v := range h {
		if isAccountKey(k) {
			a, _ := decodeAccount(v)
			hashes = append(hashes, a.hash)
		}
	}
	for _, e := range f.audit.take() {
		line := fmt.Sprintf("%+v", e)
		for _, secret := range append(hashes, pwAdmin, newPW, "wrong secret guess") {
			if strings.Contains(line, secret) {
				t.Errorf("event %+v has %q", e, secret)
			}
		}
	}
}
