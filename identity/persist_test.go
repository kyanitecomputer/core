// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"src.kyanite.computer/core/cfgstore"
)

func TestReopen(t *testing.T) {
	f := open(t, func(c *Config) { c.Now = tick() })
	root := f.admin(t)
	ops := f.create(t, "Ops Team: night/shift", pwOther, Operator)
	pw := "a changed passphrase"
	if _, _, err := f.Update("Ops Team: night/shift", Edit{Password: &pw, Enabled: new(false)}, Actor{Name: "root"}); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if got := f.List(); len(got) != 2 || got[0].Name != "root" || got[0].Gen != root.Gen {
		t.Fatalf("List = %+v", got)
	}
	got, _ := f.Get("Ops Team: night/shift")
	if got.Enabled || !got.MustChange || got.Role != Operator || got.Created != ops.Created || got.Gen == ops.Gen {
		t.Errorf("account = %+v", got)
	}
	if _, err := f.Authenticate("root", pwAdmin, ""); err != nil {
		t.Errorf("login after a restart: %v", err)
	}
	if err := f.Delete("Ops Team: night/shift", Actor{}); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if _, ok := f.Get("Ops Team: night/shift"); ok {
		t.Error("a deleted account is back")
	}
}

// TestStoredKeysAreKept: nothing sets SSH keys yet, but a change must not lose
// those of a later version.
func TestStoredKeysAreKept(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	a := *f.accts["root"]
	a.Keys = []SSHKey{{Type: "ssh-ed25519", Blob: []byte("blob"), Comment: "laptop", Added: time.Unix(1, 0)}}
	if err := f.mem.Put(accountKey("root"), a.encode()); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if _, _, err := f.Update("root", Edit{Password: new(pwOther)}, Actor{}); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if got, _ := f.Get("root"); len(got.Keys) != 1 || got.Keys[0].Comment != "laptop" || !slices.Equal(got.Keys[0].Blob, a.Keys[0].Blob) {
		t.Errorf("Keys = %+v", got.Keys)
	}
}

func TestAChangeThatCannotBeSavedChangesNothing(t *testing.T) {
	f := open(t, func(c *Config) { c.Now = tick() })
	root := f.admin(t)
	f.create(t, "ops", pwOther, Operator)
	f.audit.take()
	f.mem.FailWith(errors.New("flash fails"))

	pw := "the changed password"
	steps := []struct {
		name string
		do   func() error
	}{
		{"create", func() error {
			_, err := f.Create(NewAccount{Name: "new", Password: pwThird, Role: ReadOnly}, Actor{})
			return err
		}},
		{"password", func() error { _, _, err := f.Update("ops", Edit{Password: &pw}, Actor{}); return err }},
		{"role", func() error { _, _, err := f.Update("ops", Edit{Role: new(ReadOnly)}, Actor{}); return err }},
		{"delete", func() error { return f.Delete("ops", Actor{}) }},
		{"policy", func() error { return f.UpdatePolicy(func(p *Policy) { p.MinPasswordLength = 30 }, Actor{}) }},
	}
	for _, s := range steps {
		if err := s.do(); err == nil || !strings.Contains(err.Error(), "flash fails") {
			t.Errorf("%s: %v, want the error of the storage", s.name, err)
		}
	}
	if _, ok := f.Get("new"); ok {
		t.Error("an account that could not be saved exists")
	}
	if got, _ := f.Get("ops"); got.Role != Operator || got.Gen == 0 {
		t.Errorf("ops = %+v", got)
	}
	if f.Policy().MinPasswordLength != MinPasswordFloor {
		t.Error("a policy that could not be saved is in force")
	}
	if _, err := f.Authenticate("ops", pwOther, ""); err != nil {
		t.Errorf("the old password must still work: %v", err)
	}
	if evs := f.audit.take(); len(evs) != 1 || evs[0].Kind != EventLogin {
		t.Errorf("events = %+v, want only the login", evs)
	}
	f.mem.FailWith(nil)
	f.reopen(t)
	if got := f.List(); len(got) != 2 || got[0].Gen != root.Gen {
		t.Errorf("after a restart: %+v", got)
	}
}

func TestUnreadableRecords(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	f.create(t, "ops", pwOther, Operator)
	good, _ := f.mem.Load()
	badKey := accountKey("lost")
	if err := f.mem.Put(badKey, []byte{recordVersion, 1}); err != nil {
		t.Fatal(err)
	}
	future := append([]byte{recordVersion + 1}, good[accountKey("ops")][1:]...)
	if err := f.mem.Put(accountKey("future"), future); err != nil {
		t.Fatal(err)
	}
	if err := f.mem.Put(accountKey("moved"), good[accountKey("ops")]); err != nil {
		t.Fatal(err)
	}
	if err := f.mem.Put(PolicyKey, []byte{9}); err != nil {
		t.Fatal(err)
	}
	if err := f.mem.Put("unrelated", []byte("a later kind of record")); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if got := f.List(); len(got) != 2 {
		t.Errorf("List = %+v, want the two readable accounts", got)
	}
	want := DefaultPolicy()
	want.Basic = BasicDisabled
	if got := f.Policy(); got != want {
		t.Errorf("Policy = %+v, want %+v for an unreadable one", got, want)
	}
	damaged := f.Damaged()
	slices.Sort(damaged)
	wantKeys := []string{PolicyKey, badKey, accountKey("future"), accountKey("moved")}
	slices.Sort(wantKeys)
	if !slices.Equal(damaged, wantKeys) {
		t.Errorf("Damaged = %v, want %v", damaged, wantKeys)
	}
	if _, err := f.Authenticate("root", pwAdmin, ""); err != nil {
		t.Errorf("login with damaged records elsewhere: %v", err)
	}
	if _, err := f.Create(NewAccount{Name: "lost", Password: pwThird, Role: ReadOnly}, Actor{}); !errors.Is(err, ErrDamaged) {
		t.Errorf("creating over a damaged record: %v, want ErrDamaged", err)
	}
	if n, err := f.RemoveDamaged(); err != nil || n != 4 {
		t.Fatalf("RemoveDamaged = %d, %v", n, err)
	}
	f.create(t, "lost", pwThird, ReadOnly)
	f.reopen(t)
	if len(f.Damaged()) != 0 || len(f.List()) != 3 {
		t.Errorf("after the removal: damaged %v, %d accounts", f.Damaged(), len(f.List()))
	}
	if keys := f.mem.Keys(); !slices.Contains(keys, "unrelated") {
		t.Errorf("a record of another kind was removed: %v", keys)
	}
}

// TestDamagedPolicy: a policy that cannot be read may have disabled Basic, so
// Basic stays off until an administrator says otherwise, and no repair may
// lose what he said.
func TestDamagedPolicy(t *testing.T) {
	disabled := DefaultPolicy()
	disabled.Basic = BasicDisabled
	set := func(basic BasicAuth) func(*testing.T, *fixture) {
		return func(t *testing.T, f *fixture) {
			if err := f.UpdatePolicy(func(p *Policy) { p.Basic = basic }, Actor{}); err != nil {
				t.Fatal(err)
			}
			if d := f.Damaged(); len(d) != 0 {
				t.Errorf("Damaged = %v after the policy was set", d)
			}
		}
	}
	repair := func(want int) func(*testing.T, *fixture) {
		return func(t *testing.T, f *fixture) {
			if n, err := f.RemoveDamaged(); n != want || err != nil {
				t.Errorf("RemoveDamaged = %d, %v, want %d", n, err, want)
			}
		}
	}
	for _, tt := range []struct {
		name  string
		steps []func(*testing.T, *fixture)
		want  BasicAuth
	}{
		{"nothing", nil, BasicDisabled},
		{"repaired", []func(*testing.T, *fixture){repair(1)}, BasicDisabled},
		{"set again", []func(*testing.T, *fixture){set(BasicUnadvertised), repair(0)}, BasicUnadvertised},
		{"set to what holds", []func(*testing.T, *fixture){set(BasicDisabled), repair(0)}, BasicDisabled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := open(t, nil)
			f.admin(t)
			bad := disabled.encode()
			if err := f.mem.Put(PolicyKey, bad[:len(bad)-1]); err != nil {
				t.Fatal(err)
			}
			f.reopen(t)
			for _, step := range tt.steps {
				step(t, f)
			}
			for _, when := range []string{"at once", "after a restart"} {
				if got := f.Policy().Basic; got != tt.want {
					t.Errorf("%s: Basic = %s, want %s", when, got, tt.want)
				}
				f.reopen(t)
			}
		})
	}
}

type failingLoad struct{ Storage }

func (failingLoad) Load() (map[string][]byte, error) { return nil, errors.New("flash unreadable") }

func TestStorageThatCannotBeRead(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Storage, cfg.Hasher = failingLoad{&Memory{}}, cheap(t, 1, 8)
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "flash unreadable") {
		t.Errorf("New = %v", err)
	}
}

func TestOnScree(t *testing.T) {
	st, err := cfgstore.OpenRAMPage(2*1024*1024, cfgstore.MaxRAMPageSize)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := st.Namespace("identity")
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Storage, cfg.Hasher, cfg.Now = NewKVStorage(ns), cheap(t, 1, 8), tick()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(NewAccount{Name: "root", Password: pwAdmin, Role: Administrator}, Actor{}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePolicy(func(p *Policy) { p.MinPasswordLength = 16 }, Actor{}); err != nil {
		t.Fatal(err)
	}
	if err := st.Set("other", []byte("config")); err != nil {
		t.Fatal(err)
	}

	ns2, err := st.Namespace("identity")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Storage = NewKVStorage(ns2)
	s, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.Get("root")
	if !ok || s.Policy().MinPasswordLength != 16 {
		t.Fatalf("after reopening: %+v %t, policy %+v", got, ok, s.Policy())
	}
	if _, err := s.Authenticate("root", pwAdmin, ""); err != nil {
		t.Error(err)
	}
	if err := s.Delete("root", Actor{}); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("= %v", err)
	}
	if v, err := st.Get("other"); err != nil || string(v) != "config" {
		t.Errorf("the config namespace = %q, %v", v, err)
	}
}

func TestMaxRecordFitsAJournalUnit(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	a := f.accts["root"]
	a.Name = strings.Repeat("é", MaxNameLength)
	a.Keys = nil
	for range 8 {
		a.Keys = append(a.Keys, SSHKey{Type: "ssh-rsa", Blob: make([]byte, 280), Comment: strings.Repeat("c", MaxCommentLength), Added: time.Unix(1, 0)})
	}
	if n := len(a.encode()); n > DefaultMaxRecord {
		t.Errorf("8 RSA-2048 keys with comments take %d bytes, more than DefaultMaxRecord %d", n, DefaultMaxRecord)
	}
}

// TestBeginErase: whatever takes a password hash out of the storage says so
// before, and says when the hash is gone.
func TestBeginErase(t *testing.T) {
	stronger := func(t *testing.T, f *fixture) {
		f.cfg.Hasher = cheap(t, 2, 64)
		f.reopen(t)
	}
	for _, tt := range []struct {
		name  string
		setup func(*testing.T, *fixture)
		do    func(*fixture) error
		want  int
	}{
		{"password", nil, func(f *fixture) error {
			_, _, err := f.Update("ops", Edit{Password: new(pwThird)}, Actor{})
			return err
		}, 1},
		{"delete", nil, func(f *fixture) error { return f.Delete("ops", Actor{}) }, 1},
		{"login that renews the hash", stronger, func(f *fixture) error {
			_, err := f.Authenticate("ops", pwOther, "")
			return err
		}, 1},
		{"unreadable account", func(t *testing.T, f *fixture) {
			recs, _ := f.mem.Load()
			rec := recs[accountKey("ops")]
			rec[0] = recordVersion + 1
			if err := f.mem.Put(accountKey("ops"), rec); err != nil {
				t.Fatal(err)
			}
			f.reopen(t)
		}, func(f *fixture) error {
			_, err := f.RemoveDamaged()
			return err
		}, 1},
		{"login", nil, func(f *fixture) error {
			_, err := f.Authenticate("ops", pwOther, "")
			return err
		}, 0},
		{"role", nil, func(f *fixture) error {
			_, _, err := f.Update("ops", Edit{Role: new(ReadOnly)}, Actor{})
			return err
		}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var f *fixture
			var hash string
			stored := func() bool {
				recs, _ := f.mem.Load()
				return bytes.Contains(recs[accountKey("ops")], []byte(hash))
			}
			begun, ended := 0, 0
			f = open(t, func(c *Config) {
				c.BeginErase = func() func() {
					begun++
					if !stored() {
						t.Error("the hash was gone before BeginErase")
					}
					return func() {
						ended++
						if stored() {
							t.Error("the hash is still stored at the end")
						}
					}
				}
			})
			f.admin(t)
			f.create(t, "ops", pwOther, Operator)
			hash = f.accts["ops"].hash
			if tt.setup != nil {
				tt.setup(t, f)
			}
			if err := tt.do(f); err != nil {
				t.Fatal(err)
			}
			if begun != tt.want || ended != tt.want {
				t.Errorf("BeginErase was called %d times and ended %d times, want %d", begun, ended, tt.want)
			}
		})
	}
}
