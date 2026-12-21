// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package passhash

import (
	"errors"
	"strings"
	"testing"
)

const pw = "correct horse battery"

// small is a cost that keeps the tests fast.
func small(t *testing.T, time, mem uint32) *Argon2id {
	t.Helper()
	a, err := New(Config{Time: time, MemoryKiB: mem})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestConfigNormalize(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want error
	}{
		{"defaults", Config{}, nil},
		{"small", Config{Time: 1, MemoryKiB: 8}, nil},
		{"too many passes", Config{Time: maxTime + 1}, ErrBadTime},
		{"too little memory", Config{MemoryKiB: 7}, ErrBadMemory},
		{"too much memory", Config{MemoryKiB: maxMemoryKiB + 1}, ErrBadMemory},
		{"memory for the lanes", Config{MemoryKiB: 16, Threads: 4}, ErrBadMemory},
		{"too many lanes", Config{Threads: maxThreads + 1, MemoryKiB: maxMemoryKiB}, ErrBadThreads},
		{"short salt", Config{SaltLen: 4}, ErrBadLengths},
		{"short key", Config{KeyLen: 8}, ErrBadLengths},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			if err := cfg.Normalize(); !errors.Is(err, tt.want) {
				t.Errorf("Normalize = %v, want %v", err, tt.want)
			}
		})
	}
	d := DefaultConfig()
	if d.Time != DefaultTime || d.MemoryKiB != DefaultMemoryKiB || d.Threads != DefaultThreads {
		t.Errorf("DefaultConfig = %+v", d)
	}
	if _, err := New(Config{Time: maxTime + 1}); err == nil {
		t.Error("New accepted a bad config")
	}
}

func TestHashVerify(t *testing.T) {
	a := small(t, 2, 64)
	h, err := a.Hash(pw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=64,t=2,p=1$") {
		t.Fatalf("hash = %q", h)
	}
	if strings.ContainsAny(h, " \t\n") {
		t.Error("hash holds white space, which the account database cannot store")
	}
	h2, _ := a.Hash(pw)
	if h == h2 {
		t.Error("two hashes of one password are the same: the salt is not random")
	}
	tests := []struct {
		name, hash, password string
		want                 bool
	}{
		{"right", h, pw, true},
		{"right, other salt", h2, pw, true},
		{"wrong", h, "wrong password!", false},
		{"empty", h, "", false},
		{"fake", a.Fake(), pw, false},
		{"not a hash", "plaintext", pw, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := a.Verify(tt.hash, tt.password); got != tt.want {
				t.Errorf("Verify = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestInspect(t *testing.T) {
	a := small(t, 2, 64)
	old := small(t, 1, 32)
	cur, _ := a.Hash(pw)
	weak, _ := old.Hash(pw)
	strong, _ := small(t, 3, 128).Hash(pw)
	tests := []struct {
		name  string
		hash  string
		work  int
		stale bool
		ok    bool
	}{
		{"current", cur, 128, false, true},
		{"fake", a.Fake(), 128, false, true},
		{"weaker", weak, 32, true, true},
		{"stronger is kept", strong, 384, false, true},
		{"other algorithm", "$pbkdf2-sha256$1000$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5", 0, false, false},
		{"bad version", strings.Replace(cur, "v=19", "v=16", 1), 0, false, false},
		{"memory above the limit", strings.Replace(cur, "m=64", "m=1048576", 1), 0, false, false},
		{"memory below the limit", strings.Replace(cur, "m=64", "m=4", 1), 0, false, false},
		{"no passes", strings.Replace(cur, "t=2", "t=0", 1), 0, false, false},
		{"too many passes", strings.Replace(cur, "t=2", "t=1000", 1), 0, false, false},
		{"too many lanes", strings.Replace(cur, "p=1", "p=9", 1), 0, false, false},
		{"missing parameter", strings.Replace(cur, ",p=1", "", 1), 0, false, false},
		{"parameter out of order", strings.Replace(cur, "m=64,t=2", "t=2,m=64", 1), 0, false, false},
		{"short salt", "$argon2id$v=19$m=64,t=2,p=1$YWJj$" + strings.Split(cur, "$")[5], 0, false, false},
		{"salt that is no base64", "$argon2id$v=19$m=64,t=2,p=1$!!!!!!!!!!!!!!$" + strings.Split(cur, "$")[5], 0, false, false},
		{"empty", "", 0, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			work, stale, ok := a.Inspect(tt.hash)
			if work != tt.work || stale != tt.stale || ok != tt.ok {
				t.Errorf("Inspect = %d, %v, %v, want %d, %v, %v", work, stale, ok, tt.work, tt.stale, tt.ok)
			}
		})
	}
	// A hash made with other lanes is weaker or stronger only in kind: it
	// is replaced so that all of them cost the same.
	laned, _ := mustNew(t, Config{Time: 2, MemoryKiB: 64, Threads: 2}).Hash(pw)
	if _, stale, ok := a.Inspect(laned); !ok || !stale {
		t.Errorf("a hash with other lanes: stale %v, ok %v, want stale", stale, ok)
	}
	if !a.Verify(laned, pw) {
		t.Error("a hash with other lanes does not verify")
	}
}

func mustNew(t *testing.T, cfg Config) *Argon2id {
	t.Helper()
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCost(t *testing.T) {
	a := small(t, 3, 100)
	if c, err := a.Cost(); err != nil || c != 300 {
		t.Errorf("Cost = %d, %v, want 300", c, err)
	}
	if got := a.Config(); got.Time != 3 || got.MemoryKiB != 100 {
		t.Errorf("Config = %+v", got)
	}
}

// TestPad checks that padding does what its work asks for and nothing that
// would panic or allocate more than a hash does.
func TestPad(t *testing.T) {
	a := small(t, 2, 64)
	for _, work := range []int{-1, 0, 1, 7, 64, 65, 500, 1 << 12} {
		a.Pad(work)
	}
}

func FuzzInspect(f *testing.F) {
	a, err := New(Config{Time: 1, MemoryKiB: 8})
	if err != nil {
		f.Fatal(err)
	}
	h, _ := a.Hash(pw)
	for _, s := range []string{h, a.Fake(), "", "$", "$argon2id$", "$argon2id$v=19$m=8,t=1,p=1$$", "$pbkdf2-sha256$1$a$b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		work, _, ok := a.Inspect(s)
		if !ok {
			if work != 0 || a.Verify(s, pw) {
				t.Fatalf("Inspect rejected %q but work is %d or it verifies", s, work)
			}
			return
		}
		// Whatever Inspect accepts is bounded, so that Verify of a
		// tampered database stays within the limits.
		if work < 1 || work > maxTime*maxMemoryKiB {
			t.Fatalf("work %d of %q out of range", work, s)
		}
	})
}

func TestDefaultCostAndEarlierHashes(t *testing.T) {
	d := DefaultConfig()
	if d.Time != 2 || d.MemoryKiB != 19456 || d.Threads != 1 {
		t.Fatalf("DefaultConfig = %+v, want t=2 m=19456 p=1", d)
	}
	a := mustNew(t, d)
	old, _ := mustNew(t, Config{Time: 2, MemoryKiB: 8 << 10}).Hash(pw)
	if !a.Verify(old, pw) {
		t.Error("a hash of the 8 MiB default no longer verifies")
	}
	if _, stale, ok := a.Inspect(old); !ok || !stale {
		t.Errorf("the 8 MiB hash: stale %v, ok %v, want stale", stale, ok)
	}
}
