// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// retryAfter returns how long err says to wait, or fails the test.
func retryAfter(t *testing.T, err error) time.Duration {
	t.Helper()
	var te *ThrottledError
	if !errors.Is(err, ErrThrottled) || !errors.As(err, &te) {
		t.Fatalf("error = %v, want a ThrottledError", err)
	}
	return te.RetryAfter
}

func TestAuthenticate(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	f.create(t, "off", pwOther, Operator)
	if _, _, err := f.Update("off", Edit{Enabled: new(false)}, Actor{}); err != nil {
		t.Fatal(err)
	}
	f.audit.take()

	tests := []struct {
		name, user, pw string
		ok             bool
		reason         string
	}{
		{"right", "root", pwAdmin, true, ""},
		{"wrong password", "root", "not the password", false, ReasonPassword},
		{"another case of the name", "ROOT", pwAdmin, false, ReasonUnknown},
		{"unknown name", "ghost", pwAdmin, false, ReasonUnknown},
		{"disabled", "off", pwOther, false, ReasonDisabled},
		{"empty password", "root", "", false, ReasonPassword},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := fmt.Sprintf("192.0.2.%d:5000", i)
			acc, err := f.Authenticate(tt.user, tt.pw, src)
			evs := f.audit.take()
			if len(evs) != 1 || evs[0].Subject != tt.user || evs[0].Source != src {
				t.Fatalf("events = %+v", evs)
			}
			if tt.ok {
				if err != nil || acc.Name != "root" || acc.Role != Administrator || evs[0].Kind != EventLogin {
					t.Errorf("= %+v, %v, event %+v", acc, err, evs[0])
				}
				return
			}
			if !errors.Is(err, ErrInvalidLogin) || acc.Name != "" {
				t.Errorf("= %+v, %v, want ErrInvalidLogin", acc, err)
			}
			if evs[0].Kind != EventLoginFailed || evs[0].Detail != tt.reason {
				t.Errorf("event = %+v, want a failure for %q", evs[0], tt.reason)
			}
		})
	}
}

func TestFailedLoginAuditsSafeNames(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	f.audit.take()
	_, _ = f.Authenticate("evil\nname\x1b[31m"+strings.Repeat("x", 200), "x", "")
	evs := f.audit.take()
	if len(evs) != 1 || strings.ContainsAny(evs[0].Subject, "\n\x1b") || len(evs[0].Subject) > 4*MaxNameLength {
		t.Errorf("event = %q", evs[0].Subject)
	}
}

func TestEveryLoginHashesOnce(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	f.create(t, "off", pwOther, Operator)
	if _, _, err := f.Update("off", Edit{Enabled: new(false)}, Actor{}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, user, pw string }{
		{"right", "root", pwAdmin}, {"wrong", "root", "wrong password"}, {"unknown", "ghost", pwAdmin}, {"disabled", "off", pwOther},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := f.hash.verifies.Load()
			_, _ = f.Authenticate(tt.user, tt.pw, "")
			if got := f.hash.verifies.Load() - before; got != 1 {
				t.Errorf("%d checks, want 1, so that the time does not tell the cases apart", got)
			}
		})
	}
	if f.hash.pads.Load() != 0 {
		t.Error("padded although every hash costs the same")
	}
}

func TestPasswordTooLongIsNotHashed(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	before := f.hash.verifies.Load()
	for _, pw := range []string{strings.Repeat("a", 129), strings.Repeat("é", 129), strings.Repeat("a", 1<<20)} {
		if _, err := f.Authenticate("root", pw, ""); !errors.Is(err, ErrInvalidLogin) {
			t.Errorf("%d bytes: %v", len(pw), err)
		}
	}
	if f.hash.verifies.Load() != before {
		t.Error("a password longer than any can be was hashed")
	}
}

func TestStaleHashIsReplacedAtLogin(t *testing.T) {
	weak := cheap(t, 1, 8)
	f := open(t, nil)
	f.cfg.Hasher = weak
	f.reopen(t)
	f.admin(t)
	strong := &countingHasher{Hasher: cheap(t, 2, 64)}
	f.cfg.Hasher = strong
	f.reopen(t)

	if _, err := f.Authenticate("root", "wrong password", ""); err == nil {
		t.Fatal("wrong password accepted")
	}
	if strong.pads.Load() != 1 {
		t.Errorf("%d pads, want 1: a failed login with a weaker hash does the missing work", strong.pads.Load())
	}
	if strong.hashes.Load() != 0 {
		t.Error("a failed login got a new hash")
	}
	if _, err := f.Authenticate("root", pwAdmin, ""); err != nil {
		t.Fatal(err)
	}
	if strong.hashes.Load() != 1 {
		t.Errorf("%d new hashes, want 1", strong.hashes.Load())
	}
	recs, _ := f.mem.Load()
	for k, v := range recs {
		if a, err := decodeAccount(v); isAccountKey(k) && err == nil {
			if _, stale, ok := strong.Inspect(a.hash); !ok || stale {
				t.Errorf("the stored hash is still stale: %q", a.hash)
			}
		}
	}
	if _, err := f.Authenticate("root", pwAdmin, ""); err != nil || strong.hashes.Load() != 1 {
		t.Errorf("a current hash is not replaced again: %v, %d", err, strong.hashes.Load())
	}
	a, _ := f.Get("root")
	if _, err := f.Authenticate("root", pwAdmin, ""); err != nil {
		t.Fatal(err)
	}
	if b, _ := f.Get("root"); b.Gen != a.Gen {
		t.Error("a new hash of the same password changed the Gen, which would end its sessions")
	}
}

func TestFailedRehashWaitsBeforeTrying(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		strong := &countingHasher{Hasher: cheap(t, 2, 64)}
		f.cfg.Hasher = strong
		f.reopen(t)
		f.mem.FailWith(errors.New("flash is worn out"))
		for range 3 {
			if _, err := f.Authenticate("root", pwAdmin, ""); err != nil {
				t.Fatalf("a login must not fail because the new hash could not be saved: %v", err)
			}
		}
		if strong.hashes.Load() != 1 {
			t.Errorf("%d new hashes in a row, want 1 until the cooldown has passed", strong.hashes.Load())
		}
		time.Sleep(rehashCooldown)
		f.mem.FailWith(nil)
		if _, err := f.Authenticate("root", pwAdmin, ""); err != nil || strong.hashes.Load() != 2 {
			t.Errorf("after the cooldown: %v, %d hashes", err, strong.hashes.Load())
		}
	})
}

// failN sends n failed logins for name, each from its own address so that
// only the backoff of the name is seen.
func failN(f *fixture, name string, n int, base int) {
	for i := range n {
		_, _ = f.Authenticate(name, "wrong password", fmt.Sprintf("10.1.%d.%d", (base+i)/250, (base+i)%250))
	}
}

func TestBackoffPerAccount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		failN(f, "root", 3, 0)
		if _, err := f.Authenticate("root", "wrong again", "10.9.9.9"); !errors.Is(err, ErrInvalidLogin) {
			t.Fatalf("the fourth failure itself is checked: %v", err)
		}
		verifies := f.hash.verifies.Load()
		for _, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second, 15 * time.Second} {
			_, err := f.Authenticate("root", pwAdmin, "10.9.9.9")
			if got := retryAfter(t, err); got != want {
				t.Fatalf("RetryAfter = %v, want %v", got, want)
			}
			if f.hash.verifies.Load() != verifies {
				t.Fatal("a throttled login was hashed")
			}
			time.Sleep(want - time.Millisecond)
			if _, err := f.Authenticate("root", pwAdmin, "10.9.9.9"); !errors.Is(err, ErrThrottled) {
				t.Fatalf("1 ms early: %v", err)
			}
			time.Sleep(time.Millisecond)
			if want == 15*time.Second {
				break
			}
			if _, err := f.Authenticate("root", "wrong again", "10.9.9.9"); !errors.Is(err, ErrInvalidLogin) {
				t.Fatalf("after the wait: %v", err)
			}
			verifies = f.hash.verifies.Load()
		}
		if _, err := f.Authenticate("root", pwAdmin, "10.9.9.9"); err != nil {
			t.Fatalf("the right password after the wait: %v", err)
		}
		failN(f, "root", 3, 100)
		if _, err := f.Authenticate("root", pwAdmin, "10.9.9.9"); err != nil {
			t.Errorf("a success forgets the failures: %v", err)
		}
	})
}

func TestBackoffDoesNotTellWhichNamesExist(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		var waits [2][]time.Duration
		for i, name := range []string{"root", "ghost"} {
			for n := range 8 {
				_, err := f.Authenticate(name, "wrong password", fmt.Sprintf("10.2.%d.%d", i, n))
				if te, ok := errors.AsType[*ThrottledError](err); ok {
					waits[i] = append(waits[i], te.RetryAfter)
				} else {
					waits[i] = append(waits[i], 0)
				}
			}
		}
		if !slices.Equal(waits[0], waits[1]) {
			t.Errorf("an existing name backs off as %v, an unknown one as %v", waits[0], waits[1])
		}
	})
}

func TestBackoffPerSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		f.create(t, "ops", pwOther, Operator)
		const bad = "198.51.100.7"
		for i := range 6 {
			if _, err := f.Authenticate(fmt.Sprintf("user%d", i), "wrong password", bad+":4000"); !errors.Is(err, ErrInvalidLogin) {
				t.Fatalf("failure %d, the sixth is the one that starts the delay: %v", i, err)
			}
		}
		_, err := f.Authenticate("ops", pwOther, bad+":4001")
		if got := retryAfter(t, err); got != time.Second {
			t.Fatalf("after the free failures: RetryAfter = %v", got)
		}
		if _, err := f.Authenticate("ops", pwOther, "198.51.100.8"); err != nil {
			t.Errorf("another address: %v", err)
		}
		if _, err := f.Authenticate("ops", pwOther, ""); err != nil {
			t.Errorf("the console has no address to count: %v", err)
		}
		time.Sleep(time.Second)
		if _, err := f.Authenticate("ops", pwOther, bad); err != nil {
			t.Errorf("after the delay: %v", err)
		}
	})
}

func TestSourceGrouping(t *testing.T) {
	tests := []struct{ a, b string }{
		{"203.0.113.5", "203.0.113.5:80"},
		{"[2001:db8:1:2::1]:80", "2001:db8:1:2:ffff::9"},
		{"::ffff:203.0.113.5", "203.0.113.5"},
		{"fe80::1%eth0", "fe80::1"},
	}
	for _, tt := range tests {
		if SourceKey(tt.a) != SourceKey(tt.b) {
			t.Errorf("%q and %q are counted apart: %q, %q", tt.a, tt.b, SourceKey(tt.a), SourceKey(tt.b))
		}
	}
	if SourceKey("203.0.113.5") == SourceKey("203.0.113.6") || SourceKey("2001:db8:1:2::1") == SourceKey("2001:db8:1:3::1") {
		t.Error("different hosts are counted together")
	}
	if SourceKey("") != "" || len(SourceKey(strings.Repeat("z", 500))) > 64 {
		t.Error("the console is not counted, and long strings are cut")
	}
}

func TestSuccessDoesNotClearTheSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.create(t, "mine", pwOther, ReadOnly)
		const bad = "198.51.100.7"
		// A new name for each try, so that no name is delayed.
		for i := range 6 {
			_, _ = f.Authenticate(fmt.Sprintf("guess%d", i), "wrong password", bad)
		}
		time.Sleep(time.Second)
		if _, err := f.Authenticate("mine", pwOther, bad); err != nil {
			t.Fatalf("login with its own account: %v", err)
		}
		if n := f.throttle.sources[bad].fails; n != 6 {
			t.Errorf("%d failures of the address after a success, want 6", n)
		}
		_, _ = f.Authenticate("guess6", "wrong password", bad)
		_, err := f.Authenticate("guess7", "wrong password", bad)
		if got := retryAfter(t, err); got != 2*time.Second {
			t.Errorf("RetryAfter = %v, want 2s: the seventh failure of the address", got)
		}
	})
}

func TestFailuresAreForgottenAfterAWhile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		failN(f, "root", 4, 0)
		if _, err := f.Authenticate("root", pwAdmin, "10.9.9.9"); !errors.Is(err, ErrThrottled) {
			t.Fatalf("right after: %v", err)
		}
		time.Sleep(DefaultFailureMemory)
		if _, err := f.Authenticate("root", pwAdmin, "10.9.9.9"); err != nil {
			t.Errorf("after the memory: %v", err)
		}
	})
}

func TestTrackedNamesAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, func(c *Config) { c.MaxTracked = 8 })
		f.admin(t)
		for i := range 100 {
			_, _ = f.Authenticate(fmt.Sprintf("guess%d", i), "wrong password", fmt.Sprintf("10.3.0.%d", i))
			time.Sleep(time.Millisecond)
		}
		f.mu.Lock()
		names, sources := len(f.throttle.names), len(f.throttle.sources)
		f.mu.Unlock()
		if names > 8 || sources > 8 {
			t.Errorf("%d names and %d addresses tracked, at most 8 each", names, sources)
		}
		if _, err := f.Authenticate("root", pwAdmin, "10.4.0.1"); err != nil {
			t.Errorf("a flood of names must not lock out the administrator: %v", err)
		}
	})
}

func TestConcurrentLoginsGetNoMoreTries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		var wg sync.WaitGroup
		var mu sync.Mutex
		var throttled, invalid int
		for i := range 12 {
			wg.Go(func() {
				_, err := f.Authenticate("root", "wrong password", fmt.Sprintf("10.5.0.%d", i))
				mu.Lock()
				defer mu.Unlock()
				if errors.Is(err, ErrThrottled) {
					throttled++
				} else if errors.Is(err, ErrInvalidLogin) {
					invalid++
				}
			})
		}
		wg.Wait()
		if invalid != 4 || throttled != 8 {
			t.Errorf("%d checked and %d throttled, want 4 (3 free and the one that starts the delay) and 8", invalid, throttled)
		}
	})
}

func TestLockout(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		f := open(t, func(c *Config) {
			c.AccountBackoff = Backoff{Free: 1000, Base: time.Second, Max: time.Second}
			c.SourceBackoff = Backoff{Free: 1000, Base: time.Second, Max: time.Second}
		})
		f.admin(t)
		f.create(t, "ops", pwOther, Operator)
		err := f.UpdatePolicy(func(p *Policy) {
			p.LockoutThreshold, p.LockoutDuration, p.LockoutCounterResetAfter = 3, 5*time.Minute, time.Minute
		}, Actor{})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}

	t.Run("locks and ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := setup(t)
			failN(f, "ops", 3, 0)
			if !f.Locked("ops") || f.Locked("root") {
				t.Fatalf("Locked(ops) = %t, Locked(root) = %t", f.Locked("ops"), f.Locked("root"))
			}
			_, err := f.Authenticate("ops", pwOther, "10.9.9.9")
			if got := retryAfter(t, err); got != 5*time.Minute {
				t.Errorf("RetryAfter = %v", got)
			}
			if evs := f.audit.take(); evs[len(evs)-1].Detail != ReasonLocked {
				t.Errorf("last event = %+v, want a lockout", evs[len(evs)-1])
			}
			time.Sleep(5*time.Minute - time.Second)
			if !f.Locked("ops") {
				t.Error("the lockout ended early")
			}
			time.Sleep(time.Second)
			if f.Locked("ops") {
				t.Error("the lockout did not end")
			}
			if _, err := f.Authenticate("ops", pwOther, "10.9.9.9"); err != nil {
				t.Errorf("after the lockout: %v", err)
			}
		})
	})
	t.Run("counts only inside the window", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := setup(t)
			failN(f, "ops", 2, 0)
			time.Sleep(time.Minute)
			failN(f, "ops", 2, 10)
			if f.Locked("ops") {
				t.Error("locked by failures a window apart")
			}
		})
	})
	t.Run("the right password on the last try lifts it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := setup(t)
			failN(f, "ops", 2, 0)
			if _, err := f.Authenticate("ops", pwOther, "10.9.9.9"); err != nil {
				t.Fatalf("the third try with the right password: %v", err)
			}
			if f.Locked("ops") {
				t.Error("a successful login locked the account")
			}
			failN(f, "ops", 2, 20)
			if f.Locked("ops") {
				t.Error("a success must clear the count")
			}
		})
	})
	t.Run("an administrator unlocks", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := setup(t)
			failN(f, "ops", 3, 0)
			if _, _, err := f.Update("ops", Edit{Unlock: true}, Actor{}); err != nil {
				t.Fatal(err)
			}
			if f.Locked("ops") {
				t.Error("still locked")
			}
			if _, err := f.Authenticate("ops", pwOther, "10.9.9.9"); err != nil {
				t.Error(err)
			}
		})
	})
	t.Run("turning lockout off unlocks", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := setup(t)
			failN(f, "ops", 3, 0)
			if err := f.UpdatePolicy(func(p *Policy) { p.LockoutThreshold = 0 }, Actor{}); err != nil {
				t.Fatal(err)
			}
			if f.Locked("ops") {
				t.Error("still locked")
			}
		})
	})
	t.Run("unknown names lock like known ones", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := setup(t)
			failN(f, "ghost", 3, 0)
			if !f.Locked("ghost") {
				t.Error("an unknown name that was tried 3 times is not locked, which would tell it does not exist")
			}
		})
	})
	t.Run("not by default", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := open(t, func(c *Config) { c.AccountBackoff = Backoff{Free: 1000, Base: time.Second, Max: time.Second} })
			f.admin(t)
			failN(f, "root", 50, 0)
			if f.Locked("root") {
				t.Error("locked without a LockoutThreshold")
			}
		})
	})
}

func TestBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, func(c *Config) {
			c.HashSlots, c.HashQueue, c.HashWait = 1, 1, 3*time.Second
		})
		f.admin(t)
		gate, entered := f.hash.holdBack()
		var wg sync.WaitGroup
		errs := make([]error, 3)
		wg.Go(func() { _, errs[0] = f.Authenticate("root", pwAdmin, "10.6.0.1") })
		<-entered
		wg.Go(func() { _, errs[1] = f.Authenticate("root", pwAdmin, "10.6.0.2") })
		synctest.Wait()
		_, errs[2] = f.Authenticate("root", pwAdmin, "10.6.0.3")
		if !errors.Is(errs[2], ErrBusy) {
			t.Errorf("the third login with one slot and one place to wait: %v, want ErrBusy at once", errs[2])
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if !errors.Is(errs[1], ErrBusy) {
			t.Errorf("the second login after waiting for the slot: %v, want ErrBusy", errs[1])
		}
		gate <- struct{}{}
		wg.Wait()
		if errs[0] != nil {
			t.Errorf("the first login: %v", errs[0])
		}
		if f.hash.verifies.Load() != 1 {
			t.Errorf("%d checks, want only the first", f.hash.verifies.Load())
		}
		f.hash.letThrough()
		failN(f, "root", 3, 0)
		if _, err := f.Authenticate("root", pwAdmin, "10.6.0.9"); err != nil {
			t.Errorf("the logins refused as busy must not have counted: %v", err)
		}
	})
}

func TestBusyDoesNotCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, func(c *Config) { c.HashSlots, c.HashQueue = 1, 0 })
		f.admin(t)
		gate, entered := f.hash.holdBack()
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = f.Authenticate("root", pwAdmin, "10.6.0.1") })
		<-entered
		for i := range 10 {
			if _, err := f.Authenticate("root", "wrong password", fmt.Sprintf("10.7.0.%d", i)); !errors.Is(err, ErrBusy) {
				t.Fatalf("login %d: %v, want ErrBusy", i, err)
			}
		}
		gate <- struct{}{}
		wg.Wait()
		f.hash.letThrough()
		if _, err := f.Authenticate("root", pwAdmin, "10.8.0.1"); err != nil {
			t.Errorf("ten refused logins locked the account out: %v", err)
		}
	})
}

// TestRaceWithAChange changes the store while a password is hashed for
// something that was allowed before.
func TestRaceWithAChange(t *testing.T) {
	login := func(f *fixture) error { _, err := f.Authenticate("ops", pwOther, "10.6.0.1"); return err }
	edit := func(e Edit) func(*fixture) error {
		return func(f *fixture) error { _, _, err := f.Update("ops", e, Actor{}); return err }
	}
	for _, tt := range []struct {
		name   string
		start  func(*fixture) error
		change func(*fixture) error
		want   error
	}{
		{"login, disabled", login, edit(Edit{Enabled: new(false)}), ErrInvalidLogin},
		{"login, another password", login, edit(Edit{Password: new(pwThird)}), ErrInvalidLogin},
		{"login, made again", login, func(f *fixture) error {
			if err := f.Delete("ops", Actor{}); err != nil {
				return err
			}
			_, err := f.Create(NewAccount{Name: "ops", Password: pwThird, Role: Operator}, Actor{})
			return err
		}, ErrInvalidLogin},
		{"create, the name is taken", func(f *fixture) error {
			_, err := f.Create(NewAccount{Name: "new", Password: pwOther, Role: Administrator}, Actor{})
			return err
		}, func(f *fixture) error {
			_, err := f.Create(NewAccount{Name: "new", Password: pwThird, Role: ReadOnly}, Actor{})
			return err
		}, ErrExists},
		{"create, the administrator is gone", func(f *fixture) error {
			_, err := f.Create(NewAccount{Name: "new", Password: pwOther, Role: Administrator}, Actor{Name: "second"})
			return err
		}, func(f *fixture) error { return f.Delete("second", Actor{}) }, ErrSuperseded},
		{"own password, a change is required", func(f *fixture) error {
			_, _, err := f.Update("ops", Edit{Password: new(pwOther)}, Actor{Name: "ops"})
			return err
		}, edit(Edit{MustChange: new(true)}), ErrSuperseded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := open(t, nil)
				f.admin(t)
				f.create(t, "second", pwOther, Administrator)
				f.create(t, "ops", pwOther, Operator)
				gate, entered := f.hash.holdBack()
				var wg sync.WaitGroup
				var err error
				wg.Go(func() { err = tt.start(f) })
				<-entered
				f.hash.letThrough()
				if err := tt.change(f); err != nil {
					t.Fatal(err)
				}
				gate <- struct{}{}
				wg.Wait()
				if !errors.Is(err, tt.want) {
					t.Errorf("= %v, want %v", err, tt.want)
				}
			})
		})
	}
}

func TestCostError(t *testing.T) {
	f := open(t, nil)
	f.admin(t)
	f.cfg.Hasher = brokenHasher{f.hash}
	f.reopen(t)
	if _, err := f.Authenticate("root", pwAdmin, ""); err == nil || errors.Is(err, ErrInvalidLogin) {
		t.Errorf("= %v, want the error of the Hasher", err)
	}
}

type brokenHasher struct{ Hasher }

func (brokenHasher) Cost() (int, error) { return 0, errors.New("hasher is not configured") }

func TestRecheck(t *testing.T) {
	lockout := func(f *fixture) {
		if err := f.UpdatePolicy(func(p *Policy) {
			p.LockoutThreshold, p.LockoutDuration, p.LockoutCounterResetAfter = 2, 20*time.Second, 20*time.Second
		}, Actor{}); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(e Edit) func(*fixture) error {
		return func(f *fixture) error {
			_, _, err := f.Update("op", e, Actor{})
			return err
		}
	}
	for _, tt := range []struct {
		name   string
		change func(f *fixture) error
		want   bool
	}{
		{"nothing", func(*fixture) error { return nil }, true},
		{"failed logins", func(f *fixture) error { failN(f, "op", 1, 0); return nil }, true},
		{"another account", func(f *fixture) error { return f.Delete("other", Actor{}) }, true},
		{"password", edit(Edit{Password: new(pwOther)}), false},
		{"same password", edit(Edit{Password: new(pwAdmin)}), false},
		{"role", edit(Edit{Role: new(ReadOnly)}), false},
		{"disabled", edit(Edit{Enabled: new(false)}), false},
		{"must change", edit(Edit{MustChange: new(true)}), false},
		{"deleted", func(f *fixture) error { return f.Delete("op", Actor{}) }, false},
		{"made again", func(f *fixture) error {
			if err := f.Delete("op", Actor{}); err != nil {
				return err
			}
			_, err := f.Create(NewAccount{Name: "op", Password: pwAdmin, Role: Operator}, Actor{})
			return err
		}, false},
		{"locked", func(f *fixture) error { failN(f, "op", 2, 0); return nil }, false},
		{"lockout over", func(f *fixture) error {
			failN(f, "op", 2, 0)
			time.Sleep(21 * time.Second)
			return nil
		}, false},
		{"locked by too long passwords, over", func(f *fixture) error {
			for i := range 2 {
				_, _ = f.Authenticate("op", strings.Repeat("x", 1000), fmt.Sprintf("10.1.0.%d", i))
			}
			time.Sleep(21 * time.Second)
			return nil
		}, false},
		{"unlocked", func(f *fixture) error { failN(f, "op", 2, 0); return f.Unlock("op", Actor{}) }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := open(t, nil)
				f.admin(t)
				f.create(t, "op", pwAdmin, Operator)
				f.create(t, "other", pwOther, Operator)
				lockout(f)
				since := time.Now()
				a, err := f.Authenticate("op", pwAdmin, "")
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Second)
				if err := tt.change(f); err != nil {
					t.Fatal(err)
				}
				verifies := f.hash.verifies.Load()
				if got, ok := f.Recheck(a, since); ok != tt.want || ok && got.Name != "op" {
					t.Errorf("Recheck = %+v, %t, want %t", got, ok, tt.want)
				}
				if f.hash.verifies.Load() != verifies {
					t.Error("Recheck hashed a password")
				}
			})
		})
	}
}

// TestThrottled checks that Throttled says what Authenticate then does, and
// counts nothing itself.
func TestThrottled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		for i := range 12 {
			for range 10 {
				f.Throttled("root", "192.0.2.1")
			}
			want := f.Throttled("root", "192.0.2.1")
			if want != (i >= 4) {
				t.Errorf("after %d logins: Throttled = %t", i, want)
			}
			_, err := f.Authenticate("root", "wrong password", "192.0.2.1")
			if errors.Is(err, ErrThrottled) != want {
				t.Errorf("after %d logins: Throttled = %t, then %v", i, want, err)
			}
		}
		if f.Throttled("root", "192.0.2.2") != true || f.Throttled("other", "192.0.2.2") {
			t.Error("the backoff of a name is not the one of all")
		}
		for i := range 8 {
			_, _ = f.Authenticate(fmt.Sprintf("name%d", i), "wrong password", "192.0.2.3")
		}
		if !f.Throttled("root2", "192.0.2.3") {
			t.Error("the address is not throttled for another name")
		}
		time.Sleep(time.Hour)
		if f.Throttled("root", "192.0.2.1") {
			t.Error("still throttled after the delay")
		}
	})
}
