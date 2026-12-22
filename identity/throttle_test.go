// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const home = "192.0.2.10" // the address of the owner

// TestLongNamesTakeNoMemory: whoever logs in chooses the length of the name,
// and the string it is a part of.
func TestLongNamesTakeNoMemory(t *testing.T) {
	long := func(i int) string { return fmt.Sprintf("%04d", i) + strings.Repeat("x", 1<<20) }
	for _, tt := range []struct {
		name string
		user func(i int) string
	}{
		{"1 MiB", long},
		{"part of 1 MiB", func(i int) string { return long(i)[:4] }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := open(t, nil)
				f.cfg.Audit = nil
				f.reopen(t)
				heap := func() int {
					runtime.GC()
					var m runtime.MemStats
					runtime.ReadMemStats(&m)
					return int(m.HeapAlloc)
				}
				before := heap()
				for i := range 64 {
					if _, err := f.Authenticate(tt.user(i), "wrong password", fmt.Sprintf("10.0.0.%d", i)); !errors.Is(err, ErrInvalidLogin) {
						t.Fatal(err)
					}
				}
				if n := heap() - before; n > 8<<20 {
					t.Errorf("64 logins left %d MiB", n>>20)
				}
				if n := len(f.throttle.names); n != 64 {
					t.Errorf("%d names, want 64", n)
				}
				for k := range f.throttle.names {
					if len(k) > 64 {
						t.Errorf("a key of %d bytes", len(k))
					}
				}
			})
		})
	}
	t.Run("throttled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := open(t, nil)
			failN(f, long(1), 4, 0)
			if _, err := f.Authenticate(long(1), "wrong password", home); !errors.Is(err, ErrThrottled) || !f.Throttled(long(1), home) {
				t.Errorf("a long name is not delayed like others: %v", err)
			}
			if f.Throttled(long(2), home) {
				t.Error("another long name is delayed too")
			}
		})
	})
}

// TestFloodDoesNotEndADelay: names that cost an attacker nothing must not
// push out the count of the administrator's name.
func TestFloodDoesNotEndADelay(t *testing.T) {
	const tracked = 8
	flood := func(f *fixture) {
		for i := range 10 * tracked {
			_, _ = f.Authenticate(fmt.Sprintf("name%d", i), "wrong password", fmt.Sprintf("10.9.%d.1", i))
		}
	}
	for _, busy := range []bool{true, false} {
		t.Run(fmt.Sprintf("busy=%t", busy), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := open(t, func(c *Config) { c.MaxTracked, c.HashSlots, c.HashWait = tracked, 1, 1 })
				f.admin(t)
				failN(f, "root", 4, 0)
				var wg sync.WaitGroup
				if busy {
					gate, entered := f.hash.holdBack()
					wg.Go(func() { _, _ = f.Authenticate("other", pwAdmin, home) })
					<-entered
					names, sources := len(f.throttle.names), len(f.throttle.sources)
					flood(f)
					if n, s := len(f.throttle.names), len(f.throttle.sources); n != names || s != sources {
						t.Errorf("%d names and %d addresses after logins that did not count, before %d and %d", n, s, names, sources)
					}
					gate <- struct{}{}
				} else {
					flood(f)
				}
				if !f.Throttled("root", home) {
					t.Error("the delay of root is gone")
				}
				wg.Wait()
			})
		})
	}
}

// TestOwnerGetsInDuringAnAttack has many addresses guess at root without a
// pause for three hours, as the gate review of this package did.
func TestOwnerGetsInDuringAnAttack(t *testing.T) {
	const attackers, every = 20, time.Minute
	for _, tt := range []struct {
		name  string
		known bool
	}{{"known address", true}, {"new address", false}} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := open(t, nil)
				f.cfg.Audit = nil
				f.reopen(t)
				f.admin(t)
				if tt.known {
					if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
						t.Fatal(err)
					}
				}
				checked := func() int32 { return f.hash.verifies.Load() }
				start, tries, ok, guesses := time.Now(), 0, 0, int32(0)
				for next := start.Add(every); time.Since(start) < 3*time.Hour; time.Sleep(250 * time.Millisecond) {
					n := checked()
					for i := range attackers {
						_, _ = f.Authenticate("root", "wrong password", fmt.Sprintf("10.66.0.%d", i))
					}
					guesses += checked() - n
					if time.Now().Before(next) {
						continue
					}
					next = next.Add(every)
					tries++
					if _, err := f.Authenticate("root", pwAdmin, home); err == nil {
						ok++
					}
				}
				t.Logf("%d of %d logins of the owner, %d guesses", ok, tries, guesses)
				if tt.known && ok != tries {
					t.Errorf("the owner got in %d of %d times", ok, tries)
				}
				// 15 s apart, but for those before the delay has grown.
				if limit := int32(3*time.Hour/(15*time.Second)) + 10; guesses > limit {
					t.Errorf("%d guesses, want at most %d: the logins of the owner made it faster", guesses, limit)
				}
			})
		})
	}
}

// attack delays the name for addresses that are not known.
func attack(f *fixture, name string) { failN(f, name, 6, 0) }

// TestKnownAddress has what makes an address known, and what ends it.
func TestKnownAddress(t *testing.T) {
	login := func(name, pw, source string) func(*testing.T, *fixture) {
		return func(t *testing.T, f *fixture) {
			t.Helper()
			if _, err := f.Authenticate(name, pw, source); err != nil {
				t.Fatal(err)
			}
		}
	}
	edit := func(e Edit, by Actor) func(*testing.T, *fixture) {
		return func(t *testing.T, f *fixture) {
			t.Helper()
			if _, _, err := f.Update("ops", e, by); err != nil {
				t.Fatal(err)
			}
		}
	}
	known := login("ops", pwOther, home)
	wait := func(d time.Duration) func(*testing.T, *fixture) {
		return func(*testing.T, *fixture) { time.Sleep(d) }
	}
	type steps = []func(*testing.T, *fixture)
	for _, tt := range []struct {
		name  string
		steps steps
		want  bool
	}{
		{"never logged in", nil, false},
		{"logged in", steps{known}, true},
		{"another port", steps{login("ops", pwOther, home+":4711")}, true},
		{"from another address", steps{login("ops", pwOther, "192.0.2.11")}, false},
		{"from the console", steps{login("ops", pwOther, "")}, false},
		{"as another account", steps{login("mine", pwThird, home)}, false},
		{"with a wrong password", steps{func(_ *testing.T, f *fixture) { _, _ = f.Authenticate("ops", "wrong password", home) }}, false},
		{"just within a week", steps{known, wait(knownFor - time.Second)}, true},
		{"after a week", steps{known, wait(knownFor)}, false},
		{"used within the week", steps{known, wait(knownFor / 2), known, wait(knownFor / 2)}, true},
		{"password reset", steps{known, edit(Edit{Password: new(pwThird)}, Actor{Name: "root", Source: home})}, false},
		{"password set on the console", steps{known, edit(Edit{Password: new(pwThird)}, Actor{})}, false},
		{"own password from there", steps{known, edit(Edit{Password: new(pwThird)}, Actor{Name: "ops", Source: home})}, true},
		{"own password from elsewhere", steps{known, edit(Edit{Password: new(pwThird)}, Actor{Name: "ops", Source: "192.0.2.11"})}, false},
		{"own password from a new address", steps{edit(Edit{Password: new(pwThird)}, Actor{Name: "ops", Source: home})}, false},
		{"another role", steps{known, edit(Edit{Role: new(ReadOnly)}, Actor{})}, false},
		{"disabled and enabled", steps{known, edit(Edit{Enabled: new(false)}, Actor{}), edit(Edit{Enabled: new(true)}, Actor{})}, false},
		{"disabled", steps{known, edit(Edit{Enabled: new(false)}, Actor{})}, false},
		{"must change", steps{known, edit(Edit{MustChange: new(true)}, Actor{})}, true},
		{"unlocked", steps{known, edit(Edit{Unlock: true}, Actor{})}, true},
		{"deleted and made again", steps{known, func(t *testing.T, f *fixture) {
			if err := f.Delete("ops", Actor{}); err != nil {
				t.Fatal(err)
			}
			if len(f.throttle.known) != 0 {
				t.Error("a deleted account has known addresses")
			}
			f.create(t, "ops", pwOther, Operator)
		}}, false},
		{"restart", steps{known, func(t *testing.T, f *fixture) { f.reopen(t) }}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := open(t, nil)
				f.admin(t)
				f.create(t, "ops", pwOther, Operator)
				f.create(t, "mine", pwThird, ReadOnly)
				for _, step := range tt.steps {
					step(t, f)
				}
				attack(f, "ops")
				if got := !f.Throttled("ops", home); got != tt.want {
					t.Errorf("exempt from the delay = %t, want %t", got, tt.want)
				}
				if _, err := f.Authenticate("ops", "wrong password", home); errors.Is(err, ErrThrottled) == tt.want {
					t.Errorf("Authenticate = %v, but Throttled = %t", err, !tt.want)
				}
			})
		})
	}
}

// TestGuessesFromAKnownAddress: they are delayed as those of others, and not
// made faster by the failures or successes elsewhere.
func TestGuessesFromAKnownAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, func(c *Config) { c.SourceBackoff.Free = 1000 }) // only the name
		f.admin(t)
		if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
			t.Fatal(err)
		}
		attack(f, "root")
		name := f.throttle.names["root"]
		fails := name.fails
		for i := range 4 {
			if _, err := f.Authenticate("root", "wrong password", home); !errors.Is(err, ErrInvalidLogin) {
				t.Fatalf("guess %d: %v", i, err)
			}
		}
		for _, want := range []time.Duration{1, 2, 4, 8, 15, 15} {
			_, err := f.Authenticate("root", pwAdmin, home)
			if got := retryAfter(t, err); got != want*time.Second {
				t.Fatalf("RetryAfter = %v, want %v", got, want*time.Second)
			}
			if !f.Throttled("root", home) {
				t.Error("Throttled says otherwise")
			}
			time.Sleep(want * time.Second)
			if _, err := f.Authenticate("root", "wrong password", home); !errors.Is(err, ErrInvalidLogin) {
				t.Fatal(err)
			}
		}
		if name.fails != fails {
			t.Errorf("%d failures of the name, want the %d of the others", name.fails, fails)
		}
		time.Sleep(15 * time.Second)
		if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
			t.Fatal(err)
		}
		if f.throttle.names["root"] == nil || name.fails != fails {
			t.Error("a login from a known address cleared the failures of the others")
		}
	})
	t.Run("the address", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := open(t, nil)
			f.admin(t)
			if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
				t.Fatal(err)
			}
			for i := range 6 {
				_, _ = f.Authenticate(fmt.Sprintf("name%d", i), "wrong password", home)
			}
			if _, err := f.Authenticate("root", pwAdmin, home); !errors.Is(err, ErrThrottled) {
				t.Errorf("the failures of a known address do not delay it: %v", err)
			}
		})
	})
	t.Run("busy", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := open(t, func(c *Config) { c.HashSlots, c.HashQueue = 1, 0 })
			f.admin(t)
			if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
				t.Fatal(err)
			}
			gate, entered := f.hash.holdBack()
			var wg sync.WaitGroup
			wg.Go(func() { _, _ = f.Authenticate("other", pwAdmin, "192.0.2.99") })
			<-entered
			for range 10 {
				if _, err := f.Authenticate("root", pwAdmin, home); !errors.Is(err, ErrBusy) {
					t.Fatalf("= %v, want ErrBusy: it must not count", err)
				}
			}
			gate <- struct{}{}
			wg.Wait()
		})
	})
}

// TestGuessesFromAKnownAddressEnd: what clears the failures that a known
// address made with the name.
func TestGuessesFromAKnownAddressEnd(t *testing.T) {
	for _, tt := range []struct {
		name string
		end  func(f *fixture) error
		want error // of a login after as many failures again
	}{
		{"nothing", func(*fixture) error { return nil }, ErrThrottled},
		{"memory", func(f *fixture) error { time.Sleep(f.cfg.FailureMemory); return nil }, nil},
		{"a login", func(f *fixture) error {
			time.Sleep(f.cfg.AccountBackoff.Max)
			_, err := f.Authenticate("root", pwAdmin, home)
			return err
		}, nil},
		{"Unlock", func(f *fixture) error { return f.Unlock("root", Actor{}) }, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := open(t, func(c *Config) { c.SourceBackoff.Free = 1000 }) // only the name
				f.admin(t)
				if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
					t.Fatal(err)
				}
				guess := func(n int) {
					for range n {
						_, _ = f.Authenticate("root", "wrong password", home)
					}
				}
				guess(f.cfg.AccountBackoff.Free)
				if err := tt.end(f); err != nil {
					t.Fatal(err)
				}
				guess(f.cfg.AccountBackoff.Free)
				if _, err := f.Authenticate("root", pwAdmin, home); !errors.Is(err, tt.want) {
					t.Errorf("= %v, want %v", err, tt.want)
				}
			})
		})
	}
}

// TestBusyLoginsLockNobody: a login that reached the threshold and was then
// refused as busy takes the lockout back.
func TestBusyLoginsLockNobody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, func(c *Config) { c.HashSlots, c.HashQueue = 1, 0 })
		f.admin(t)
		if err := f.UpdatePolicy(func(p *Policy) { p.LockoutThreshold = 2 }, Actor{}); err != nil {
			t.Fatal(err)
		}
		failN(f, "root", 1, 0)
		gate, entered := f.hash.holdBack()
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = f.Authenticate("other", pwAdmin, "192.0.2.99") })
		<-entered
		for i := range 5 {
			if _, err := f.Authenticate("root", pwAdmin, fmt.Sprintf("10.7.0.%d", i)); !errors.Is(err, ErrBusy) {
				t.Fatalf("login %d: %v, want ErrBusy", i, err)
			}
		}
		if f.Locked("root") {
			t.Error("locked")
		}
		gate <- struct{}{}
		wg.Wait()
	})
}

// TestLockoutHoldsForKnownAddresses: an administrator turned it on.
func TestLockoutHoldsForKnownAddresses(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		f := open(t, nil)
		f.admin(t)
		if err := f.UpdatePolicy(func(p *Policy) { p.LockoutThreshold = 3 }, Actor{}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
			t.Fatal(err)
		}
		return f
	}
	for _, tt := range []struct {
		name   string
		source func(i int) string
	}{
		{"failures elsewhere", func(i int) string { return fmt.Sprintf("10.1.0.%d", i) }},
		{"failures from there", func(int) string { return home }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := setup(t)
				for i := range 3 {
					_, _ = f.Authenticate("root", "wrong password", tt.source(i))
				}
				_, err := f.Authenticate("root", pwAdmin, home)
				if got := retryAfter(t, err); got != time.Minute || !f.Locked("root") || !f.Throttled("root", home) {
					t.Errorf("RetryAfter = %v, Locked = %t, Throttled = %t", got, f.Locked("root"), f.Throttled("root", home))
				}
			})
		})
	}
	t.Run("a login clears the count", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := setup(t)
			for range 3 {
				failN(f, "root", 2, 0)
				if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Second)
			}
			if f.Locked("root") {
				t.Error("locked")
			}
		})
	})
}

func TestKnownAddressesAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		addr := func(i int) string { return fmt.Sprintf("192.0.2.%d", i) }
		for i := range maxKnown {
			if _, err := f.Authenticate("root", pwAdmin, addr(i)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
		}
		// The first is used again, so the second is the oldest.
		for _, i := range []int{0, maxKnown} {
			if _, err := f.Authenticate("root", pwAdmin, addr(i)); err != nil {
				t.Fatal(err)
			}
		}
		if n := len(f.throttle.known["root"]); n != maxKnown {
			t.Errorf("%d known addresses, want %d", n, maxKnown)
		}
		attack(f, "root")
		for i := range maxKnown + 1 {
			if got := f.Throttled("root", addr(i)); got != (i == 1) {
				t.Errorf("address %d: Throttled = %t", i, got)
			}
		}
	})
}

// TestSuccessStartsNoDelay: the delay runs from the last failure, also when
// several logins run at once.
func TestSuccessStartsNoDelay(t *testing.T) {
	for _, source := range []string{home, "192.0.2.11"} {
		t.Run(source, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := open(t, nil)
				f.admin(t)
				if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
					t.Fatal(err)
				}
				for i := range 14 {
					_, _ = f.Authenticate(fmt.Sprintf("name%d", i), "wrong password", source)
					time.Sleep(5 * time.Minute)
				}
				for round := range 3 {
					gate, entered := f.hash.holdBack()
					var wg sync.WaitGroup
					wg.Go(func() {
						if _, err := f.Authenticate("root", pwAdmin, source); err != nil {
							t.Errorf("login %d: %v", round, err)
						}
					})
					<-entered
					if _, err := f.Authenticate("root", pwAdmin, source); !errors.Is(err, ErrThrottled) {
						t.Errorf("a login beside one that may fail, after 14 failures: %v", err)
					}
					gate <- struct{}{}
					wg.Wait()
					f.hash.letThrough()
				}
				if n := f.throttle.sources[source].fails; n != 14 {
					t.Errorf("%d failures, want 14", n)
				}
			})
		})
	}
	t.Run("at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := open(t, nil)
			f.admin(t)
			for i := range 4 {
				_, _ = f.Authenticate(fmt.Sprintf("name%d", i), "wrong password", home)
			}
			gate, entered := f.hash.holdBack()
			var wg sync.WaitGroup
			for range 2 { // the second is the sixth, which starts a delay
				wg.Go(func() {
					if _, err := f.Authenticate("root", pwAdmin, home); err != nil {
						t.Error(err)
					}
				})
				<-entered
				time.Sleep(time.Millisecond)
			}
			gate <- struct{}{}
			gate <- struct{}{}
			wg.Wait()
			if f.Throttled("root", home) {
				t.Error("two right logins delayed the address")
			}
			if e := f.throttle.sources[home]; e.fails != 4 || e.pending != 0 {
				t.Errorf("entry = %+v, want 4 failures", e)
			}
		})
	})
}

// TestSuccessKeepsTheDelayOfARunningLogin: a login with an account of his own
// must not give an attacker a try beside a guess that is being checked.
func TestSuccessKeepsTheDelayOfARunningLogin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.create(t, "mine", pwAdmin, ReadOnly)
		for i := range 6 {
			_, _ = f.Authenticate(fmt.Sprintf("name%d", i), "wrong password", home)
			time.Sleep(time.Minute)
		}
		gate, entered := f.hash.holdBack()
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = f.Authenticate("mine", pwAdmin, home) })
		<-entered
		time.Sleep(2 * time.Second)
		wg.Go(func() { _, _ = f.Authenticate("guess", "wrong password", home) })
		<-entered
		gate <- struct{}{}
		synctest.Wait()
		if _, err := f.Authenticate("guess2", "wrong password", home); !errors.Is(err, ErrThrottled) {
			t.Errorf("a further guess: %v", err)
		}
		gate <- struct{}{}
		wg.Wait()
	})
}

// TestEveryEndIsCounted: a login that ends in any way is no longer pending.
func TestEveryEndIsCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, nil)
		f.admin(t)
		f.create(t, "off", pwOther, Operator)
		if _, _, err := f.Update("off", Edit{Enabled: new(false)}, Actor{}); err != nil {
			t.Fatal(err)
		}
		for i, tt := range []struct {
			user, pw string
			fails    int
		}{
			{"ghost", pwAdmin, 1}, {"root", "wrong password", 1}, {"off", pwOther, 1},
			{"root", strings.Repeat("x", 1000), 1},
		} {
			source := fmt.Sprintf("10.0.0.%d", i)
			_, _ = f.Authenticate(tt.user, tt.pw, source)
			if e := f.throttle.sources[source]; e.fails != tt.fails || e.pending != 0 || !e.failed.Equal(time.Now()) {
				t.Errorf("%s: address = %+v", tt.user, e)
			}
			if e := f.throttle.names[tt.user]; e.pending != 0 || e.fails == 0 {
				t.Errorf("%s: name = %+v", tt.user, e)
			}
		}
	})
}
