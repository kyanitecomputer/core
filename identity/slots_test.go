// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package identity

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// slotsTest starts waiters one after the other and logs who gets a slot.
type slotsTest struct {
	*slots
	got, busy []string
	mu        sync.Mutex
}

func (s *slotsTest) enter(source, name string) {
	go func() {
		err := s.acquire(source, time.Minute)
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil {
			s.busy = append(s.busy, name)
		} else {
			s.got = append(s.got, name)
		}
	}()
	synctest.Wait()
}

func (s *slotsTest) want(t *testing.T, got, busy []string) {
	t.Helper()
	synctest.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.got, got) || !slices.Equal(s.busy, busy) {
		t.Errorf("slots for %v and none for %v, want %v and %v", s.got, s.busy, got, busy)
	}
}

func TestSlotsTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &slotsTest{slots: newSlots(1, 8)}
		for i := range 4 {
			s.enter("a", fmt.Sprint("a", i))
		}
		s.enter("b", "b0")
		s.enter("b", "b1")
		s.enter("c", "c0")
		order := []string{"a0", "c0", "b0", "a1", "b1", "a2", "a3"} // b0 waits behind c0, which has less here
		for i, n := range order {
			s.want(t, order[:i+1], nil)
			s.release(n[:1])
		}
		if len(s.sources) != 0 || s.free != 1 {
			t.Errorf("%d addresses and %d free slots are left", len(s.sources), s.free)
		}
	})
}

func TestSlotsFullQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &slotsTest{slots: newSlots(1, 4)}
		for i := range 5 {
			s.enter("a", fmt.Sprint("a", i)) // one slot and the whole queue
		}
		s.want(t, []string{"a0"}, nil)
		s.enter("a", "a5")
		s.want(t, []string{"a0"}, []string{"a5"})
		s.enter("b", "b0")
		s.enter("c", "c0")
		s.want(t, []string{"a0"}, []string{"a5", "a4", "a3"})
		s.enter("b", "b1") // b would have as many as a
		s.want(t, []string{"a0"}, []string{"a5", "a4", "a3", "b1"})
		time.Sleep(time.Minute)
		synctest.Wait()
		slices.Sort(s.busy) // those four gave up at the same time
		s.want(t, []string{"a0"}, []string{"a1", "a2", "a3", "a4", "a5", "b0", "b1", "c0"})
		s.release("a")
		if len(s.sources) != 0 || s.free != 1 || len(s.waiting) != 0 {
			t.Errorf("left: %d addresses, %d free slots, %d waiting", len(s.sources), s.free, len(s.waiting))
		}
	})
}

// slowHasher takes 2 s to check a password, as the AST2500 does.
type slowHasher struct{ Hasher }

func (slowHasher) Verify(h, p string) bool {
	time.Sleep(2 * time.Second)
	return h == "h:"+p
}
func (slowHasher) Hash(p string) (string, error) {
	time.Sleep(2 * time.Second)
	return "h:" + p, nil
}
func (slowHasher) Cost() (int, error)                        { return 1, nil }
func (slowHasher) Inspect(string) (work int, stale, ok bool) { return 1, false, true }

// TestLoginsOfOneAccountDoNotKeepOutOthers logs a ReadOnly account in on 16
// connections all the time: the administrator gets in at any time, from
// another address, and can create accounts.
func TestLoginsOfOneAccountDoNotKeepOutOthers(t *testing.T) {
	for _, conns := range []int{6, 16} {
		synctest.Test(t, func(t *testing.T) {
			f := open(t, func(c *Config) { c.Hasher = slowHasher{} })
			f.admin(t)
			f.create(t, "low", pwAdmin, ReadOnly)
			var wg sync.WaitGroup
			stop := time.Now().Add(10 * time.Minute)
			for i := range conns {
				wg.Go(func() {
					time.Sleep(time.Duration(i) * 130 * time.Millisecond)
					for time.Now().Before(stop) {
						if _, err := f.Authenticate("low", pwAdmin, "10.0.0.66"); err != nil {
							time.Sleep(50 * time.Millisecond)
						}
					}
				})
			}
			for i := 0; time.Now().Before(stop); i++ {
				time.Sleep(time.Duration(3000+i*70%1000) * time.Millisecond)
				began := time.Now()
				a, err := f.Authenticate("root", pwAdmin, "10.0.0.5")
				if took := time.Since(began); err != nil || took > 4*time.Second {
					t.Fatalf("%d connections, login %d of the administrator: %v after %v", conns, i, err, took)
				}
				if i%10 == 0 {
					pw := fmt.Sprintf("password number %d", i)
					if _, err := f.Create(NewAccount{Name: fmt.Sprint("u", i), Password: pw, Role: ReadOnly}, Actor{Name: "root", Gen: a.Gen, Source: "10.0.0.5"}); err != nil {
						t.Fatalf("%d connections, new account: %v", conns, err)
					}
				}
			}
			wg.Wait()
		})
	}
}

// TestChangePasswordOvertaken: a change of the account while the old password is
// checked is not a wrong password.
func TestChangePasswordOvertaken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, func(c *Config) { c.Hasher = slowHasher{} })
		f.admin(t)
		ops := f.create(t, "ops", pwAdmin, Operator)
		done := make(chan error)
		go func() {
			done <- f.ChangePassword(pwAdmin, "the new password!", Actor{Name: "ops", Gen: ops.Gen, Source: "10.0.0.1"})
		}()
		time.Sleep(time.Second)
		role := ReadOnly
		if _, _, err := f.Update("ops", Edit{Role: &role}, Actor{}); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrSuperseded) {
			t.Errorf("ChangePassword: %v, want %v", err, ErrSuperseded)
		}
	})
}

// TestTwoLoginsOfOneAddress logs in twice at once from one address while three
// others, with one connection each, log in all the time: these leave and come
// back between the two, and must not pass the second one for it.
func TestTwoLoginsOfOneAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := open(t, func(c *Config) { c.Hasher = slowHasher{} })
		f.admin(t)
		f.create(t, "low", pwAdmin, ReadOnly)
		var others, pair sync.WaitGroup
		stop := time.Now().Add(5 * time.Minute)
		for i := range 3 {
			others.Go(func() {
				time.Sleep(time.Duration(i) * 130 * time.Millisecond)
				for time.Now().Before(stop) {
					if _, err := f.Authenticate("low", pwAdmin, fmt.Sprintf("10.0.1.%d", i)); err != nil {
						time.Sleep(50 * time.Millisecond)
					}
				}
			})
		}
		for i := 0; time.Now().Before(stop); i++ {
			time.Sleep(time.Duration(5000+i*170%2000) * time.Millisecond)
			for range 2 {
				pair.Go(func() {
					if _, err := f.Authenticate("root", pwAdmin, "10.0.0.5"); err != nil {
						t.Errorf("pair %d: %v", i, err)
					}
				})
			}
			pair.Wait()
		}
		others.Wait()
	})
}

func TestSlotsWithoutQueue(t *testing.T) {
	s := newSlots(1, 0)
	if err := s.acquire("a", 0); err != nil {
		t.Fatalf("the only slot is free: %v", err)
	}
	if err := s.acquire("b", time.Minute); err == nil {
		t.Error("a second slot")
	}
}
