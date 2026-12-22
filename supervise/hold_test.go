// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const grace = 10 * time.Millisecond

// stubborn is a child fixture whose first incarnation ignores cancellation
// until released. Later incarnations behave. It counts how many incarnations
// are alive at once.
type stubborn struct {
	release chan struct{}
	once    sync.Once
	runs    atomic.Int64
	alive   atomic.Int64
	maxLive atomic.Int64
}

func newStubborn() *stubborn { return &stubborn{release: make(chan struct{})} }

func (f *stubborn) start(ctx context.Context) error {
	n := f.alive.Add(1)
	defer f.alive.Add(-1)
	f.maxLive.Store(max(f.maxLive.Load(), n))
	if f.runs.Add(1) > 1 {
		return blockUntilDone(ctx)
	}
	<-f.release
	return nil
}

func (f *stubborn) let() { f.once.Do(func() { close(f.release) }) }

func TestAbandonOnStop(t *testing.T) {
	tests := []struct {
		name       string
		policy     AbandonPolicy
		wantHeld   State // state after the grace elapsed
		wantFinal  State // state once the old goroutine exited
		wantEvents []EventKind
	}{
		{name: "hold keeps the slot until the goroutine exits", policy: Hold, wantHeld: StateAbandoned, wantFinal: StateDone,
			wantEvents: []EventKind{EventStarted, EventAbandoned, EventLateReap}},
		{name: "replace forgets the goroutine", policy: Replace, wantHeld: StateDone, wantFinal: StateDone,
			wantEvents: []EventKind{EventStarted, EventAbandoned, EventLateReap}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newStubborn()
				s := newTestSupervisor(t, func(c *Config) { c.DefaultShutdown = grace })
				mustAdd(t, s,
					Spec{Name: "anchor", Start: blockUntilDone},
					Spec{Name: "stubborn", OnAbandon: tt.policy, Start: f.start},
				)
				events := collectEvents(s)
				ctx, cancel := context.WithCancel(context.Background())
				errc := runAsync(ctx, s)
				synctest.Wait()

				if err := s.Stop(ctx, "stubborn"); err != nil {
					t.Fatal(err)
				}
				synctest.Sleep(grace)
				if got := s.Snapshot().Children[1]; got.State != tt.wantHeld || got.Starts != 1 {
					t.Errorf("after the grace: %v starts %d, want %v once", got.State, got.Starts, tt.wantHeld)
				}
				f.let()
				synctest.Wait()
				if got := s.Snapshot().Children[1]; got.State != tt.wantFinal || got.Starts != 1 {
					t.Errorf("after the exit: %v starts %d, want %v once", got.State, got.Starts, tt.wantFinal)
				}
				cancel()
				<-errc
				got := events()
				kinds := eventKinds(got, "stubborn")
				if len(kinds) != len(tt.wantEvents) {
					t.Fatalf("events = %v, want %v", kinds, tt.wantEvents)
				}
				for i := range kinds {
					if kinds[i] != tt.wantEvents[i] {
						t.Errorf("event %d = %v, want %v", i, kinds[i], tt.wantEvents[i])
					}
				}
			})
		})
	}
}

// TestAbandonDuringGroupRestart runs a OneForAll supervisor in which "trigger"
// fails once, "stubborn" ignores cancellation and "slow" stops two graces after
// it was cancelled, and looks at the group a while after the failure.
func TestAbandonDuringGroupRestart(t *testing.T) {
	tests := []struct {
		name         string
		policy       AbandonPolicy
		releaseAfter time.Duration // after the failure; 0 means never
		wantRuns     [2]int64      // trigger, stubborn, observed at observeAt
		observeAt    time.Duration
		wantMaxLive  int64
	}{
		{name: "hold waits for the old goroutine", policy: Hold, releaseAfter: 3 * grace, observeAt: 5 * grace / 2,
			wantRuns: [2]int64{1, 1}, wantMaxLive: 1},
		{name: "hold restarts the group after the late exit", policy: Hold, releaseAfter: 3 * grace, observeAt: 4 * grace,
			wantRuns: [2]int64{2, 2}, wantMaxLive: 1},
		{name: "replace restarts the group beside the old goroutine", policy: Replace, observeAt: 4 * grace,
			wantRuns: [2]int64{2, 2}, wantMaxLive: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newStubborn()
				var triggerRuns atomic.Int64
				s := newTestSupervisor(t, func(c *Config) {
					c.Strategy = OneForAll
					c.DefaultShutdown = grace
				})
				mustAdd(t, s,
					Spec{Name: "trigger", Start: func(ctx context.Context) error {
						if triggerRuns.Add(1) == 1 {
							return errBoom
						}
						return blockUntilDone(ctx)
					}},
					Spec{Name: "stubborn", OnAbandon: tt.policy, Start: f.start},
					Spec{Name: "slow", Shutdown: 5 * grace, Start: func(ctx context.Context) error {
						<-ctx.Done()
						time.Sleep(2 * grace)
						return nil
					}},
				)
				ctx, cancel := context.WithCancel(context.Background())
				errc := runAsync(ctx, s)
				synctest.Wait() // trigger failed at t=0 and is in backoff

				if tt.releaseAfter > 0 {
					time.AfterFunc(tt.releaseAfter, f.let)
				}
				synctest.Sleep(tt.observeAt)
				if got := [2]int64{triggerRuns.Load(), f.runs.Load()}; got != tt.wantRuns {
					t.Errorf("runs at %s = %v, want %v", tt.observeAt, got, tt.wantRuns)
				}
				cancel()
				if err := <-errc; !errors.Is(err, context.Canceled) {
					t.Fatalf("Run = %v, want context.Canceled", err)
				}
				if got := f.maxLive.Load(); got != tt.wantMaxLive {
					t.Errorf("most incarnations alive at once = %d, want %d", got, tt.wantMaxLive)
				}
				f.let() // the fixture must not outlive the bubble
				synctest.Wait()
			})
		})
	}
}

func TestHoldLimit(t *testing.T) {
	tests := []struct {
		name string
		spec Spec
		want time.Duration // grace plus hold
	}{
		{name: "four graces by default", spec: Spec{}, want: grace + 4*grace},
		{name: "per spec limit", spec: Spec{HoldLimit: 2 * grace}, want: grace + 2*grace},
		{name: "limit follows the spec's own shutdown", spec: Spec{Shutdown: 2 * grace}, want: 2*grace + 8*grace},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newStubborn()
				defer f.let()
				s := newTestSupervisor(t, func(c *Config) { c.DefaultShutdown = grace })
				var cause atomic.Value
				mustAdd(t, s, Spec{Name: "anchor", Start: func(ctx context.Context) error {
					<-ctx.Done()
					cause.Store(errBox{context.Cause(ctx)})
					return nil
				}})
				spec := tt.spec
				spec.Name, spec.Start = "stubborn", f.start
				mustAdd(t, s, spec)
				events := collectEvents(s)
				errc := runAsync(context.Background(), s)
				synctest.Wait()

				start := time.Now()
				if err := s.Stop(context.Background(), "stubborn"); err != nil {
					t.Fatal(err)
				}
				err := <-errc
				ae, ok := errors.AsType[*AbandonedError](err)
				if !ok || ae.Child != "stubborn" || ae.Elapsed != tt.want {
					t.Fatalf("Run = %v, want *AbandonedError for stubborn after %s", err, tt.want)
				}
				if elapsed := time.Since(start); elapsed != tt.want {
					t.Errorf("Run failed after %s, want %s", elapsed, tt.want)
				}
				if c, _ := cause.Load().(errBox); !errors.Is(c.err, ae) {
					t.Errorf("anchor cancel cause = %v, want the AbandonedError", c.err)
				}
				if n := countKind(events(), EventHoldExpired); n != 1 {
					t.Errorf("%d hold expiry events, want 1", n)
				}
			})
		})
	}
}

func TestHoldExpiryEscalatesThroughTheTree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newStubborn()
		defer f.let()
		var subRuns atomic.Int64
		sub := newNamedSupervisor(t, "sub", func(c *Config) { c.DefaultShutdown = grace })
		mustAdd(t, sub,
			Spec{Name: "owner", Start: f.start},
			Spec{Name: "anchor", Start: func(ctx context.Context) error { subRuns.Add(1); return blockUntilDone(ctx) }},
		)
		root := newNamedSupervisor(t, "root")
		if err := root.AddSupervisor(sub, Permanent); err != nil {
			t.Fatal(err)
		}
		mustAdd(t, root, Spec{Name: "other", Start: blockUntilDone})
		events := collectEvents(root)
		errc := runAsync(context.Background(), root)
		synctest.Wait()

		if err := sub.Stop(context.Background(), "owner"); err != nil {
			t.Fatal(err)
		}
		err := <-errc
		if _, ok := errors.AsType[*AbandonedError](err); !ok {
			t.Fatalf("root Run = %v, want *AbandonedError", err)
		}
		if got := subRuns.Load(); got != 1 {
			t.Errorf("sub started %d times, want 1: a parent must not restart a failed hold", got)
		}
		var expired []Event
		for _, e := range events() {
			if e.Kind == EventHoldExpired {
				expired = append(expired, e)
			}
		}
		if len(expired) != 1 || expired[0].Tree != "root/sub" || expired[0].Child != "owner" {
			t.Errorf("hold expiry events = %+v, want one from root/sub owner", expired)
		}
	})
}

// TestSubtreeKeepsHoldWhenItStops stops a subtree in the ways that make its
// parent start it again, while its child ignores the cancellation.
func TestSubtreeKeepsHoldWhenItStops(t *testing.T) {
	// failing fails once the tree is up, and behaves after its restarts.
	failing := func(times int64) func(context.Context) error {
		var runs atomic.Int64
		return func(ctx context.Context) error {
			if runs.Add(1) <= times {
				time.Sleep(grace)
				return errBoom
			}
			return blockUntilDone(ctx)
		}
	}
	// slow outlasts a stalled supervisor next to it.
	slow := func(ctx context.Context) error {
		<-ctx.Done()
		time.Sleep(8 * grace)
		return nil
	}
	tests := []struct {
		name      string
		policy    AbandonPolicy
		depth     int // supervisors between the root and the child
		exitAfter time.Duration
		sibling   bool          // of the subtree fails, else of the child
		stall     time.Duration // of the child's supervisor, before the failure
		wantLive  int64
		wantFail  bool
	}{
		{name: "group restart", depth: 1, sibling: true, wantLive: 1, wantFail: true},
		{name: "group restart two levels up", depth: 2, sibling: true, wantLive: 1, wantFail: true},
		{name: "restart intensity", depth: 1, wantLive: 1, wantFail: true},
		{name: "group restart of a stalled subtree", depth: 1, sibling: true, stall: 5 * grace, wantLive: 1, wantFail: true},
		{name: "group restart two levels up of a stalled subtree", depth: 2, sibling: true, stall: 5 * grace, wantLive: 1, wantFail: true},
		{name: "child exits within the grace", depth: 1, sibling: true, exitAfter: 3 * grace / 2, wantLive: 1},
		{name: "replace allows a second one", depth: 1, sibling: true, policy: Replace, wantLive: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newStubborn()
				defer f.let()
				if tt.exitAfter > 0 {
					time.AfterFunc(tt.exitAfter, f.let)
				}
				sub := newNamedSupervisor(t, "sub", func(c *Config) {
					c.DefaultShutdown = grace
					c.Intensity = Intensity{MaxRestarts: 1, Window: time.Minute}
				})
				mustAdd(t, sub, Spec{Name: "owner", OnAbandon: tt.policy, Start: f.start})
				if !tt.sibling {
					mustAdd(t, sub, Spec{Name: "failing", Start: failing(2)})
				}
				owner := sub
				for range tt.depth - 1 {
					mid := newNamedSupervisor(t, "mid", func(c *Config) { c.DefaultShutdown = grace })
					if err := mid.AddSupervisor(sub, Permanent); err != nil {
						t.Fatal(err)
					}
					mustAdd(t, mid, Spec{Name: "slow", Shutdown: 10 * grace, Start: slow})
					sub = mid
				}
				root := newNamedSupervisor(t, "root", func(c *Config) { c.Strategy = OneForAll; c.DefaultShutdown = grace })
				if err := root.AddSupervisor(sub, Permanent); err != nil {
					t.Fatal(err)
				}
				if tt.sibling {
					mustAdd(t, root, Spec{Name: "failing", Start: failing(1)})
				}
				ctx, cancel := context.WithCancel(t.Context())
				errc := runAsync(ctx, root)
				synctest.Wait()
				if err := owner.Stall(ctx, tt.stall); err != nil {
					t.Fatal(err)
				}
				synctest.Sleep(settle)
				cancel()
				if _, failed := errors.AsType[*AbandonedError](<-errc); failed != tt.wantFail {
					t.Errorf("root failed with *AbandonedError = %v, want %v", failed, tt.wantFail)
				}
				if got := f.maxLive.Load(); got != tt.wantLive {
					t.Errorf("%d incarnations of the child ran at once, want %d", got, tt.wantLive)
				}
			})
		})
	}
}

func TestStopReleasesAHeldGroupMember(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newStubborn()
		defer f.let()
		var triggerRuns atomic.Int64
		s := newTestSupervisor(t, func(c *Config) { c.Strategy = OneForAll; c.DefaultShutdown = grace })
		mustAdd(t, s,
			Spec{Name: "trigger", Start: func(ctx context.Context) error {
				if triggerRuns.Add(1) == 1 {
					return errBoom
				}
				return blockUntilDone(ctx)
			}},
			Spec{Name: "stubborn", Start: f.start},
		)
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, s)
		synctest.Sleep(2 * grace) // the group waits for the held stubborn

		if got := triggerRuns.Load(); got != 1 {
			t.Fatalf("trigger ran %d times while the group waits, want 1", got)
		}
		if err := s.Stop(ctx, "stubborn"); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(grace)
		if got := triggerRuns.Load(); got != 2 {
			t.Errorf("trigger ran %d times after the stop, want the group to go on without stubborn", got)
		}
		f.let()
		synctest.Sleep(settle)
		if got := s.Snapshot().Children[1]; got.State != StateDone || got.Starts != 1 {
			t.Errorf("stubborn = %v after %d starts, want done after 1", got.State, got.Starts)
		}
		cancel()
		<-errc
	})
}
