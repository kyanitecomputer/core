// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package watchdog_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"src.kyanite.computer/core/supervise"
	"src.kyanite.computer/core/watchdog"
)

const (
	timeout   = 30 * time.Second
	interval  = 5 * time.Second
	heartbeat = time.Second
)

type fakeTimer struct {
	kicks   atomic.Int64
	timeout time.Duration
}

func (f *fakeTimer) Kick()                  { f.kicks.Add(1) }
func (f *fakeTimer) Timeout() time.Duration { return f.timeout }

type fakePulse struct{ n atomic.Uint64 }

func (f *fakePulse) Ticks() uint64 { return f.n.Load() }

func newFeeder(t *testing.T, timer watchdog.Timer, pulse watchdog.Pulse) *watchdog.Feeder {
	t.Helper()
	f, err := watchdog.New(watchdog.Config{Timer: timer, Pulse: pulse, Interval: interval})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func runFeeder(ctx context.Context, f *watchdog.Feeder) <-chan error {
	errc := make(chan error, 1)
	go func() { errc <- f.Start(ctx) }()
	return errc
}

func TestNewRejectsAnInvalidConfig(t *testing.T) {
	timer := &fakeTimer{timeout: timeout}
	pulse := &fakePulse{}
	tests := []struct {
		name string
		cfg  watchdog.Config
	}{
		{name: "no timer", cfg: watchdog.Config{Pulse: pulse}},
		{name: "no pulse", cfg: watchdog.Config{Timer: timer}},
		{name: "no timeout", cfg: watchdog.Config{Timer: &fakeTimer{}, Pulse: pulse}},
		{name: "negative interval", cfg: watchdog.Config{Timer: timer, Pulse: pulse, Interval: -time.Second}},
		{name: "interval above half the timeout", cfg: watchdog.Config{Timer: timer, Pulse: pulse, Interval: timeout/2 + 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := watchdog.New(tt.cfg); !errors.Is(err, watchdog.ErrInvalidConfig) {
				t.Errorf("New = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestPulseFunc(t *testing.T) {
	var n uint64
	var p watchdog.Pulse = watchdog.PulseFunc(func() uint64 { n++; return n })
	if p.Ticks() != 1 || p.Ticks() != 2 {
		t.Error("PulseFunc did not call its function")
	}
}

func TestNewDefaultsTheInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		timer := &fakeTimer{timeout: timeout}
		pulse := &fakePulse{}
		f, err := watchdog.New(watchdog.Config{Timer: timer, Pulse: pulse})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errc := runFeeder(ctx, f)
		synctest.Wait()
		if got := timer.kicks.Load(); got != 1 {
			t.Fatalf("kicks at start = %d, want 1", got)
		}
		pulse.n.Add(1)
		synctest.Sleep(timeout / 6)
		if got := timer.kicks.Load(); got != 2 {
			t.Errorf("kicks after one default interval = %d, want 2", got)
		}
		cancel()
		<-errc
	})
}

func TestFeederKicksOnlyWhileThePulseAdvances(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		timer := &fakeTimer{timeout: timeout}
		pulse := &fakePulse{}
		f := newFeeder(t, timer, pulse)
		ctx, cancel := context.WithCancel(context.Background())
		errc := runFeeder(ctx, f)
		synctest.Wait()

		step := func(advance bool) {
			if advance {
				pulse.n.Add(1)
			}
			synctest.Sleep(interval)
		}
		for range 3 {
			step(true)
		}
		if got, want := timer.kicks.Load(), int64(4); got != want {
			t.Fatalf("kicks while healthy = %d, want %d", got, want)
		}

		for range 4 {
			step(false)
		}
		if got := timer.kicks.Load(); got != 4 {
			t.Errorf("kicks while the pulse stood still = %d, want 4", got)
		}
		if s := f.Stats(); !s.Stalled || s.Withheld != 4 {
			t.Errorf("Stats = %+v, want stalled with 4 withheld", s)
		}

		step(true)
		if got := timer.kicks.Load(); got != 5 {
			t.Errorf("kicks after the pulse resumed = %d, want 5", got)
		}
		if s := f.Stats(); s.Stalled || s.Kicks != 5 || s.LastKick.IsZero() {
			t.Errorf("Stats = %+v, want healthy with 5 kicks", s)
		}

		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Errorf("Start = %v, want context.Canceled", err)
		}
		before := timer.kicks.Load()
		synctest.Sleep(timeout)
		if timer.kicks.Load() != before {
			t.Error("the feeder kicked after it was cancelled")
		}
	})
}

// tree is a supervisor with a heartbeat that runs the feeder as one of its
// children.
type tree struct {
	*supervise.Supervisor
	timer *fakeTimer
	ctx   context.Context
	done  chan struct{} // closed when Run returned
	err   error         // what Run returned, valid once done is closed
}

// withTree runs a supervisor with specs and the feeder, and calls fn once all
// of them run.
func withTree(t *testing.T, specs []supervise.Spec, fn func(tr *tree)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		cfg := supervise.DefaultConfig()
		cfg.Logger = nil
		cfg.Heartbeat = heartbeat
		s, err := supervise.New("tree", cfg)
		if err != nil {
			t.Fatal(err)
		}
		timer := &fakeTimer{timeout: timeout}
		specs = append(specs, supervise.Spec{Name: watchdog.Name, Start: newFeeder(t, timer, s).Start})
		for _, spec := range specs {
			if err := s.Add(spec); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		tr := &tree{Supervisor: s, timer: timer, ctx: ctx, done: make(chan struct{})}
		go func() {
			tr.err = s.Run(ctx)
			close(tr.done)
		}()
		synctest.Wait()
		fn(tr)
		cancel()
		<-tr.done
	})
}

func idle(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func TestHealthyTreeKeepsTheWatchdogFed(t *testing.T) {
	withTree(t, []supervise.Spec{{Name: "idle", Start: idle}}, func(tr *tree) {
		synctest.Sleep(10 * timeout)
		// the first kick at start, then one per interval
		if got, want := tr.timer.kicks.Load(), int64(1+10*timeout/interval); got < want-1 {
			t.Errorf("kicks in 10 timeouts = %d, want about %d", got, want)
		}
	})
}

func TestStalledRootLoopStopsTheKicks(t *testing.T) {
	withTree(t, []supervise.Spec{{Name: "idle", Start: idle}}, func(tr *tree) {
		synctest.Sleep(2 * interval)
		if err := tr.Stall(tr.ctx, 3*timeout); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		// the last kick may be an interval old when the stall starts
		synctest.Sleep(interval)
		frozen := tr.timer.kicks.Load()
		synctest.Sleep(timeout - interval)
		if got := tr.timer.kicks.Load(); got != frozen {
			t.Errorf("kicks during a stall of %s went from %d to %d", 3*timeout, frozen, got)
		}
		synctest.Sleep(3 * timeout)
		if got := tr.timer.kicks.Load(); got <= frozen {
			t.Errorf("kicks after the stall = %d, want more than %d", got, frozen)
		}
	})
}

func TestHoldExpiryStopsTheKicks(t *testing.T) {
	var release atomic.Bool
	stubborn := func(context.Context) error {
		for !release.Load() {
			time.Sleep(time.Second)
		}
		return nil
	}
	specs := []supervise.Spec{{Name: "stubborn", Shutdown: time.Second, HoldLimit: 5 * time.Second, Start: stubborn}}
	withTree(t, specs, func(tr *tree) {
		synctest.Sleep(2 * interval)
		if tr.timer.kicks.Load() < 2 {
			t.Fatal("the healthy tree was not kicking")
		}
		if err := tr.Stop(tr.ctx, "stubborn"); err != nil {
			t.Fatal(err)
		}
		synctest.Sleep(7 * time.Second)
		select {
		case <-tr.done:
			if _, ok := errors.AsType[*supervise.AbandonedError](tr.err); !ok {
				t.Fatalf("Run = %v, want *AbandonedError", tr.err)
			}
		default:
			t.Fatal("the supervisor did not fail when the hold expired")
		}
		frozen := tr.timer.kicks.Load()
		release.Store(true)
		synctest.Sleep(10 * timeout)
		if got := tr.timer.kicks.Load(); got != frozen {
			t.Errorf("kicks after the tree failed went from %d to %d", frozen, got)
		}
	})
}
