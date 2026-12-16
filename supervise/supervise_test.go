// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// settle is how long, in fake time, the tests wait for restarts to play out.
const settle = time.Minute

func TestRestartPolicy(t *testing.T) {
	tests := []struct {
		name     string
		restart  Restart
		script   []exitKind
		wantRuns int64
		wantErrs []string // type of each exit error, in order
		finishes bool     // Run returns without cancellation
	}{
		{name: "permanent restarts clean returns", restart: Permanent, script: []exitKind{exitNil, exitNil},
			wantRuns: 3, wantErrs: []string{"", ""}},
		{name: "permanent restarts every failure", restart: Permanent,
			script:   []exitKind{exitError, exitPanic, exitGoexit, exitPanicNil},
			wantRuns: 5, wantErrs: []string{"error", "panic", "goexit", "panic"}},
		{name: "transient stops at a clean return", restart: Transient, script: []exitKind{exitError, exitNil},
			wantRuns: 2, wantErrs: []string{"error", ""}, finishes: true},
		{name: "transient restarts panic and goexit", restart: Transient,
			script:   []exitKind{exitPanic, exitGoexit, exitNil},
			wantRuns: 3, wantErrs: []string{"panic", "goexit", ""}, finishes: true},
		{name: "temporary runs once after an error", restart: Temporary, script: []exitKind{exitError},
			wantRuns: 1, wantErrs: []string{"error"}, finishes: true},
		{name: "temporary runs once after a panic", restart: Temporary, script: []exitKind{exitPanic},
			wantRuns: 1, wantErrs: []string{"panic"}, finishes: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var runs atomic.Int64
				s := newTestSupervisor(t)
				mustAdd(t, s, Spec{Name: "c", Restart: tt.restart, Start: scripted(&runs, tt.script...)})
				events := collectEvents(s)

				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				errc := runAsync(s, ctx)
				synctest.Sleep(settle)
				if !tt.finishes {
					cancel()
				}
				err := <-errc
				wantErr := error(nil)
				if !tt.finishes {
					wantErr = context.Canceled
				}
				if !errors.Is(err, wantErr) {
					t.Fatalf("Run = %v, want %v", err, wantErr)
				}
				if got := runs.Load(); got != tt.wantRuns {
					t.Errorf("runs = %d, want %d", got, tt.wantRuns)
				}

				var gotErrs []string
				for _, e := range events() {
					// The last incarnation of a running child exits on cancellation.
					if e.Kind == EventExited && e.Child == "c" && !errors.Is(e.Err, context.Canceled) {
						gotErrs = append(gotErrs, errKind(e.Err))
					}
				}
				if len(gotErrs) != len(tt.wantErrs) {
					t.Fatalf("exit errors = %v, want %v", gotErrs, tt.wantErrs)
				}
				for i := range gotErrs {
					if gotErrs[i] != tt.wantErrs[i] {
						t.Errorf("exit %d = %q, want %q", i, gotErrs[i], tt.wantErrs[i])
					}
				}
			})
		})
	}
}

func errKind(err error) string {
	if pe, ok := errors.AsType[*PanicError](err); ok {
		if _, nilPanic := pe.Value.(*runtime.PanicNilError); nilPanic || pe.Value == "kaboom" {
			return "panic"
		}
		return "panic?"
	}
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errBoom):
		return "error"
	}
	if _, ok := errors.AsType[*GoexitError](err); ok {
		return "goexit"
	}
	return err.Error()
}

func TestGracefulShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSupervisor(t)
		mustAdd(t, s, Spec{Name: "a", Start: blockUntilDone}, Spec{Name: "b", Start: blockUntilDone})
		ctx, cancel := context.WithCancel(context.Background())
		start := time.Now()
		errc := runAsync(s, ctx)
		synctest.Wait()
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("shutdown took %s of fake time, want none for cooperative children", elapsed)
		}
	})
}

func TestStrategy(t *testing.T) {
	tests := []struct {
		name     string
		strategy Strategy
		failing  int
		wantRuns [3]int64
	}{
		{name: "one for one", strategy: OneForOne, failing: 1, wantRuns: [3]int64{1, 2, 1}},
		{name: "one for all", strategy: OneForAll, failing: 1, wantRuns: [3]int64{2, 2, 2}},
		{name: "rest for one from the middle", strategy: RestForOne, failing: 1, wantRuns: [3]int64{1, 2, 2}},
		{name: "rest for one from the first", strategy: RestForOne, failing: 0, wantRuns: [3]int64{2, 2, 2}},
		{name: "rest for one from the last", strategy: RestForOne, failing: 2, wantRuns: [3]int64{1, 1, 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var runs [3]atomic.Int64
				s := newTestSupervisor(t, func(c *Config) { c.Strategy = tt.strategy })
				for i := range runs {
					mustAdd(t, s, Spec{Name: string(rune('a' + i)), Start: func(ctx context.Context) error {
						if runs[i].Add(1) == 1 && i == tt.failing {
							return errBoom
						}
						return blockUntilDone(ctx)
					}})
				}
				ctx, cancel := context.WithCancel(context.Background())
				errc := runAsync(s, ctx)
				synctest.Sleep(settle)
				cancel()
				<-errc
				for i := range runs {
					if got := runs[i].Load(); got != tt.wantRuns[i] {
						t.Errorf("child %d ran %d times, want %d", i, got, tt.wantRuns[i])
					}
				}
				if got := s.Stats().Restarts; got != 1 {
					t.Errorf("restarts = %d, want 1 (a group restart counts once)", got)
				}
			})
		})
	}
}

func TestIntensity(t *testing.T) {
	tests := []struct {
		name      string
		max       int
		window    time.Duration
		runFor    time.Duration // how long each incarnation lives before failing
		wantRuns  int64
		wantError bool
	}{
		{name: "crash loop exceeds the limit", max: 3, window: time.Minute, wantRuns: 4, wantError: true},
		{name: "slow failures stay inside the limit", max: 3, window: time.Second, runFor: time.Second, wantRuns: 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var runs atomic.Int64
				s := newTestSupervisor(t, func(c *Config) { c.Intensity = Intensity{MaxRestarts: tt.max, Window: tt.window} })
				mustAdd(t, s, Spec{Name: "loop", Start: func(ctx context.Context) error {
					if runs.Add(1) >= tt.wantRuns && !tt.wantError {
						return blockUntilDone(ctx)
					}
					time.Sleep(tt.runFor)
					return errBoom
				}})
				ctx, cancel := context.WithCancel(context.Background())
				errc := runAsync(s, ctx)
				synctest.Sleep(settle)
				if !tt.wantError {
					cancel()
				}
				err := <-errc
				cancel()
				ie, ok := errors.AsType[*IntensityError](err)
				if ok != tt.wantError {
					t.Fatalf("Run = %v, want IntensityError=%v", err, tt.wantError)
				}
				if ok && (ie.Restarts != tt.max || ie.Child != "loop") {
					t.Errorf("IntensityError = %+v, want %d restarts of loop", ie, tt.max)
				}
				if got := runs.Load(); got != tt.wantRuns {
					t.Errorf("runs = %d, want %d", got, tt.wantRuns)
				}
			})
		})
	}
}

func TestAbandonmentAtShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		s := newTestSupervisor(t, func(c *Config) { c.DefaultShutdown = 20 * time.Millisecond })
		mustAdd(t, s, Spec{Name: "stubborn", Start: func(context.Context) error {
			<-release // ignores ctx
			return nil
		}})
		events := collectEvents(s)
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(s, ctx)
		synctest.Wait()

		start := time.Now()
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed != 20*time.Millisecond {
			t.Errorf("Run returned after %s, want the 20ms grace", elapsed)
		}
		close(release)
		synctest.Wait()

		got := events()
		if countKind(got, EventAbandoned) != 1 {
			t.Errorf("events = %v, want one EventAbandoned", eventKinds(got, "stubborn"))
		}
	})
}

func TestStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var victimRuns, keepRuns atomic.Int64
		s := newTestSupervisor(t)
		mustAdd(t, s,
			Spec{Name: "keep", Start: func(ctx context.Context) error { keepRuns.Add(1); return blockUntilDone(ctx) }},
			Spec{Name: "victim", Start: func(ctx context.Context) error { victimRuns.Add(1); return blockUntilDone(ctx) }},
		)
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(s, ctx)
		synctest.Wait()

		if err := s.Stop(ctx, "victim"); err != nil {
			t.Fatalf("Stop(victim): %v", err)
		}
		synctest.Sleep(settle) // any wrongful restart would have happened by now
		if got := victimRuns.Load(); got != 1 {
			t.Errorf("victim ran %d times after Stop, want 1", got)
		}
		if err := s.Stop(ctx, "nonexistent"); err == nil {
			t.Error("Stop of an unknown child succeeded")
		}
		cancelled, stop := context.WithCancel(ctx)
		stop()
		if err := s.Stop(cancelled, "keep"); !errors.Is(err, context.Canceled) {
			t.Errorf("Stop with a cancelled ctx = %v, want context.Canceled", err)
		}
		cancel()
		<-errc
		if err := s.Stop(context.Background(), "keep"); !errors.Is(err, ErrShutdown) {
			t.Errorf("Stop after Run = %v, want ErrShutdown", err)
		}
	})
}

func TestLiveAdd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var added atomic.Int64
		s := newTestSupervisor(t)
		mustAdd(t, s, Spec{Name: "anchor", Start: blockUntilDone})
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(s, ctx)

		mustAdd(t, s, Spec{Name: "late", Start: func(ctx context.Context) error { added.Add(1); return blockUntilDone(ctx) }})
		synctest.Wait()
		if got := added.Load(); got != 1 {
			t.Errorf("late child ran %d times, want 1", got)
		}
		cancel()
		<-errc
		if err := s.Add(Spec{Name: "after", Start: blockUntilDone}); !errors.Is(err, ErrShutdown) {
			t.Errorf("Add after Run = %v, want ErrShutdown", err)
		}
	})
}

func TestNesting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var leaf atomic.Int64
		sub := newNamedSupervisor(t, "sub")
		mustAdd(t, sub, Spec{Name: "leaf", Start: func(ctx context.Context) error { leaf.Add(1); return blockUntilDone(ctx) }})
		root := newTestSupervisor(t)
		if err := root.AddSupervisor(sub, Permanent); err != nil {
			t.Fatalf("AddSupervisor: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(root, ctx)
		synctest.Wait()
		if leaf.Load() != 1 {
			t.Fatalf("leaf ran %d times, want 1", leaf.Load())
		}
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("root Run = %v, want context.Canceled", err)
		}
	})
}

func TestNoChildren(t *testing.T) {
	if err := newTestSupervisor(t).Run(context.Background()); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}
}

func TestEvents(t *testing.T) {
	tests := []struct {
		name        string
		buffer      int
		wantDropped bool
	}{
		{name: "default buffer keeps everything"},
		{name: "one slot drops the overflow", buffer: 1, wantDropped: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newTestSupervisor(t, func(c *Config) { c.EventBuffer = tt.buffer })
				mustAdd(t, s, Spec{Name: "once", Restart: Temporary, Start: func(context.Context) error { return nil }})

				// Nobody reads until Run has returned: the loop must not block.
				if err := s.Run(context.Background()); err != nil {
					t.Fatalf("Run = %v, want nil", err)
				}
				var got []EventKind
				for e := range s.Events() {
					got = append(got, e.Kind)
				}
				dropped := s.Stats().EventsDropped
				if (dropped > 0) != tt.wantDropped {
					t.Errorf("dropped = %d, want drops = %v", dropped, tt.wantDropped)
				}
				if !tt.wantDropped && len(got) != 3 {
					t.Errorf("events = %v, want started, exited, stopped", got)
				}
			})
		})
	}
}

func TestNoLeaks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSupervisor(t)
		mustAdd(t, s, Spec{Name: "perm", Start: blockUntilDone})
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(s, ctx)
		synctest.Wait()
		cancel()
		<-errc
	})
	runtime.GC()
	AssertNoLeaks(t)
}
