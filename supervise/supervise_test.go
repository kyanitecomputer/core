// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"src.kyanite.computer/core/telemetry/keys"
	"src.kyanite.computer/core/testkit/leakcheck"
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
		{name: "a panic in a deferred call replaces the first", restart: Temporary, script: []exitKind{exitDeferPanic},
			wantRuns: 1, wantErrs: []string{"panic"}, finishes: true},
		{name: "a panic after Goexit is a panic", restart: Temporary, script: []exitKind{exitGoexitPanic},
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
				errc := runAsync(ctx, s)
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
	if _, ok := errors.AsType[*PanicError](err); ok {
		return "panic"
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
		errc := runAsync(ctx, s)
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
				errc := runAsync(ctx, s)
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
				errc := runAsync(ctx, s)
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

// TestIntensityScope checks what a restart is charged to: each child under
// OneForOne, the whole supervisor under the group strategies.
func TestIntensityScope(t *testing.T) {
	tests := []struct {
		name      string
		strategy  Strategy
		wantError bool
	}{
		{name: "one for one counts per child", strategy: OneForOne},
		{name: "one for all counts per supervisor", strategy: OneForAll, wantError: true},
		{name: "rest for one counts per supervisor", strategy: RestForOne, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newTestSupervisor(t, func(c *Config) {
					c.Strategy = tt.strategy
					c.Intensity = Intensity{MaxRestarts: 2, Window: time.Hour}
				})
				// a, b, a fail in turn: two restarts for a, one for b, three
				// for the supervisor.
				failA, failB := make(chan struct{}, 1), make(chan struct{}, 1)
				failable := func(fail chan struct{}) func(context.Context) error {
					return func(ctx context.Context) error {
						select {
						case <-fail:
							return errBoom
						case <-ctx.Done():
							return nil
						}
					}
				}
				mustAdd(t, s, Spec{Name: "a", Start: failable(failA)}, Spec{Name: "b", Start: failable(failB)})
				ctx, cancel := context.WithCancel(context.Background())
				errc := runAsync(ctx, s)
				for _, fail := range []chan struct{}{failA, failB, failA} {
					synctest.Sleep(settle)
					fail <- struct{}{}
				}
				synctest.Sleep(settle)
				cancel()
				_, ok := errors.AsType[*IntensityError](<-errc)
				if ok != tt.wantError {
					t.Errorf("IntensityError = %v, want %v", ok, tt.wantError)
				}
			})
		})
	}
}

func TestAbandonmentAtShutdown(t *testing.T) {
	for _, policy := range []AbandonPolicy{Hold, Replace} {
		t.Run(policy.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				s := newTestSupervisor(t, func(c *Config) { c.DefaultShutdown = 20 * time.Millisecond })
				mustAdd(t, s, Spec{Name: "stubborn", OnAbandon: policy, Start: func(context.Context) error {
					<-release // ignores ctx
					return nil
				}})
				events := collectEvents(s)
				ctx, cancel := context.WithCancel(context.Background())
				errc := runAsync(ctx, s)
				synctest.Wait()

				start := time.Now()
				cancel()
				if err := <-errc; !errors.Is(err, context.Canceled) {
					t.Fatalf("Run = %v, want context.Canceled", err)
				}
				if elapsed := time.Since(start); elapsed != 20*time.Millisecond {
					t.Errorf("Run returned after %s, want the 20ms grace", elapsed)
				}
				if got := s.Stats().Live; got != 1 {
					t.Errorf("Live after Run = %d, want the 1 straggler", got)
				}
				close(release)
				synctest.Wait()

				if got := events(); countKind(got, EventAbandoned) != 1 {
					t.Errorf("events = %v, want one abandoned", eventKinds(got, "stubborn"))
				}
				if s.Stats().Live != 0 {
					t.Errorf("Live after the straggler exited = %d, want 0", s.Stats().Live)
				}
			})
		})
	}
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
		errc := runAsync(ctx, s)
		synctest.Wait()

		if err := s.Stop(ctx, "victim"); err != nil {
			t.Fatalf("Stop(victim): %v", err)
		}
		synctest.Sleep(settle) // any wrongful restart would have happened by now
		if got := victimRuns.Load(); got != 1 {
			t.Errorf("victim ran %d times after Stop, want 1", got)
		}
		if err := s.Stop(ctx, "nonexistent"); !errors.Is(err, ErrUnknownChild) {
			t.Errorf("Stop of an unknown child = %v, want ErrUnknownChild", err)
		}
		if err := s.Stop(ctx, "victim"); err != nil {
			t.Errorf("Stop of a stopped child = %v, want nil", err)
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
		errc := runAsync(ctx, s)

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

func TestAddDuplicateName(t *testing.T) {
	quick := Spec{Name: "dup", Restart: Temporary, Start: func(context.Context) error { return nil }}
	blocking := Spec{Name: "dup", Start: blockUntilDone}

	tests := []struct {
		name    string
		first   Spec
		live    bool // the second Add happens while the supervisor runs
		stop    bool // the first child is stopped before the second Add
		second  Spec
		wantErr error // nil means success
	}{
		{name: "idle same name", first: blocking, second: blocking, wantErr: ErrDuplicateChild},
		{name: "idle other name", first: blocking, second: Spec{Name: "other", Start: blockUntilDone}},
		{name: "live same name", first: blocking, live: true, second: blocking, wantErr: ErrDuplicateChild},
		{name: "live other name", first: blocking, live: true, second: Spec{Name: "other", Start: blockUntilDone}},
		{name: "after the child finished", first: quick, live: true, second: blocking, wantErr: ErrDuplicateChild},
		{name: "after Stop", first: blocking, live: true, stop: true, second: blocking, wantErr: ErrDuplicateChild},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newTestSupervisor(t)
				mustAdd(t, s, Spec{Name: "anchor", Start: blockUntilDone}, tt.first)
				ctx, cancel := context.WithCancel(context.Background())
				var errc <-chan error
				defer func() {
					cancel()
					if errc != nil {
						<-errc
					}
				}()
				if tt.live {
					errc = runAsync(ctx, s)
					synctest.Wait()
				}
				if tt.stop {
					if err := s.Stop(ctx, tt.first.Name); err != nil {
						t.Fatalf("Stop: %v", err)
					}
					synctest.Wait()
				}

				err := s.Add(tt.second)
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Add(%q) = %v, want %v", tt.second.Name, err, tt.wantErr)
				}

				want := []string{"anchor", tt.first.Name}
				if tt.wantErr == nil {
					want = append(want, tt.second.Name)
				}
				var got []string
				for _, c := range s.Snapshot().Children {
					got = append(got, c.Name)
				}
				if !slices.Equal(got, want) {
					t.Errorf("children = %v, want %v", got, want)
				}
			})
		})
	}
}

func TestAddDuplicateNameConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSupervisor(t)
		mustAdd(t, s, Spec{Name: "anchor", Start: blockUntilDone})
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, s)
		synctest.Wait()

		const adders = 8
		var added, rejected atomic.Int64
		var wg sync.WaitGroup
		for range adders {
			wg.Go(func() {
				switch err := s.Add(Spec{Name: "race", Start: blockUntilDone}); {
				case err == nil:
					added.Add(1)
				case errors.Is(err, ErrDuplicateChild):
					rejected.Add(1)
				default:
					t.Errorf("Add: %v", err)
				}
			})
		}
		wg.Wait()
		if added.Load() != 1 || rejected.Load() != adders-1 {
			t.Errorf("added %d, rejected %d, want 1 and %d", added.Load(), rejected.Load(), adders-1)
		}
		cancel()
		<-errc
	})
}

func TestAddSupervisorDuplicateName(t *testing.T) {
	s := newTestSupervisor(t)
	mustAdd(t, s, Spec{Name: "sub", Start: blockUntilDone})
	if err := s.AddSupervisor(newNamedSupervisor(t, "sub"), Permanent); !errors.Is(err, ErrDuplicateChild) {
		t.Fatalf("AddSupervisor with a taken name = %v, want ErrDuplicateChild", err)
	}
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
		errc := runAsync(ctx, root)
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
		errc := runAsync(ctx, s)
		synctest.Wait()
		cancel()
		<-errc
	})
	runtime.GC()
	leakcheck.Assert(t)
}

func TestPanicValues(t *testing.T) {
	tests := []struct {
		name string
		kind exitKind
		want func(any) bool
	}{
		{"panic value is kept", exitPanic, func(v any) bool { return v == "kaboom" }},
		{"panic(nil) arrives as PanicNilError", exitPanicNil, func(v any) bool { _, ok := v.(*runtime.PanicNilError); return ok }},
		{"the last panic wins", exitDeferPanic, func(v any) bool { return v == "second" }},
		{"a panic after Goexit is reported", exitGoexitPanic, func(v any) bool { return v == "late" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var runs atomic.Int64
				s := newTestSupervisor(t)
				mustAdd(t, s, Spec{Name: "c", Restart: Temporary, Start: scripted(&runs, tt.kind)})
				events := collectEvents(s)
				if err := s.Run(context.Background()); err != nil {
					t.Fatalf("Run = %v", err)
				}
				for _, e := range events() {
					if e.Kind != EventExited {
						continue
					}
					pe, ok := errors.AsType[*PanicError](e.Err)
					if !ok || !tt.want(pe.Value) || len(pe.Stack) == 0 {
						t.Fatalf("exit error = %#v, want a *PanicError matching the case with a stack", e.Err)
					}
				}
			})
		})
	}
}

func TestCancelCause(t *testing.T) {
	tests := []struct {
		name    string
		mods    []func(*Config)
		trigger func(t *testing.T, s *Supervisor, cancel context.CancelFunc)
		want    func(error) bool
	}{
		{name: "parent cancellation", trigger: func(_ *testing.T, _ *Supervisor, cancel context.CancelFunc) { cancel() },
			want: func(err error) bool { return errors.Is(err, ErrShutdown) }},
		{name: "stop", trigger: func(t *testing.T, s *Supervisor, _ context.CancelFunc) {
			if err := s.Stop(context.Background(), "victim"); err != nil {
				t.Fatal(err)
			}
		}, want: func(err error) bool { return errors.Is(err, ErrStopped) }},
		{name: "sibling failure", mods: []func(*Config){func(c *Config) { c.Strategy = OneForAll }},
			trigger: func(*testing.T, *Supervisor, context.CancelFunc) {},
			want: func(err error) bool {
				sf, ok := errors.AsType[*SiblingFailure](err)
				return ok && sf.Sibling == "trigger" && errors.Is(err, errBoom)
			}},
		{name: "intensity failure", mods: []func(*Config){func(c *Config) { c.Intensity = Intensity{MaxRestarts: 1, Window: time.Minute} }},
			trigger: func(*testing.T, *Supervisor, context.CancelFunc) {},
			want:    func(err error) bool { _, ok := errors.AsType[*IntensityError](err); return ok }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var cause atomic.Value
				var fails atomic.Int64
				s := newTestSupervisor(t, tt.mods...)
				mustAdd(t, s,
					Spec{Name: "victim", Start: func(ctx context.Context) error {
						<-ctx.Done()
						cause.CompareAndSwap(nil, errBox{context.Cause(ctx)})
						return nil
					}},
					Spec{Name: "trigger", Start: func(ctx context.Context) error {
						if len(tt.mods) == 0 {
							return blockUntilDone(ctx)
						}
						if fails.Add(1) == 1 || tt.name == "intensity failure" {
							return errBoom
						}
						return blockUntilDone(ctx)
					}},
				)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				errc := runAsync(ctx, s)
				synctest.Wait()
				tt.trigger(t, s, cancel)
				synctest.Sleep(settle)
				cancel()
				<-errc
				got, _ := cause.Load().(errBox)
				if !tt.want(got.err) {
					t.Fatalf("victim cancel cause = %v", got.err)
				}
			})
		})
	}
}

// errBox lets atomic.Value hold errors of different concrete types.
type errBox struct{ err error }

func TestLabels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		got := make(chan string, 1)
		leaf := newNamedSupervisor(t, "net")
		mustAdd(t, leaf, Spec{Name: "dhcp", Restart: Temporary, Start: func(ctx context.Context) error {
			path, _ := pprof.Label(ctx, keys.SupervisePath)
			got <- path
			return nil
		}})
		root := newNamedSupervisor(t, "cairn")
		if err := root.AddSupervisor(leaf, Permanent); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, root)
		synctest.Wait()
		cancel()
		<-errc
		if path := <-got; path != "cairn/net/dhcp" {
			t.Fatalf("label = %q, want cairn/net/dhcp", path)
		}
	})
}

func TestStatsLive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		s := newTestSupervisor(t, func(c *Config) { c.DefaultShutdown = time.Second })
		mustAdd(t, s,
			Spec{Name: "coop", Start: blockUntilDone},
			Spec{Name: "stubborn", Start: func(context.Context) error { <-release; return nil }},
		)
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, s)
		synctest.Wait()
		if got := s.Stats().Live; got != 2 {
			t.Errorf("Live while running = %d, want 2", got)
		}
		cancel()
		<-errc
		if got := s.Stats().Live; got != 1 {
			t.Errorf("Live after Run = %d, want the 1 straggler", got)
		}
		close(release)
		synctest.Wait()
		if got := s.Stats().Live; got != 0 {
			t.Errorf("Live after the straggler exited = %d, want 0", got)
		}
	})
}

func TestRunTwice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSupervisor(t)
		mustAdd(t, s, Spec{Name: "c", Start: blockUntilDone})
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, s)
		synctest.Wait()
		if err := s.Run(context.Background()); !errors.Is(err, ErrStarted) {
			t.Errorf("Run while running = %v, want ErrStarted", err)
		}
		cancel()
		<-errc
		if err := s.Run(context.Background()); !errors.Is(err, ErrStarted) {
			t.Errorf("Run of a finished root = %v, want ErrStarted", err)
		}
	})
}

func TestNestedRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var leafRuns atomic.Int64
		sub := newNamedSupervisor(t, "sub", func(c *Config) { c.Intensity = Intensity{MaxRestarts: 1, Window: time.Hour} })
		mustAdd(t, sub, Spec{Name: "leaf", Start: scripted(&leafRuns, exitError, exitError)})
		root := newNamedSupervisor(t, "root")
		if err := root.AddSupervisor(sub, Permanent); err != nil {
			t.Fatal(err)
		}
		events := collectEvents(root)
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, root)
		synctest.Sleep(settle)
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v", err)
		}

		// The first sub run fails its leaf twice and exceeds its intensity; the
		// root starts sub again and the leaf then stays up.
		if got := leafRuns.Load(); got != 3 {
			t.Errorf("leaf ran %d times, want 3", got)
		}
		got := events()
		if n := countKind(got, EventIntensity); n != 1 {
			t.Errorf("intensity events = %d, want 1", n)
		}
		for _, e := range got {
			if e.Kind == EventIntensity && e.Tree != "root/sub" {
				t.Errorf("intensity event from %q, want root/sub", e.Tree)
			}
		}
		if got := eventKinds(got, "sub"); !slices.Contains(got, EventRestarting) {
			t.Errorf("root never restarted sub: %v", got)
		}
	})
}

func TestLogger(t *testing.T) {
	t.Run("a blocked handler does not stall the loop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := &gateHandler{gate: make(chan struct{})}
			var runs atomic.Int64
			s := newTestSupervisor(t, func(c *Config) { c.Logger = slog.New(h); c.EventBuffer = 2 })
			mustAdd(t, s, Spec{Name: "loop", Start: func(ctx context.Context) error {
				if runs.Add(1) > 20 {
					return blockUntilDone(ctx)
				}
				return errBoom
			}})
			ctx, cancel := context.WithCancel(context.Background())
			errc := runAsync(ctx, s)
			synctest.Sleep(settle)
			if got := runs.Load(); got != 21 {
				t.Errorf("runs = %d, want 21 while the handler is blocked", got)
			}
			if s.Stats().EventsDropped == 0 {
				t.Error("no events dropped although the handler is blocked and the buffer is 2")
			}
			close(h.gate)
			cancel()
			<-errc
			if h.count() == 0 {
				t.Error("handler saw no events")
			}
		})
	})

	t.Run("a panicking handler is contained", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newTestSupervisor(t, func(c *Config) { c.Logger = slog.New(panicHandler{}) })
			mustAdd(t, s, Spec{Name: "once", Restart: Temporary, Start: func(context.Context) error { return nil }})
			if err := s.Run(context.Background()); err != nil {
				t.Fatalf("Run = %v", err)
			}
			synctest.Wait()
			if got := s.Stats().Live; got != 0 {
				t.Errorf("Live = %d, want the logger goroutine gone", got)
			}
		})
	})
}

func TestLoggerRecordsTheStack(t *testing.T) {
	tests := []struct {
		name string
		kind exitKind
		want bool
	}{
		{"panic", exitPanic, true},
		{"goexit", exitGoexit, true},
		{"error", exitError, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			s := newTestSupervisor(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&buf, nil)) })
			var runs atomic.Int64
			mustAdd(t, s, Spec{Name: "child", Restart: Temporary, Start: scripted(&runs, tt.kind)})
			_ = s.Run(t.Context())
			hasStack := strings.Contains(buf.String(), keys.ExceptionStacktrace) && strings.Contains(buf.String(), "supervise.scripted")
			if hasStack != tt.want {
				t.Errorf("log names the failing function = %v, want %v:\n%s", hasStack, tt.want, buf.String())
			}
		})
	}
}

func TestLoggerRecordsAStackOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var buf bytes.Buffer
		s := newTestSupervisor(t, func(c *Config) {
			c.Strategy = OneForAll
			c.Logger = slog.New(slog.NewTextHandler(&buf, nil))
		})
		var runs atomic.Int64
		mustAdd(t, s, Spec{Name: "spawns", Start: func(ctx context.Context) error {
			if runs.Add(1) > 1 {
				return blockUntilDone(ctx)
			}
			// The supervisor logs nothing for the future itself.
			_, err := s.Spawn("future", func(context.Context) (int, error) { panic("kaboom") }).Wait(ctx)
			return err
		}})
		for _, name := range []string{"a", "b"} {
			mustAdd(t, s, Spec{Name: name, Start: func(ctx context.Context) error {
				<-ctx.Done()
				return context.Cause(ctx)
			}})
		}
		ctx, cancel := context.WithCancel(t.Context())
		errc := runAsync(ctx, s)
		synctest.Sleep(settle)
		cancel()
		<-errc
		if n := strings.Count(buf.String(), keys.ExceptionStacktrace); n != 1 {
			t.Errorf("the stack was logged %d times, want 1:\n%s", n, buf.String())
		}
	})
}

// gateHandler blocks every record until gate is closed.
type gateHandler struct {
	gate chan struct{}
	mu   sync.Mutex
	n    int
}

func (h *gateHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *gateHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *gateHandler) WithGroup(string) slog.Handler            { return h }
func (h *gateHandler) Handle(context.Context, slog.Record) error {
	<-h.gate
	h.mu.Lock()
	h.n++
	h.mu.Unlock()
	return nil
}

func (h *gateHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n
}

type panicHandler struct{}

func (panicHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (h panicHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h panicHandler) WithGroup(string) slog.Handler           { return h }
func (panicHandler) Handle(context.Context, slog.Record) error { panic("handler") }

func TestLiveAddSurvivesRerun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var liveRuns atomic.Int64
		var failures atomic.Int64
		sub := newNamedSupervisor(t, "sub", func(c *Config) { c.Intensity = Intensity{MaxRestarts: 1, Window: time.Hour} })
		mustAdd(t, sub, Spec{Name: "flaky", Start: func(ctx context.Context) error {
			if failures.Add(1) <= 2 {
				return errBoom
			}
			return blockUntilDone(ctx)
		}})
		root := newNamedSupervisor(t, "root")
		if err := root.AddSupervisor(sub, Permanent); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, root)
		synctest.Wait()
		// Added while sub runs, so only Add through the loop can record it.
		mustAdd(t, sub, Spec{Name: "live", Start: func(ctx context.Context) error { liveRuns.Add(1); return blockUntilDone(ctx) }})
		synctest.Sleep(settle)
		cancel()
		<-errc
		if got := liveRuns.Load(); got < 2 {
			t.Fatalf("live-added child ran %d times, want it started again with the restarted sub", got)
		}
	})
}
