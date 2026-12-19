// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package operator

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"src.kyanite.computer/core/supervise"
)

func TestTree(t *testing.T) {
	ready := make(chan struct{})
	block := func(ctx context.Context) error { <-ctx.Done(); return nil }
	cfg := quietConfig()
	cfg.Services = []Service{
		PermanentFunc("console", func(ctx context.Context) error { close(ready); return block(ctx) }),
		{}, // nil service is skipped
		Transient(namedFunc("net", block)),
		Temporary(namedFunc("once", func(context.Context) error { return nil })),
	}
	op, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	want := []struct {
		name    string
		restart supervise.Restart
	}{
		{"console", supervise.Permanent},
		{"net", supervise.Transient},
		{"once", supervise.Temporary},
	}

	tree := op.Tree()
	if tree.Name != "test" || tree.Running || len(tree.Children) != len(want) {
		t.Fatalf("tree before Run = %+v", tree)
	}
	for i, w := range want {
		c := tree.Children[i]
		if c.Name != w.name || c.Restart != w.restart || c.State != supervise.StateIdle {
			t.Errorf("before Run: child %d = %+v, want %s %v idle", i, c, w.name, w.restart)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- op.Run(ctx) }()
	<-ready

	tree = op.Tree()
	if !tree.Running {
		t.Fatalf("tree while running = %+v", tree)
	}
	for _, i := range []int{0, 1} {
		if c := tree.Children[i]; c.State != supervise.StateRunning || c.Starts != 1 {
			t.Errorf("while running: %+v, want running once", c)
		}
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v", err)
	}
	tree = op.Tree()
	if tree.Running {
		t.Fatal("tree still running after Run")
	}
	for _, c := range tree.Children {
		if c.State != supervise.StateDone {
			t.Errorf("after Run: %s = %v, want done", c.Name, c.State)
		}
	}
}

type fn struct {
	name string
	fn   func(context.Context) error
}

func namedFunc(name string, f func(context.Context) error) fn { return fn{name, f} }
func (f fn) Name() string                                     { return f.name }
func (f fn) Start(ctx context.Context) error                  { return f.fn(ctx) }

func quietConfig() Config {
	cfg := DefaultConfig()
	cfg.Name = "test"
	cfg.Supervise.Logger = nil
	return cfg
}

func TestNewValidates(t *testing.T) {
	tests := []struct {
		name    string
		mod     func(*Config)
		wantErr error
	}{
		{name: "default", mod: func(*Config) {}},
		{name: "empty name takes the default", mod: func(c *Config) { c.Name = "" }},
		{name: "bad supervisor config", mod: func(c *Config) { c.Supervise.Strategy = 9 }, wantErr: supervise.ErrInvalidConfig},
		{name: "bad service", mod: func(c *Config) {
			c.Services = []Service{{Service: namedFunc("", nil)}}
		}, wantErr: supervise.ErrInvalidSpec},
		{name: "bad shutdown", mod: func(c *Config) {
			c.Services = []Service{{Service: namedFunc("x", nil), Shutdown: -1}}
		}, wantErr: supervise.ErrInvalidSpec},
		{name: "duplicate service name", mod: func(c *Config) {
			run := func(context.Context) error { return nil }
			c.Services = []Service{Temporary(namedFunc("x", run)), Temporary(namedFunc("x", run))}
		}, wantErr: supervise.ErrDuplicateChild},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := quietConfig()
			tt.mod(&cfg)
			if _, err := New(cfg); !errors.Is(err, tt.wantErr) {
				t.Fatalf("New = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// TestServiceSettings checks that a Service's supervision settings reach the
// supervisor: under OneForAll, a failing service takes a stubborn one down, and
// what happens to the stubborn one depends on Shutdown and OnAbandon.
func TestServiceSettings(t *testing.T) {
	const grace = 10 * time.Millisecond
	tests := []struct {
		name       string
		shutdown   time.Duration
		policy     supervise.AbandonPolicy
		observeAt  time.Duration
		wantStarts int64
	}{
		{name: "hold waits for the stubborn service", policy: supervise.Hold, shutdown: grace, observeAt: 3 * grace, wantStarts: 1},
		{name: "replace starts it again after the grace", policy: supervise.Replace, shutdown: grace, observeAt: 5 * grace, wantStarts: 2},
		{name: "replace waits for the service's own grace", policy: supervise.Replace, shutdown: 10 * grace, observeAt: 5 * grace, wantStarts: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				var failed atomic.Bool
				var starts atomic.Int64
				cfg := quietConfig()
				cfg.Supervise.Strategy = supervise.OneForAll
				cfg.Supervise.DefaultBackoff = supervise.Backoff{Base: time.Millisecond, Cap: time.Millisecond}
				cfg.Services = []Service{
					PermanentFunc("trigger", func(ctx context.Context) error {
						if failed.CompareAndSwap(false, true) {
							return errors.New("boom")
						}
						<-ctx.Done()
						return nil
					}),
					{Service: namedFunc("stubborn", func(ctx context.Context) error {
						if starts.Add(1) > 1 {
							<-ctx.Done()
							return nil
						}
						<-release
						return nil
					}), Shutdown: tt.shutdown, OnAbandon: tt.policy},
				}
				op, err := New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- op.Run(ctx) }()

				synctest.Sleep(tt.observeAt)
				if got := starts.Load(); got != tt.wantStarts {
					t.Errorf("stubborn started %d times, want %d", got, tt.wantStarts)
				}
				if got := op.Stats().Restarts; got != 1 {
					t.Errorf("restarts = %d, want 1", got)
				}
				close(release)
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("Run = %v", err)
				}
			})
		})
	}
}

func TestTicksAndStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := quietConfig()
		cfg.Supervise.Heartbeat = time.Second
		cfg.Services = []Service{PermanentFunc("idle", func(ctx context.Context) error { <-ctx.Done(); return nil })}
		op, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- op.Run(ctx) }()
		synctest.Wait()

		before := op.Ticks()
		synctest.Sleep(5 * time.Second)
		if op.Ticks() <= before {
			t.Error("Ticks did not advance on an idle operator")
		}
		if err := op.Stall(ctx, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		stalled := op.Ticks()
		synctest.Sleep(5 * time.Second)
		if op.Ticks() != stalled {
			t.Error("Ticks advanced during a stall")
		}

		cancel()
		<-done
	})
}

func TestDefaultIntensity(t *testing.T) {
	tests := []struct {
		name      string
		runFor    time.Duration
		wantError bool
	}{
		{name: "crash loop fails the operator", wantError: true},
		{name: "failing every 20 s is tolerated", runFor: 20 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := quietConfig()
				cfg.Services = []Service{PermanentFunc("flaky", func(ctx context.Context) error {
					select {
					case <-time.After(tt.runFor):
						return errors.New("boom")
					case <-ctx.Done():
						return nil
					}
				})}
				op, err := New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- op.Run(ctx) }()
				synctest.Sleep(10 * time.Minute)
				cancel()
				_, ok := errors.AsType[*supervise.IntensityError](<-done)
				if ok != tt.wantError {
					t.Errorf("IntensityError = %v, want %v", ok, tt.wantError)
				}
			})
		})
	}
}
