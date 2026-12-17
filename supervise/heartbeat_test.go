// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestTicksFollowTheHeartbeat(t *testing.T) {
	tests := []struct {
		name      string
		heartbeat time.Duration
		advances  bool
	}{
		{name: "an idle loop beats", heartbeat: time.Second, advances: true},
		{name: "without a heartbeat an idle loop stands still", heartbeat: 0, advances: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newTestSupervisor(t, func(c *Config) { c.Heartbeat = tt.heartbeat })
				mustAdd(t, s, Spec{Name: "idle", Start: blockUntilDone})
				ctx, cancel := context.WithCancel(context.Background())
				errc := runAsync(ctx, s)
				synctest.Wait()

				before := s.Ticks()
				if before == 0 {
					t.Fatal("the loop did not tick when it started")
				}
				synctest.Sleep(10 * time.Second)
				got := s.Ticks() - before
				if tt.advances && got < 9 {
					t.Errorf("ticks advanced by %d in 10 s of a 1 s heartbeat", got)
				}
				if !tt.advances && got != 0 {
					t.Errorf("ticks advanced by %d without a heartbeat", got)
				}

				cancel()
				<-errc
				after := s.Ticks()
				synctest.Sleep(10 * time.Second)
				if s.Ticks() != after {
					t.Error("ticks advanced after Run returned")
				}
			})
		})
	}
}

func TestTicksCountEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSupervisor(t)
		mustAdd(t, s, Spec{Name: "idle", Start: blockUntilDone})
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, s)
		synctest.Wait()

		before := s.Ticks()
		s.Snapshot()
		synctest.Wait()
		if s.Ticks() == before {
			t.Error("a command did not tick")
		}
		cancel()
		<-errc
	})
}

func TestStallFreezesTheTicks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSupervisor(t, func(c *Config) { c.Heartbeat = time.Second })
		mustAdd(t, s, Spec{Name: "idle", Start: blockUntilDone})
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, s)
		synctest.Wait()

		if err := s.Stall(ctx, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		frozen := s.Ticks()
		synctest.Sleep(9 * time.Second)
		if got := s.Ticks(); got != frozen {
			t.Fatalf("ticks went from %d to %d during the stall", frozen, got)
		}
		synctest.Sleep(3 * time.Second)
		if s.Ticks() == frozen {
			t.Error("ticks did not resume after the stall")
		}
		cancel()
		<-errc
	})
}

func TestStallEndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newTestSupervisor(t, func(c *Config) { c.Heartbeat = time.Second })
		mustAdd(t, s, Spec{Name: "idle", Start: blockUntilDone})
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(ctx, s)
		synctest.Wait()

		stallCtx, endStall := context.WithCancel(ctx)
		if err := s.Stall(stallCtx, time.Hour); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		frozen := s.Ticks()
		endStall()
		synctest.Wait()
		if s.Ticks() == frozen {
			t.Error("the loop did not resume when the stall context ended")
		}
		cancel()
		<-errc
	})
}

func TestStallNeedsARunningSupervisor(t *testing.T) {
	s := newTestSupervisor(t)
	if err := s.Stall(context.Background(), time.Second); !errors.Is(err, ErrShutdown) {
		t.Errorf("Stall on an idle supervisor = %v, want ErrShutdown", err)
	}
}

// stopsAfter returns a Start that takes d to stop once cancelled.
func stopsAfter(d time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		<-ctx.Done()
		time.Sleep(d)
		return nil
	}
}

// TestTicksStopWhenTheTreeFails checks that the heartbeat ends with the
// failure, not with the end of the shutdown that follows it.
func TestTicksStopWhenTheTreeFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newStubborn()
		s := newTestSupervisor(t, func(c *Config) {
			c.DefaultShutdown = grace
			c.Heartbeat = grace / 2
		})
		mustAdd(t, s,
			Spec{Name: "stubborn", HoldLimit: grace, Start: f.start},
			Spec{Name: "slow", Shutdown: 20 * grace, Start: stopsAfter(10 * grace)},
			Spec{Name: "quick", Shutdown: 20 * grace, Start: stopsAfter(3 * grace)},
		)
		events := s.Events()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errc := runAsync(ctx, s)
		synctest.Wait()

		if err := s.Stop(ctx, "stubborn"); err != nil {
			t.Fatal(err)
		}
		for e := range events {
			if e.Kind == EventHoldExpired {
				break
			}
		}
		synctest.Wait()
		failed := s.Ticks()
		synctest.Sleep(5 * grace)
		if got := s.Ticks(); got != failed {
			t.Errorf("ticks went from %d to %d while the failed tree shut down", failed, got)
		}
		f.let()
		if _, ok := errors.AsType[*AbandonedError](<-errc); !ok {
			t.Error("Run did not fail with *AbandonedError")
		}
	})
}
