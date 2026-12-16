// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"math"
	"math/rand/v2"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestBackoffNext(t *testing.T) {
	tests := []struct {
		name    string
		b       Backoff
		prev    time.Duration
		wantLow time.Duration // inclusive
		wantHi  time.Duration // exclusive; equal to wantLow+1 means exactly wantLow
	}{
		{name: "first delay is the base", b: Backoff{Base: time.Second, Cap: time.Minute}, prev: 0,
			wantLow: time.Second, wantHi: time.Second + 1},
		{name: "grows to three times the previous", b: Backoff{Base: time.Second, Cap: time.Minute}, prev: 2 * time.Second,
			wantLow: time.Second, wantHi: 6 * time.Second},
		{name: "is capped", b: Backoff{Base: time.Second, Cap: 4 * time.Second}, prev: 4 * time.Second,
			wantLow: time.Second, wantHi: 4 * time.Second},
		{name: "base equal to cap is constant", b: Backoff{Base: time.Second, Cap: time.Second}, prev: time.Second,
			wantLow: time.Second, wantHi: time.Second + 1},
		{name: "smallest base", b: Backoff{Base: 1, Cap: 10}, prev: 0, wantLow: 1, wantHi: 2},
		{name: "largest cap does not overflow", b: Backoff{Base: 1, Cap: maxBackoff}, prev: maxBackoff,
			wantLow: 1, wantHi: maxBackoff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.b.validate(); err != nil {
				t.Fatal(err)
			}
			r := rand.New(rand.NewPCG(1, 2))
			for range 1000 {
				if got := tt.b.next(tt.prev, r); got < tt.wantLow || got >= tt.wantHi {
					t.Fatalf("next(%s) = %s, want in [%s, %s)", tt.prev, got, tt.wantLow, tt.wantHi)
				}
			}
		})
	}
}

func TestBackoffNextSpreads(t *testing.T) {
	b := Backoff{Base: time.Millisecond, Cap: time.Second}
	r := rand.New(rand.NewPCG(3, 4))
	seen := map[time.Duration]bool{}
	for range 100 {
		seen[b.next(100*time.Millisecond, r)] = true
	}
	if len(seen) < 50 {
		t.Fatalf("only %d distinct delays in 100 draws, want jitter", len(seen))
	}
}

func TestBackoffValidate(t *testing.T) {
	tests := []struct {
		name string
		b    Backoff
		ok   bool
	}{
		{name: "valid", b: Backoff{Base: 1, Cap: 2}, ok: true},
		{name: "base equals cap", b: Backoff{Base: 2, Cap: 2}, ok: true},
		{name: "zero base", b: Backoff{Cap: 2}},
		{name: "negative base", b: Backoff{Base: -1, Cap: 2}},
		{name: "cap below base", b: Backoff{Base: 3, Cap: 2}},
		{name: "cap too large", b: Backoff{Base: 1, Cap: math.MaxInt64}},
		{name: "negative reset", b: Backoff{Base: 1, Cap: 2, ResetAfter: -1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.b.validate(); (err == nil) != tt.ok {
				t.Fatalf("validate = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

// restartDelays runs a child that lives for each duration in lives, then
// fails, and returns the delay announced before every restart.
func restartDelays(t *testing.T, b Backoff, mod func(*Config), lives ...time.Duration) []time.Duration {
	t.Helper()
	var delays []time.Duration
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int64
		s := newTestSupervisor(t, func(c *Config) {
			c.DefaultBackoff = b
			c.Seed = 7
			if mod != nil {
				mod(c)
			}
		})
		mustAdd(t, s, Spec{Name: "c", Start: func(ctx context.Context) error {
			n := int(runs.Add(1))
			if n > len(lives) {
				return blockUntilDone(ctx)
			}
			time.Sleep(lives[n-1])
			return errBoom
		}})
		events := collectEvents(s)
		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(s, ctx)
		synctest.Sleep(24 * time.Hour)
		cancel()
		<-errc
		for _, e := range events() {
			if e.Kind == EventRestarting {
				delays = append(delays, e.Extra)
			}
		}
	})
	return delays
}

func TestBackoffGrowsInACrashLoop(t *testing.T) {
	b := Backoff{Base: time.Second, Cap: time.Minute}
	delays := restartDelays(t, b, nil, make([]time.Duration, 30)...)
	if len(delays) != 30 {
		t.Fatalf("%d restarts, want 30", len(delays))
	}
	if delays[0] != b.Base {
		t.Errorf("first delay = %s, want the base", delays[0])
	}
	var longest time.Duration
	for i, d := range delays {
		if d < b.Base || d > b.Cap {
			t.Errorf("delay %d = %s, outside [%s, %s]", i, d, b.Base, b.Cap)
		}
		if i > 0 && d >= 3*delays[i-1] && d != b.Base {
			t.Errorf("delay %d = %s exceeds three times the previous %s", i, d, delays[i-1])
		}
		longest = max(longest, d)
	}
	if longest < 10*b.Base {
		t.Errorf("longest delay %s, want growth well beyond the base", longest)
	}
}

func TestBackoffResetsAfterAStableRun(t *testing.T) {
	b := Backoff{Base: time.Second, Cap: time.Minute, ResetAfter: time.Hour}
	// Ten quick failures build the delay up; the incarnation after them stays
	// up for the reset time, so its failure is followed by the base again.
	lives := append(make([]time.Duration, 10), time.Hour, 0)
	delays := restartDelays(t, b, nil, lives...)
	if len(delays) != 12 {
		t.Fatalf("%d restarts, want 12", len(delays))
	}
	if delays[9] == b.Base {
		t.Fatalf("delay after ten crashes is still the base; the loop never grew: %v", delays)
	}
	if delays[10] != b.Base {
		t.Errorf("delay after a stable run = %s, want the base %s", delays[10], b.Base)
	}
	if delays[11] >= 3*b.Base {
		t.Errorf("delay after a crash following the reset = %s, want below %s", delays[11], 3*b.Base)
	}
}

func TestBackoffResetDefaultsToTheIntensityWindow(t *testing.T) {
	b := Backoff{Base: time.Second, Cap: time.Minute}
	tests := []struct {
		name      string
		intensity Intensity
		life      time.Duration
		wantReset bool
	}{
		{name: "window passed", intensity: Intensity{MaxRestarts: 100, Window: time.Hour}, life: time.Hour, wantReset: true},
		{name: "window not passed", intensity: Intensity{MaxRestarts: 100, Window: time.Hour}, life: time.Hour - time.Second},
		{name: "no intensity uses the default", life: DefaultResetAfter, wantReset: true},
		{name: "no intensity, default not passed", life: DefaultResetAfter - time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lives := append(make([]time.Duration, 10), tt.life, 0)
			delays := restartDelays(t, b, func(c *Config) { c.Intensity = tt.intensity }, lives...)
			if len(delays) < 11 {
				t.Fatalf("%d restarts, want at least 11", len(delays))
			}
			if got := delays[10] == b.Base; got != tt.wantReset {
				t.Errorf("delay after the long run = %s, reset = %v, want %v", delays[10], got, tt.wantReset)
			}
		})
	}
}
