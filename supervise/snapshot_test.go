// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

func TestSnapshotBeforeRun(t *testing.T) {
	sub := newNamedSupervisor(t, "net")
	mustAdd(t, sub, Spec{Name: "dhcp", Start: blockUntilDone})

	s := newNamedSupervisor(t, "root", func(c *Config) { c.Strategy = OneForAll })
	mustAdd(t, s,
		Spec{Name: "console", Start: blockUntilDone, Restart: Permanent},
		Spec{Name: "boot", Start: blockUntilDone, Restart: Temporary, Critical: true},
	)
	if err := s.AddSupervisor(sub, Transient); err != nil {
		t.Fatal(err)
	}

	got := s.Snapshot()
	if got.Name != "root" || got.Strategy != OneForAll || got.Running {
		t.Fatalf("tree header = %+v", got)
	}
	want := []struct {
		name     string
		restart  Restart
		critical bool
		sub      bool
	}{
		{"console", Permanent, false, false},
		{"boot", Temporary, true, false},
		{"net", Transient, false, true},
	}
	if len(got.Children) != len(want) {
		t.Fatalf("%d children, want %d", len(got.Children), len(want))
	}
	for i, w := range want {
		c := got.Children[i]
		if c.Name != w.name || c.Restart != w.restart || c.Critical != w.critical || (c.Sub != nil) != w.sub {
			t.Errorf("child %d = %+v, want %+v", i, c, w)
		}
		if c.State != StateIdle || c.Starts != 0 {
			t.Errorf("child %d state %v starts %d, want idle/0", i, c.State, c.Starts)
		}
	}
	if n := got.Children[2].Sub; n == nil || len(n.Children) != 1 || n.Children[0].Name != "dhcp" {
		t.Fatalf("subtree = %+v", n)
	}
}

func TestSnapshotRunningAndFinal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sub := newNamedSupervisor(t, "net")
		mustAdd(t, sub, Spec{Name: "dhcp", Start: blockUntilDone})

		s := newNamedSupervisor(t, "root")
		mustAdd(t, s,
			Spec{Name: "console", Start: blockUntilDone},
			Spec{Name: "once", Restart: Temporary, Start: func(context.Context) error { return nil }},
		)
		if err := s.AddSupervisor(sub, Permanent); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		errc := runAsync(s, ctx)
		synctest.Wait()

		got := s.Snapshot()
		if !got.Running {
			t.Fatalf("tree not running: %+v", got)
		}
		want := []struct {
			name  string
			state State
		}{{"console", StateRunning}, {"once", StateDone}, {"net", StateRunning}}
		for i, w := range want {
			if c := got.Children[i]; c.Name != w.name || c.State != w.state || c.Starts != 1 {
				t.Errorf("child %d = %+v, want %s %v started once", i, c, w.name, w.state)
			}
		}
		if n := got.Children[2].Sub; n == nil || !n.Running || len(n.Children) != 1 {
			t.Fatalf("subtree = %+v", n)
		}

		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v", err)
		}
		final := s.Snapshot()
		if final.Running {
			t.Fatal("final tree still running")
		}
		for _, c := range final.Children {
			if c.State != StateDone {
				t.Errorf("final %s state = %v, want done", c.Name, c.State)
			}
		}
	})
}

func TestStateString(t *testing.T) {
	tests := []struct {
		s    State
		want string
	}{
		{StateIdle, "idle"}, {StateRunning, "running"}, {StateBackoff, "backoff"},
		{StateStopping, "stopping"}, {StateQuiesced, "quiesced"},
		{StateAbandoned, "abandoned"}, {StateDone, "done"}, {State(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.s.String(); got != tt.want {
			t.Errorf("State(%d) = %q, want %q", tt.s, got, tt.want)
		}
	}
}
