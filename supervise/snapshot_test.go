// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"testing"
)

func blockUntilDone(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func TestSnapshotBeforeRun(t *testing.T) {
	sub := New("net", quietOpts()...)
	sub.Add(Spec{Name: "dhcp", Start: blockUntilDone})

	s := New("root", quietOpts(WithStrategy(OneForAll))...)
	s.Add(Spec{Name: "console", Start: blockUntilDone, Restart: Permanent})
	s.Add(Spec{Name: "boot", Start: blockUntilDone, Restart: Temporary, Critical: true})
	s.AddSupervisor(sub, Transient)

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
	sub := New("net", quietOpts()...)
	sub.Add(Spec{Name: "dhcp", Start: blockUntilDone})

	s := New("root", quietOpts()...)
	ready := make(chan struct{})
	s.Add(Spec{Name: "console", Start: func(ctx context.Context) error {
		close(ready)
		return blockUntilDone(ctx)
	}})
	s.Add(Spec{Name: "once", Restart: Temporary, Start: func(context.Context) error { return nil }})
	s.AddSupervisor(sub, Permanent)

	ctx, cancel := context.WithCancel(context.Background())
	errc := runAsync(s, ctx)

	<-ready
	// "once" may already have finished; every other child is blocked, so the
	// tree is stable apart from it.
	got := s.Snapshot()
	if !got.Running {
		t.Fatalf("tree not running: %+v", got)
	}
	if c := got.Children[0]; c.Name != "console" || c.State != StateRunning || c.Starts != 1 {
		t.Errorf("console = %+v", c)
	}
	if st := got.Children[1].State; st != StateRunning && st != StateDone {
		t.Errorf("once state = %v", st)
	}
	// The subtree is read from the child supervisor, which may not have
	// started its loop yet.
	if n := got.Children[2].Sub; n == nil || len(n.Children) != 1 {
		t.Fatalf("subtree = %+v", n)
	}

	cancel()
	if err := <-errc; err != context.Canceled {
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
	if final.Children[1].Starts != 1 {
		t.Errorf("once starts = %d, want 1", final.Children[1].Starts)
	}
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
