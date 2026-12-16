// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package operator

import (
	"context"
	"testing"

	"src.kyanite.computer/core/supervise"
)

func TestTree(t *testing.T) {
	ready := make(chan struct{})
	block := func(ctx context.Context) error { <-ctx.Done(); return nil }
	cfg := DefaultConfig()
	cfg.Name = "test"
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
	if err := <-done; err != context.Canceled {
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
