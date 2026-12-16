// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

var errBoom = errors.New("boom")

// newTestSupervisor returns a supervisor named "t" with a short backoff and no
// logger; mods adjust the configuration.
func newTestSupervisor(t testing.TB, mods ...func(*Config)) *Supervisor {
	t.Helper()
	return newNamedSupervisor(t, "t", mods...)
}

func newNamedSupervisor(t testing.TB, name string, mods ...func(*Config)) *Supervisor {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Logger = nil
	cfg.DefaultBackoff = Backoff{Base: time.Millisecond, Cap: 2 * time.Millisecond}
	for _, mod := range mods {
		mod(&cfg)
	}
	s, err := New(name, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func mustAdd(t testing.TB, s *Supervisor, specs ...Spec) {
	t.Helper()
	for _, sp := range specs {
		if err := s.Add(sp); err != nil {
			t.Fatalf("Add(%s): %v", sp.Name, err)
		}
	}
}

// runAsync runs s in its own goroutine and returns a channel for its result.
func runAsync(ctx context.Context, s *Supervisor) <-chan error {
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx) }()
	return errc
}

// collectEvents drains s.Events in the background. The returned function
// waits for the stream to close (Run returned) and yields what it saw.
func collectEvents(s *Supervisor) func() []Event {
	done := make(chan struct{})
	var got []Event
	go func() {
		defer close(done)
		for e := range s.Events() {
			got = append(got, e)
		}
	}()
	return func() []Event {
		<-done
		return got
	}
}

func eventKinds(events []Event, child string) []EventKind {
	var kinds []EventKind
	for _, e := range events {
		if e.Child == child {
			kinds = append(kinds, e.Kind)
		}
	}
	return kinds
}

func countKind(events []Event, kind EventKind) int {
	n := 0
	for _, e := range events {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func blockUntilDone(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

// exitKind is one way a child's Start can end.
type exitKind uint8

const (
	exitNil exitKind = iota
	exitError
	exitPanic
	exitPanicNil
	exitGoexit
	exitDeferPanic  // panics, and a deferred call panics again
	exitGoexitPanic // calls Goexit, and a deferred call panics
)

// scripted returns a Start that ends as script says, one entry per run, and
// blocks until cancelled once the script is spent. runs counts the starts.
func scripted(runs *atomic.Int64, script ...exitKind) func(context.Context) error {
	return func(ctx context.Context) error {
		n := int(runs.Add(1))
		if n > len(script) {
			<-ctx.Done()
			return ctx.Err()
		}
		switch script[n-1] {
		case exitError:
			return errBoom
		case exitPanic:
			panic("kaboom")
		case exitPanicNil:
			panic(nil) //nolint:govet // a nil panic value is the case under test
		case exitGoexit:
			runtime.Goexit()
		case exitDeferPanic:
			defer func() { panic("second") }()
			panic("first")
		case exitGoexitPanic:
			defer func() { panic("late") }()
			runtime.Goexit()
		}
		return nil
	}
}
