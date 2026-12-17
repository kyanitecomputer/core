// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package leakcheck

import (
	"context"
	"fmt"
	"runtime"
	"runtime/pprof"
	"testing"

	"src.kyanite.computer/core/telemetry/keys"
)

// recorder is a testing.TB whose Fatalf records the message and ends the
// calling goroutine, as the real one does.
type recorder struct {
	testing.TB
	failure string
}

func (r *recorder) Helper() {}

func (r *recorder) Fatalf(format string, args ...any) {
	r.failure = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func assertIn(t *testing.T) string {
	t.Helper()
	r := &recorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Assert(r)
	}()
	<-done
	return r.failure
}

// TestAssertDetectsLeak covers the failing path only: the leaked goroutine
// stays for the rest of the process, so a passing run cannot follow it. The
// supervise tests cover that one.
func TestAssertDetectsLeak(t *testing.T) {
	// The goroutine waits on a channel nothing references any more.
	ctx := pprof.WithLabels(context.Background(), pprof.Labels(string(keys.SupervisePath), "root/leaky"))
	started := make(chan struct{})
	go func() {
		pprof.SetGoroutineLabels(ctx)
		ch := make(chan struct{})
		close(started)
		<-ch
	}()
	<-started

	if got := assertIn(t); got == "" {
		t.Fatal("Assert passed with a leaked supervised goroutine")
	}
}
