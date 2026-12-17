// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package leakcheck fails a test that leaves a supervised goroutine behind.
//
// It lives in testkit and not in supervise so that production binaries, which
// link supervise, do not link the testing package.
package leakcheck

import (
	"bytes"
	"runtime/pprof"
	"testing"

	"src.kyanite.computer/core/telemetry/keys"
)

// Assert fails the test if the goroutineleak profile reports a goroutine that
// still carries the supervise path label, that is a guard that can never
// finish. The profile prints goroutine labels, so a report names the owning
// child. It does not see goroutines that are blocked but still reachable, such
// as a child stuck on a channel a running goroutine holds.
//
// Call it after the supervisor under test has returned.
func Assert(t testing.TB) {
	t.Helper()
	var buf bytes.Buffer
	if err := pprof.Lookup("goroutineleak").WriteTo(&buf, 1); err != nil {
		t.Fatalf("write goroutineleak profile: %v", err)
	}
	if bytes.Contains(buf.Bytes(), []byte(keys.SupervisePath)) {
		t.Fatalf("leakcheck: leaked supervised goroutine(s):\n%s", &buf)
	}
}
