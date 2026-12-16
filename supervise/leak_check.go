// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build !tamago

package supervise

import (
	"bytes"
	"runtime/pprof"
	"testing"

	"src.kyanite.computer/core/telemetry/keys"
)

// AssertNoLeaks fails the test if the goroutineleak profile reports a
// goroutine that still carries the supervise path label, that is a guard that
// can never finish. The profile prints goroutine labels, so a report names the
// owning child. It does not see goroutines that are blocked but still
// reachable, such as a child stuck on a channel a running goroutine holds.
//
// It is excluded from tamago builds because it imports testing.
func AssertNoLeaks(t *testing.T) {
	t.Helper()
	var buf bytes.Buffer
	if err := pprof.Lookup("goroutineleak").WriteTo(&buf, 1); err != nil {
		t.Fatalf("write goroutineleak profile: %v", err)
	}
	if bytes.Contains(buf.Bytes(), []byte(keys.SupervisePath)) {
		t.Fatalf("supervise: leaked goroutine(s):\n%s", &buf)
	}
}
