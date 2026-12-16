// SPDX-License-Identifier: Apache-2.0 OR MIT

package supervise

import (
	"context"
	"time"

	"src.kyanite.computer/core/supervise/internal/ring"
)

// Spec describes a supervised unit of work. Start is the entire contract: run
// until done or until ctx is cancelled, then return the reason (nil for a clean
// completion). There are no error channels and no interface to implement;
// dependencies are captured by the closure.
type Spec struct {
	// Name identifies the child in logs, events, and Stop. It should be unique
	// within a supervisor.
	Name string
	// Start runs the child. It must return promptly once ctx is cancelled.
	Start func(ctx context.Context) error
	// Restart is the restart policy. The zero value is Permanent.
	Restart Restart
	// Shutdown is the grace period between cancellation and declaring the child
	// Abandoned. Zero uses the supervisor default.
	Shutdown time.Duration
	// Backoff overrides the restart backoff for this child. The zero value uses
	// the supervisor default.
	Backoff Backoff
	// Critical, when true, escalates (fails the supervisor) if this child is
	// abandoned, instead of merely logging it.
	Critical bool
	// PanicOnFault makes memory faults in Start (bad unsafe or MMIO pointers)
	// recoverable panics via debug.SetPanicOnFault, so the guard contains
	// them. Best effort: faults inside the runtime stay fatal.
	PanicOnFault bool

	sub *Supervisor // set by AddSupervisor, for Snapshot
}

// childID is a stable per-supervisor identifier for a child record.
type childID uint64

// childState is the lifecycle state of a child, owned by the supervisor loop.
type childState uint8

const (
	// stIdle: registered, not yet spawned.
	stIdle childState = iota
	// stRunning: a guard goroutine is executing Start.
	stRunning
	// stBackoff: exited and scheduled to respawn after a delay.
	stBackoff
	// stStopping: cancelled, within its grace period, awaiting exit.
	stStopping
	// stQuiesced: exited as part of an in-progress group restart (OneForAll /
	// RestForOne), awaiting the rest of the affected set before respawning.
	stQuiesced
	// stAbandoned: grace elapsed while still running; no longer waited on.
	stAbandoned
	// stDone: terminal, will not restart (Temporary, or clean Transient).
	stDone
)

func (c childState) String() string {
	switch c {
	case stIdle:
		return "idle"
	case stRunning:
		return "running"
	case stBackoff:
		return "backoff"
	case stStopping:
		return "stopping"
	case stQuiesced:
		return "quiesced"
	case stAbandoned:
		return "abandoned"
	case stDone:
		return "done"
	default:
		return "unknown"
	}
}

// child is the supervisor's mutable record for one supervised unit. All fields
// are read and written only by the supervisor loop goroutine.
type child struct {
	id     childID
	spec   Spec
	state  childState
	gen    uint64 // identifies the current incarnation; exits of others are stale
	starts uint64 // number of times the child was started

	cancel context.CancelCauseFunc // cancels the current incarnation

	backoff   time.Duration         // last backoff delay (for decorrelated jitter)
	startedAt time.Time             // when the current incarnation started
	restarts  *ring.Ring[time.Time] // restart timestamps for intensity

	// deadline is when the current state expires: the respawn time in
	// stBackoff, the end of the grace period in stStopping.
	deadline time.Time

	stopRequested  bool // Stop was called: do not restart on exit
	restartPending bool // part of an in-progress group restart
}

// active reports whether the supervisor is still waiting on this child (either
// a guard is running, a respawn is pending, or it is quiescing for a group
// restart).
func (c *child) active() bool {
	switch c.state {
	case stRunning, stBackoff, stStopping, stQuiesced:
		return true
	default:
		return false
	}
}
