// SPDX-License-Identifier: Apache-2.0 OR MIT

package supervise

import (
	"context"
	"errors"
	"time"

	"src.kyanite.computer/core/supervise/internal/ring"
)

// Spec describes a supervised unit of work. Start is the entire contract: run
// until done or until ctx is cancelled, then return the reason (nil for a clean
// completion). There are no error channels and no interface to implement;
// dependencies are captured by the closure.
type Spec struct {
	// Name identifies the child in logs, events, Stop and Snapshot. It must be
	// unique within a supervisor, including children that were stopped or
	// finished: [Supervisor.Add] rejects a repeated name.
	Name string
	// Start runs the child. It must return promptly once ctx is cancelled.
	Start func(ctx context.Context) error
	// Restart is the restart policy. The zero value is Permanent.
	Restart Restart
	// Shutdown is the grace period between cancellation and declaring the child
	// Abandoned. Zero uses the supervisor default. A child that is a nested
	// supervisor defaults to the time that supervisor needs to stop.
	Shutdown time.Duration
	// Backoff overrides the restart backoff for this child. The zero value uses
	// the supervisor default.
	Backoff Backoff
	// OnAbandon says what happens to the slot of a child that ignores its
	// cancellation for the whole Shutdown grace. The zero value is [Hold].
	OnAbandon AbandonPolicy
	// HoldLimit bounds how long a [Hold] slot stays occupied after the grace
	// elapsed. Zero means [HoldLimitFactor] times the Shutdown grace.
	HoldLimit time.Duration
	// PanicOnFault makes memory faults in Start (bad unsafe or MMIO pointers)
	// recoverable panics via debug.SetPanicOnFault, so the guard contains
	// them. Best effort: faults inside the runtime stay fatal.
	PanicOnFault bool

	sub *Supervisor // set by AddSupervisor, for Snapshot
}

// AbandonPolicy decides what a supervisor does with the slot of a child that
// ignored cancellation past its Shutdown grace and is still running.
type AbandonPolicy uint8

const (
	// Hold keeps the slot occupied, so there is never a second incarnation
	// next to the first. When the goroutine finally exits, the restart policy
	// applies as if it had exited in time. If [Spec.HoldLimit] elapses first
	// the supervisor fails with an *AbandonedError, which parents propagate
	// instead of restarting. A nested supervisor that shuts down does not wait
	// for the limit: it reports the child after the grace. Use Hold for
	// anything that owns hardware, a socket, a file or a lock.
	Hold AbandonPolicy = iota
	// Replace starts a new incarnation while the old goroutine still runs. Use
	// it only for stateless, idempotent children.
	Replace
)

// String returns the policy name.
func (p AbandonPolicy) String() string {
	switch p {
	case Hold:
		return "hold"
	case Replace:
		return "replace"
	default:
		return "unknown"
	}
}

// HoldLimitFactor is the number of Shutdown graces a [Hold] slot stays
// occupied when [Spec.HoldLimit] is zero.
const HoldLimitFactor = 4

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
	// stHeld: grace elapsed while still running; the slot stays occupied until
	// the goroutine exits or the hold limit elapses.
	stHeld
	// stAbandoned: the goroutine outlived its grace and is no longer waited
	// on, either because the supervisor is shutting down or the hold expired.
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
	case stHeld:
		return "held"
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
	// stBackoff, the end of the grace period in stStopping, the end of the
	// hold in stHeld.
	deadline time.Time

	stopRequested  bool // Stop was called: do not restart on exit
	restartPending bool // part of an in-progress group restart

	// straggler is set while a [Hold] child, or one in the subtree, may still
	// run although nothing waits for it any more.
	straggler *AbandonedError
}

// active reports whether the supervisor is still waiting on this child (a guard
// is running, a respawn is pending, it is quiescing for a group restart, or its
// slot is held).
func (c *child) active() bool {
	switch c.state {
	case stRunning, stBackoff, stStopping, stQuiesced, stHeld:
		return true
	default:
		return false
	}
}

// leftBehind returns the error of the child that a subtree gave up on, if err
// is how the subtree c ended, or nil.
func (c *child) leftBehind(err error) *AbandonedError {
	if c.spec.sub == nil {
		return nil
	}
	ae, _ := errors.AsType[*AbandonedError](err)
	return ae
}
