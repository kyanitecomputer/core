// SPDX-License-Identifier: Apache-2.0 OR MIT

package supervise

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"src.kyanite.computer/core/telemetry/keys"
)

// EventKind classifies a supervision lifecycle event.
type EventKind uint8

const (
	// EventStarted is emitted when a child's guard goroutine is spawned.
	EventStarted EventKind = iota
	// EventExited is emitted when a child returns or fails (before any restart
	// decision).
	EventExited
	// EventRestarting is emitted when a child is scheduled to restart after
	// backoff.
	EventRestarting
	// EventStopped is emitted when a child reaches a terminal state without
	// restart (Temporary, or Transient clean return).
	EventStopped
	// EventAbandoned is emitted when a child ignores cancellation past its
	// grace period, before its [AbandonPolicy] applies.
	EventAbandoned
	// EventLateReap is emitted when an abandoned child eventually exits.
	EventLateReap
	// EventIntensity is emitted when a child exceeds the restart-intensity
	// window and the supervisor fails.
	EventIntensity
	// EventHoldExpired is emitted when a held child outlives its hold limit
	// and the supervisor fails with an *AbandonedError. A watchdog treats it as
	// the signal to stop feeding and let the system reset.
	EventHoldExpired
)

// String returns the event kind name.
func (k EventKind) String() string {
	switch k {
	case EventStarted:
		return "started"
	case EventExited:
		return "exited"
	case EventRestarting:
		return "restarting"
	case EventStopped:
		return "stopped"
	case EventAbandoned:
		return "abandoned"
	case EventLateReap:
		return "late_reap"
	case EventIntensity:
		return "intensity"
	case EventHoldExpired:
		return "hold_expired"
	default:
		return "unknown"
	}
}

// Event is a supervision lifecycle fact. Events are logged through
// [Config.Logger] and published on [Supervisor.Events].
type Event struct {
	Kind  EventKind
	Tree  string        // supervisor path, e.g. "cairn/net"
	Child string        // child name
	Err   error         // non-nil for failure/exit events
	At    time.Time     // event time
	Extra time.Duration // elapsed/backoff, event-specific
}

// Events returns the stream of supervision lifecycle events for a management
// or telemetry consumer. It covers the whole tree the supervisor belongs to and
// closes when the root's Run returns. It is bounded and lossy: if the consumer
// falls behind, events are dropped rather than blocking the supervisor loop,
// and [Stats.EventsDropped] counts them.
//
// A single consumer is supported. When [Config.Logger] is set the supervisor
// consumes the stream itself, so nothing else should receive from it.
func (s *Supervisor) Events() <-chan Event { return s.shared.events }

// Stats is a point-in-time count of supervisor activity for the whole tree.
type Stats struct {
	// Live is the number of goroutines supervise started that have not
	// returned yet: running children, abandoned ones and futures. After the
	// root's Run returned it is the exact number of stragglers.
	Live int64
	// Restarts is the number of restarts the supervisors decided on. A group
	// restart under OneForAll or RestForOne counts once.
	Restarts uint64
	// EventsDropped is the number of events dropped because the Events buffer
	// was full.
	EventsDropped uint64
}

// Stats returns the tree's counters. It is safe to call from any goroutine,
// including after Run returned.
func (s *Supervisor) Stats() Stats {
	sh := s.shared
	return Stats{Live: sh.live.Load(), Restarts: sh.restarts.Load(), EventsDropped: sh.dropped.Load()}
}

// emit publishes an event without ever blocking: a full buffer drops it and
// counts the drop.
func (l *loop) emit(e Event) {
	e.Tree = l.path
	e.At = time.Now()
	select {
	case l.sh.events <- e:
	default:
		l.sh.dropped.Add(1)
	}
}

// startLogger makes the root supervisor log events from a guarded goroutine of
// its own, so a slow or panicking handler can never stall a loop. The returned
// channel closes when that goroutine has drained the stream; it is nil when
// there is nothing to log.
func (l *loop) startLogger() <-chan struct{} {
	sh := l.sh
	if sh.owner != l.sup || sh.logger == nil {
		return nil
	}
	done := make(chan struct{})
	sh.guard(context.Background(), "events", l.path+"/events", false, func(context.Context) error {
		for e := range sh.events {
			logEvent(sh.logger, e)
		}
		return nil
	}, func(error) { close(done) })
	return done
}

func logEvent(l *slog.Logger, e Event) {
	attrs := []slog.Attr{
		slog.String("event", e.Kind.String()),
		slog.String("tree", e.Tree),
		slog.String("child", e.Child),
	}
	if e.Extra > 0 {
		attrs = append(attrs, slog.Duration("elapsed", e.Extra))
	}
	if e.Err != nil {
		attrs = append(attrs, slog.String("error", e.Err.Error()))
		if stack := stackOf(e.Err); stack != nil {
			attrs = append(attrs, slog.String(keys.ExceptionStacktrace, string(stack)))
		}
	}
	level := slog.LevelInfo
	switch e.Kind {
	case EventAbandoned, EventIntensity, EventHoldExpired:
		level = slog.LevelError
	case EventRestarting, EventLateReap:
		level = slog.LevelWarn
	}
	l.LogAttrs(context.Background(), level, "supervise", attrs...)
}

// stackOf returns the stack of the goroutine that err reports as ended by a
// panic or Goexit, or nil. A stack that err only carries in a [SiblingFailure]
// is left out: it is logged for the sibling.
func stackOf(err error) []byte {
	sibling, _ := errors.AsType[*SiblingFailure](err)
	own := func(e error) bool { return sibling == nil || !errors.Is(sibling, e) }
	if pe, ok := errors.AsType[*PanicError](err); ok && own(pe) {
		return pe.Stack
	}
	if ge, ok := errors.AsType[*GoexitError](err); ok && own(ge) {
		return ge.Stack
	}
	return nil
}
