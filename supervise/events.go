// SPDX-License-Identifier: Apache-2.0 OR MIT

package supervise

import (
	"context"
	"log/slog"
	"time"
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
	// grace period.
	EventAbandoned
	// EventLateReap is emitted when an abandoned child eventually exits.
	EventLateReap
	// EventIntensity is emitted when a child exceeds the restart-intensity
	// window and the supervisor fails.
	EventIntensity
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
	default:
		return "unknown"
	}
}

// Event is a supervision lifecycle fact. Events are logged through
// [Config.Logger] and published on [Supervisor.Events].
type Event struct {
	Kind  EventKind
	Tree  string        // supervisor path, e.g. "root/net"
	Child string        // child name
	Err   error         // non-nil for failure/exit events
	At    time.Time     // event time
	Extra time.Duration // elapsed/backoff, event-specific
}

// Events returns the stream of supervision lifecycle events for a management
// or telemetry consumer. The channel is closed when Run returns. It is bounded
// and lossy: if the consumer falls behind, events are dropped rather than
// blocking the supervisor loop, and [Stats.EventsDropped] counts them.
//
// A single consumer is supported; events go to whichever receiver is active.
func (s *Supervisor) Events() <-chan Event { return s.events }

// Stats is a point-in-time count of supervisor activity.
type Stats struct {
	// Restarts is the number of restarts the supervisor decided on. A group
	// restart under OneForAll or RestForOne counts once.
	Restarts uint64
	// EventsDropped is the number of events dropped because the Events buffer
	// was full.
	EventsDropped uint64
}

// Stats returns the supervisor's counters. It is safe to call from any
// goroutine, including after Run returned.
func (s *Supervisor) Stats() Stats {
	return Stats{Restarts: s.restarts.Load(), EventsDropped: s.droppedEvents.Load()}
}

// emit publishes an event to the bounded stream (non-blocking; drops with a
// counter on overflow) and logs it through the supervisor's logger at a
// severity matching its kind.
func (s *Supervisor) emit(e Event) {
	select {
	case s.events <- e:
	default:
		s.droppedEvents.Add(1)
	}

	if s.cfg.Logger == nil {
		return
	}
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
	}
	level := slog.LevelInfo
	switch e.Kind {
	case EventAbandoned, EventIntensity:
		level = slog.LevelError
	case EventRestarting, EventLateReap:
		level = slog.LevelWarn
	}
	s.cfg.Logger.LogAttrs(context.Background(), level, "supervise", attrs...)
}
