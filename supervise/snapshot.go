// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"slices"
)

// State is the lifecycle state of a supervised child as reported by
// [Supervisor.Snapshot].
type State uint8

const (
	// StateIdle means the child is registered but not yet started (the
	// supervisor is not running).
	StateIdle State = iota
	// StateRunning means the child's goroutine is executing Start.
	StateRunning
	// StateBackoff means the child exited and waits to be restarted.
	StateBackoff
	// StateStopping means the child was cancelled and is within its
	// shutdown grace period.
	StateStopping
	// StateQuiesced means the child exited as part of a group restart and
	// waits for the rest of the affected set.
	StateQuiesced
	// StateAbandoned means the child ignored cancellation past its grace
	// period. Its goroutine may still run; the slot is held or given up.
	StateAbandoned
	// StateDone means the child is finished and will not be restarted.
	StateDone
)

// String returns the state name.
func (s State) String() string {
	switch s {
	case StateIdle:
		return "idle"
	case StateRunning:
		return "running"
	case StateBackoff:
		return "backoff"
	case StateStopping:
		return "stopping"
	case StateQuiesced:
		return "quiesced"
	case StateAbandoned:
		return "abandoned"
	case StateDone:
		return "done"
	default:
		return "unknown"
	}
}

func stateOf(c childState) State {
	switch c {
	case stRunning:
		return StateRunning
	case stBackoff:
		return StateBackoff
	case stStopping:
		return StateStopping
	case stQuiesced:
		return StateQuiesced
	case stHeld, stAbandoned:
		return StateAbandoned
	case stDone:
		return StateDone
	default:
		return StateIdle
	}
}

// ChildInfo describes one child in a [Tree].
type ChildInfo struct {
	// Name is the child's name.
	Name string
	// State is the child's lifecycle state.
	State State
	// Restart is the child's restart policy.
	Restart Restart
	// Starts is the number of times the child has been started. Starts-1 is
	// the number of restarts.
	Starts uint64
	// Sub is the child's own tree when the child is a supervisor added with
	// [Supervisor.AddSupervisor]; nil otherwise.
	Sub *Tree

	sub *Supervisor // resolved into Sub by Snapshot, outside the loop
}

// Tree is a point-in-time description of a supervisor and its children, in
// declaration order. It is plain data: safe to keep, print or marshal.
type Tree struct {
	// Name is the supervisor name.
	Name string
	// Strategy is the supervisor's restart strategy.
	Strategy Strategy
	// Running reports whether the supervisor's loop was active when the
	// snapshot was taken. A tree taken before Run lists every registered
	// child as [StateIdle]; one taken after Run returned holds the final
	// states.
	Running bool
	// Children are the supervised children.
	Children []ChildInfo
}

// Snapshot returns the supervisor's current tree. It may be called before Run
// (children are idle), while it runs (the loop answers, so the result is
// consistent), and after it returned (the final states). It never blocks on a
// child, only on the supervisor loop.
func (s *Supervisor) Snapshot() Tree {
	t := s.snapshot()
	t.Children = slices.Clone(t.Children) // the final tree is shared
	for i := range t.Children {
		if sub := t.Children[i].sub; sub != nil {
			st := sub.Snapshot()
			t.Children[i].Sub = &st
			t.Children[i].sub = nil
		}
	}
	return t
}

func (s *Supervisor) snapshot() Tree {
	s.mu.Lock()
	l := s.cur
	if l == nil {
		defer s.mu.Unlock()
		if s.ran {
			return s.final
		}
		return s.idleTree()
	}
	s.mu.Unlock()

	reply := make(chan Tree, 1)
	if t, err := send(context.Background(), l, snapshotCommand{reply: reply}, reply); err == nil {
		return t
	}
	// The loop ended while we asked; end published the final tree first.
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.final
}

// idleTree describes the registered specs of a supervisor that has not run.
// The caller holds s.mu.
func (s *Supervisor) idleTree() Tree {
	t := Tree{Name: s.name, Strategy: s.cfg.Strategy, Children: make([]ChildInfo, len(s.specs))}
	for i, sp := range s.specs {
		t.Children[i] = ChildInfo{Name: sp.Name, Restart: sp.Restart, sub: sp.sub}
	}
	return t
}

// tree describes the live children. Called only from the loop.
func (l *loop) tree(running bool) Tree {
	t := Tree{Name: l.sup.name, Strategy: l.cfg.Strategy, Running: running, Children: make([]ChildInfo, 0, len(l.order))}
	for _, id := range l.order {
		c := l.children[id]
		t.Children = append(t.Children, ChildInfo{
			Name:    c.spec.Name,
			State:   stateOf(c.state),
			Restart: c.spec.Restart,
			Starts:  c.starts,
			sub:     c.spec.sub,
		})
	}
	return t
}

type snapshotCommand struct {
	reply chan Tree
}

func (snapshotCommand) isCommand() {}
