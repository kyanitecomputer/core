// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

// State is the lifecycle state of a supervised child as reported by
// [Supervisor.Snapshot].
type State uint8

const (
	// StateIdle: registered, not yet started (the supervisor is not running).
	StateIdle State = iota
	// StateRunning: the child's goroutine is executing Start.
	StateRunning
	// StateBackoff: exited and waiting to be restarted.
	StateBackoff
	// StateStopping: cancelled, within its shutdown grace period.
	StateStopping
	// StateQuiesced: exited as part of a group restart, waiting for the rest
	// of the affected set.
	StateQuiesced
	// StateAbandoned: ignored cancellation past its grace period.
	StateAbandoned
	// StateDone: terminal; it will not be restarted.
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
	case stAbandoned:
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
	// Critical reports whether abandoning the child fails the supervisor.
	Critical bool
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
	if !s.started {
		t := s.treeLocked()
		s.mu.Unlock()
		return t
	}
	s.mu.Unlock()

	final := func() Tree {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.final
	}
	select {
	case <-s.runStarted:
	case <-s.done:
		return final()
	}
	reply := make(chan Tree, 1)
	select {
	case s.cmdCh <- snapshotCommand{reply: reply}:
	case <-s.done:
		return final()
	}
	select {
	case t := <-reply:
		return t
	case <-s.done:
		return final()
	}
}

// treeLocked describes the registered specs of a supervisor that has not
// started. The caller holds s.mu.
func (s *Supervisor) treeLocked() Tree {
	t := Tree{Name: s.name, Strategy: s.cfg.Strategy, Children: make([]ChildInfo, len(s.specs))}
	for i, sp := range s.specs {
		t.Children[i] = ChildInfo{Name: sp.Name, Restart: sp.Restart, Critical: sp.Critical, sub: sp.sub}
	}
	return t
}

// loopTree describes the live children. Called only from the run loop.
func (s *Supervisor) loopTree(running bool) Tree {
	t := Tree{Name: s.name, Strategy: s.cfg.Strategy, Running: running, Children: make([]ChildInfo, 0, len(s.order))}
	for _, id := range s.order {
		c := s.children[id]
		t.Children = append(t.Children, ChildInfo{
			Name:     c.spec.Name,
			State:    stateOf(c.state),
			Restart:  c.spec.Restart,
			Critical: c.spec.Critical,
			Starts:   c.incarnation,
			sub:      c.spec.sub,
		})
	}
	return t
}

type snapshotCommand struct {
	reply chan Tree
}

func (snapshotCommand) isCommand() {}
