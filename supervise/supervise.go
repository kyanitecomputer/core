// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package supervise is a stdlib-only, actor-model supervision tree.
//
// It converts every abnormal goroutine exit (a returned error, a panic,
// runtime.Goexit or, opt-in, a memory fault) into a typed, stack-carrying error
// routed through one code path, and restarts the child per its policy. That is
// containment for goroutines the guard started, and nothing else: runtime fatal
// errors, os.Exit and panics in goroutines a child or a library started on its
// own still end the process.
//
// All supervisor state is owned by one goroutine, the run loop, which runs on
// the caller of [Supervisor.Run]. Children, live Add/Stop calls and snapshots
// reach it as messages, and no user code runs on it: children run in guarded
// goroutines and events leave through a bounded channel.
//
// The child contract is a bare func(ctx) error. A nested supervisor is a child
// whose Start is its own Run, so a bug in its loop is contained by the parent's
// guard.
package supervise

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// ErrStarted is returned by Run when the supervisor is already running or, for
// a root supervisor, has run before.
var ErrStarted = errors.New("supervise: supervisor already started")

// Supervisor runs and restarts a set of children under an actor loop. Construct
// one with [New], register children with [Supervisor.Add], then call
// [Supervisor.Run]. A supervisor added to another with
// [Supervisor.AddSupervisor] may be run again after its Run returned.
type Supervisor struct {
	name string
	cfg  Config

	// path and shared are set while the tree is assembled (New, AddSupervisor),
	// before the supervisor runs.
	path   string
	shared *shared

	// mu hands state between setup, live Add and the loop. It guards the fields
	// below and is never held across a blocking call.
	mu    sync.Mutex
	specs []Spec // every child ever added, started again by each Run
	cur   *loop  // the running loop, nil when stopped
	ran   bool   // Run has returned at least once
	final Tree   // the tree as the last Run left it
}

// New returns a Supervisor named name, configured by cfg after
// [Config.Normalize]. The error wraps [ErrInvalidConfig].
func New(name string, cfg Config) (*Supervisor, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: empty name", ErrInvalidConfig)
	}
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	s := &Supervisor{name: name, path: name, cfg: cfg}
	s.shared = &shared{owner: s, logger: cfg.Logger, events: make(chan Event, cfg.EventBuffer)}
	return s, nil
}

// Name returns the supervisor name.
func (s *Supervisor) Name() string { return s.name }

// Add registers a child specification. Called while the supervisor is not
// running it joins the initial set. Called after Run has started it registers
// the child live through the loop and starts it at once. An invalid Spec is
// rejected with an error wrapping [ErrInvalidSpec], and one whose name a
// previously added child already has with an error wrapping
// [ErrDuplicateChild]. A root supervisor whose Run has returned rejects
// everything with [ErrShutdown].
func (s *Supervisor) Add(spec Spec) error {
	if err := spec.validate(); err != nil {
		return err
	}
	s.mu.Lock()
	l := s.cur
	if l == nil {
		defer s.mu.Unlock()
		if s.ran && s.shared.owner == s {
			return ErrShutdown
		}
		if slices.ContainsFunc(s.specs, func(sp Spec) bool { return sp.Name == spec.Name }) {
			return duplicateChild(spec.Name)
		}
		s.specs = append(s.specs, spec)
		return nil
	}
	s.mu.Unlock()

	reply := make(chan error, 1)
	return sendErr(context.Background(), l, addCommand{spec: spec, reply: reply}, reply)
}

// AddSupervisor registers child as a supervised subtree with restart policy r.
// A child supervisor's failure (for example *IntensityError) is an error return
// from its Run, so it escalates through the parent's restart handling, as in
// Erlang. The child joins the parent's tree: its events, stats and path labels
// are the parent's, and its own EventBuffer and Logger are ignored.
func (s *Supervisor) AddSupervisor(child *Supervisor, r Restart) error {
	spec := Spec{Name: child.name, Start: child.Run, Restart: r, sub: child}
	if err := spec.validate(); err != nil {
		return err
	}
	child.adopt(s.shared, s.path)
	return s.Add(spec)
}

// adopt moves s and its own subtrees into the tree sh, below path.
func (s *Supervisor) adopt(sh *shared, path string) {
	s.shared = sh
	s.path = path + "/" + s.name
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.specs {
		if sub := s.specs[i].sub; sub != nil {
			sub.adopt(sh, s.path)
		}
	}
}

func duplicateChild(name string) error {
	return fmt.Errorf("%w: %q", ErrDuplicateChild, name)
}

// Stop cancels the named child and prevents it from restarting. It waits for
// the loop to accept the request (not for the child to exit) and gives up when
// ctx is done. It returns an error wrapping [ErrUnknownChild] if no child has
// that name (stopping a child that already finished is a no-op), or
// [ErrShutdown] if the supervisor is not running. Stop is only meaningful after
// [Supervisor.Run] has started.
func (s *Supervisor) Stop(ctx context.Context, name string) error {
	l := s.running()
	if l == nil {
		return ErrShutdown
	}
	reply := make(chan error, 1)
	return sendErr(ctx, l, stopCommand{name: name, reply: reply}, reply)
}

func (s *Supervisor) running() *loop {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

// Run starts every registered child in its own guarded goroutine and blocks
// until the supervisor stops: either ctx is cancelled (graceful two-phase
// shutdown of all children) or every child has reached a terminal state. A
// panic, Goexit, or error in one child is contained and handled per its policy;
// it never propagates to other children or to the caller.
//
// Run returns the escalation error (for example *IntensityError) if the
// supervisor failed, the ctx error on external cancellation, or nil if all
// children completed cleanly. It returns within the largest shutdown grace
// after cancellation; a child that outlives its grace is a straggler counted
// by [Stats.Live]. The Run of a nested supervisor returns an *AbandonedError
// for such a child with the [Hold] policy, whatever stopped it, so that the
// parent does not start the subtree again next to it.
func (s *Supervisor) Run(ctx context.Context) error {
	l, err := s.begin(ctx)
	if err != nil {
		return err
	}
	pumped := l.startLogger()
	l.run(ctx)
	s.end(l)
	if s.shared.owner == s {
		close(s.shared.events)
		if pumped != nil {
			<-pumped
		}
	} else if err := l.straggler(); err != nil {
		return err
	}
	if l.failure != nil {
		return l.failure
	}
	return ctx.Err()
}

// begin builds the loop and starts the registered children.
func (s *Supervisor) begin(ctx context.Context) (*loop, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil || (s.ran && s.shared.owner == s) {
		return nil, ErrStarted
	}
	l := newLoop(ctx, s)
	for _, spec := range s.specs {
		l.spawn(l.createChild(spec))
		l.active++
	}
	s.cur = l
	return l, nil
}

// end publishes the final tree and releases everything waiting on the loop.
func (s *Supervisor) end(l *loop) {
	l.cancel(ErrShutdown)
	s.mu.Lock()
	s.final = l.tree(false)
	s.cur = nil
	s.ran = true
	s.mu.Unlock()
	close(l.done)
}

// persist records a child added while running, so a later Run starts it too.
func (s *Supervisor) persist(spec Spec) {
	s.mu.Lock()
	s.specs = append(s.specs, spec)
	s.mu.Unlock()
}

// sendErr is send for commands that answer with an error.
func sendErr(ctx context.Context, l *loop, c command, reply <-chan error) error {
	err, derr := send(ctx, l, c, reply)
	if derr != nil {
		return derr
	}
	return err
}

// send delivers a command to the loop and waits for its reply, giving up when
// ctx is done or the loop has ended.
func send[R any](ctx context.Context, l *loop, c command, reply <-chan R) (R, error) {
	var zero R
	select {
	case l.cmdCh <- c:
	case <-l.done:
		return zero, ErrShutdown
	case <-ctx.Done():
		return zero, context.Cause(ctx)
	}
	select {
	case r := <-reply:
		return r, nil
	case <-l.done:
		return zero, ErrShutdown
	case <-ctx.Done():
		return zero, context.Cause(ctx)
	}
}

// shutdownBound is the longest Run can take to return after cancellation.
func (s *Supervisor) shutdownBound() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	bound := s.cfg.DefaultShutdown
	for _, spec := range s.specs {
		grace := spec.Shutdown
		if spec.sub != nil {
			grace = max(grace, spec.sub.shutdownBound())
		}
		bound = max(bound, grace)
	}
	return bound
}
