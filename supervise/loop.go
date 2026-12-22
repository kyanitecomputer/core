// SPDX-License-Identifier: Apache-2.0 OR MIT

package supervise

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	"src.kyanite.computer/core/supervise/internal/ring"
)

// loop is the actor of one Run. Its fields are read and written only by the
// goroutine that called Run, after newLoop returned; everything else talks to
// it through the exit and command channels.
type loop struct {
	sup  *Supervisor
	cfg  Config
	path string
	sh   *shared

	ctx    context.Context
	cancel context.CancelCauseFunc
	done   chan struct{} // closed when Run is over; unblocks every sender
	exitCh chan exitMsg
	cmdCh  chan command
	timer  *time.Timer
	rng    *rand.Rand
	beat   time.Time // when an idle root loop records its next beat

	children map[childID]*child
	order    []childID
	nextID   childID
	active   int // children the loop still waits for
	shutting bool
	failure  error
	restarts *ring.Ring[time.Time] // group-wide restart times, for OneForAll and RestForOne
}

// command is a request delivered to the loop by Add, Stop or Snapshot.
type command interface{ isCommand() }

type addCommand struct {
	spec  Spec
	reply chan error
}

type stopCommand struct {
	name  string
	reply chan error
}

func (addCommand) isCommand()  {}
func (stopCommand) isCommand() {}

func newLoop(parent context.Context, s *Supervisor) *loop {
	l := &loop{
		sup:      s,
		cfg:      s.cfg,
		path:     s.path,
		sh:       s.shared,
		done:     make(chan struct{}),
		exitCh:   make(chan exitMsg),
		cmdCh:    make(chan command),
		children: make(map[childID]*child, len(s.specs)),
		timer:    time.NewTimer(time.Hour),
		rng:      newRand(s.cfg.Seed),
	}
	l.timer.Stop()
	if s.cfg.Intensity.enabled() && s.cfg.Strategy != OneForOne {
		l.restarts = ring.New[time.Time](s.cfg.Intensity.MaxRestarts)
	}
	// Children see the parent's values but not its cancellation: the loop
	// cancels them itself, so that the cause is ErrShutdown and not the
	// parent's.
	l.ctx, l.cancel = context.WithCancelCause(context.WithoutCancel(parent))
	return l
}

func newRand(seed uint64) *rand.Rand {
	if seed == 0 {
		seed = rand.Uint64()
	}
	return rand.New(rand.NewPCG(seed, seed))
}

// run is the supervisor loop. It returns when no child is left to wait for.
func (l *loop) run(parent context.Context) {
	defer l.timer.Stop()
	parentDone, ctxDone := parent.Done(), l.ctx.Done()
	for l.active > 0 {
		l.tick()
		l.rearm()
		select {
		case m := <-l.exitCh:
			l.handleExit(m)
		case c := <-l.cmdCh:
			l.handleCommand(c)
		case <-l.timer.C:
			l.handleTimer()
		case <-parentDone:
			l.beginShutdown()
			parentDone = nil // a closed channel would spin the loop
		case <-ctxDone:
			l.beginShutdown()
			ctxDone = nil
		}
	}
}

// tick records that the root loop is alive. It stops once the supervisor has
// failed: a tree that is shutting down is no longer healthy, and a watchdog
// should see that at once instead of when the loop finally returns.
func (l *loop) tick() {
	if l.sh.owner != l.sup || l.failure != nil {
		return
	}
	l.sh.ticks.Add(1)
	if l.cfg.Heartbeat > 0 {
		l.beat = time.Now().Add(l.cfg.Heartbeat)
	}
}

// createChild registers a child record for spec without starting it.
func (l *loop) createChild(spec Spec) *child {
	l.nextID++
	c := &child{id: l.nextID, spec: spec}
	if l.cfg.Intensity.enabled() && l.restarts == nil {
		c.restarts = ring.New[time.Time](l.cfg.Intensity.MaxRestarts)
	}
	l.children[c.id] = c
	l.order = append(l.order, c.id)
	return c
}

// spawn starts a new incarnation of c in a guarded goroutine.
func (l *loop) spawn(c *child) {
	ctx, cancel := context.WithCancelCause(l.ctx)
	c.cancel = cancel
	c.gen++
	c.starts++
	c.state = stRunning
	c.startedAt = time.Now()
	id, gen, spec := c.id, c.gen, c.spec
	exitCh, done := l.exitCh, l.done

	l.emit(Event{Kind: EventStarted, Child: spec.Name})
	l.sh.guard(ctx, spec.Name, l.path+"/"+spec.Name, spec.PanicOnFault, spec.Start, func(err error) {
		cancel(nil) // release the context from its parent
		select {
		case exitCh <- exitMsg{id: id, gen: gen, err: err}:
		case <-done:
		}
	})
}

// handleExit processes one child exit message.
func (l *loop) handleExit(m exitMsg) {
	c := l.children[m.id]
	if c == nil {
		return
	}
	kind := EventExited
	if m.gen != c.gen || c.state == stAbandoned || c.state == stHeld {
		kind = EventLateReap
	}
	l.emit(Event{Kind: kind, Child: c.spec.Name, Err: m.err})
	if m.gen != c.gen {
		return // an incarnation that was replaced
	}
	c.straggler = c.leftBehind(m.err)
	switch {
	case c.state == stAbandoned:
		return // the loop no longer waits for it
	case c.straggler != nil:
		// Restarting the subtree would put a second owner on the resource.
		c.state = stDone
		c.restartPending = false
		l.active--
		if !l.shutting && !c.stopRequested {
			l.fail(c.straggler)
		}
		return
	case c.state == stHeld:
		l.release(c)
		return
	}
	l.resetBackoff(c)

	if c.state == stStopping {
		if c.restartPending {
			// Cancelled as part of a group restart and now quiesced; wait for
			// the rest of the affected set, then respawn together.
			c.state = stQuiesced
			l.maybeGroupRespawn()
			return
		}
		c.state = stDone
		l.active--
		return
	}

	if !shouldRestart(c.spec.Restart, m.err) {
		c.state = stDone
		l.active--
		l.emit(Event{Kind: EventStopped, Child: c.spec.Name})
		return
	}

	if l.intensityExceeded(c) {
		err := &IntensityError{
			Child:    c.spec.Name,
			Restarts: l.cfg.Intensity.MaxRestarts,
			Window:   l.cfg.Intensity.Window,
		}
		l.emit(Event{Kind: EventIntensity, Child: c.spec.Name, Err: err})
		c.state = stDone
		l.active--
		l.fail(err)
		return
	}

	l.sh.restarts.Add(1)
	l.beginRestart(c, m.err)
}

// fail makes err the result of Run, unless one is already set, and shuts the
// remaining children down.
func (l *loop) fail(err error) {
	if l.failure == nil {
		l.failure = err
	}
	l.cancel(l.failure)
}

// release ends the hold on a child whose goroutine finally exited: it takes
// the path an exit within the grace period would have taken.
func (l *loop) release(c *child) {
	if c.restartPending {
		c.state = stQuiesced
		l.maybeGroupRespawn()
		return
	}
	c.state = stDone
	l.active--
}

// straggler returns the error of a child whose resource may still be in use, or
// nil.
func (l *loop) straggler() error {
	for _, id := range l.order {
		if ae := l.children[id].straggler; ae != nil {
			return ae
		}
	}
	return nil
}

// shouldRestart applies a restart policy to an exit reason.
func shouldRestart(r Restart, err error) bool {
	switch r {
	case Permanent:
		return true
	case Transient:
		return err != nil
	default: // Temporary
		return false
	}
}

// intensityExceeded records a restart triggered by c and reports whether it is
// one too many within the intensity window. OneForOne counts per child; the
// group strategies count per supervisor, because their children fail as one.
func (l *loop) intensityExceeded(c *child) bool {
	r := c.restarts
	if l.restarts != nil {
		r = l.restarts
	}
	if r == nil {
		return false
	}
	now := time.Now()
	if r.Full() {
		if oldest, ok := r.Oldest(); ok && now.Sub(oldest) < l.cfg.Intensity.Window {
			return true
		}
	}
	r.Push(now)
	return false
}

// beginRestart starts a (possibly group) restart triggered by child c failing
// with err. For OneForOne the affected set is just c; for OneForAll it is all
// restartable children; for RestForOne it is c and every child declared after
// it. Affected siblings that are running are cancelled with a SiblingFailure
// cause and, once the whole set has quiesced, the set is respawned in
// declaration order after backoff.
func (l *loop) beginRestart(c *child, err error) {
	affected := l.affectedIDs(c)
	for _, id := range affected {
		l.children[id].restartPending = true
	}

	// The triggering child has already exited.
	c.state = stQuiesced

	now := time.Now()
	for _, id := range affected {
		a := l.children[id]
		if a.id == c.id {
			continue
		}
		switch a.state {
		case stRunning:
			a.cancel(&SiblingFailure{Sibling: c.spec.Name, Err: err})
			a.state = stStopping
			a.deadline = now.Add(l.graceFor(a))
		case stBackoff:
			// Not running; ready to respawn with the group.
			a.state = stQuiesced
		}
	}
	l.maybeGroupRespawn()
}

// affectedIDs returns the ordered ids of children a restart of c affects, per
// the supervisor strategy. Only restartable children are included: Temporary
// and already-terminal children are left untouched.
func (l *loop) affectedIDs(c *child) []childID {
	restartable := func(x *child) bool {
		return x.spec.Restart != Temporary && !x.stopRequested && x.state != stDone && x.state != stAbandoned
	}
	switch l.cfg.Strategy {
	case OneForAll:
		ids := make([]childID, 0, len(l.order))
		for _, id := range l.order {
			if restartable(l.children[id]) {
				ids = append(ids, id)
			}
		}
		return ids
	case RestForOne:
		ids := make([]childID, 0, len(l.order))
		after := false
		for _, id := range l.order {
			if id == c.id {
				after = true
			}
			if after && restartable(l.children[id]) {
				ids = append(ids, id)
			}
		}
		return ids
	default: // OneForOne
		return []childID{c.id}
	}
}

// maybeGroupRespawn respawns the pending affected set once every one of its
// members has quiesced (none still running, stopping or held), in declaration
// order after per-child backoff.
func (l *loop) maybeGroupRespawn() {
	for _, id := range l.order {
		c := l.children[id]
		if c.restartPending && (c.state == stRunning || c.state == stStopping || c.state == stHeld) {
			return // still quiescing
		}
	}
	now := time.Now()
	for _, id := range l.order {
		c := l.children[id]
		if !c.restartPending {
			continue
		}
		c.restartPending = false
		c.backoff = l.backoffFor(c).next(c.backoff, l.rng)
		c.deadline = now.Add(c.backoff)
		c.state = stBackoff
		l.emit(Event{Kind: EventRestarting, Child: c.spec.Name, Extra: c.backoff})
	}
}

// handleCommand processes a mailbox command in the loop.
func (l *loop) handleCommand(c command) {
	switch cmd := c.(type) {
	case addCommand:
		if l.shutting {
			cmd.reply <- ErrShutdown
			return
		}
		if l.hasChild(cmd.spec.Name) {
			cmd.reply <- duplicateChild(cmd.spec.Name)
			return
		}
		l.spawn(l.createChild(cmd.spec))
		l.active++
		l.sup.persist(cmd.spec)
		cmd.reply <- nil
	case stopCommand:
		ch := l.findActive(cmd.name)
		if ch == nil {
			cmd.reply <- l.stopMissing(cmd.name)
			return
		}
		l.stopChild(ch)
		cmd.reply <- nil
	case snapshotCommand:
		cmd.reply <- l.tree(true)
	case stallCommand:
		cmd.reply <- struct{}{}
		cmd.stall()
	}
}

// stopMissing is the reply to a Stop that found no active child: stopping a
// child that already finished is a no-op, a name never added is an error.
func (l *loop) stopMissing(name string) error {
	if l.hasChild(name) {
		return nil
	}
	return fmt.Errorf("%w: %q", ErrUnknownChild, name)
}

// hasChild reports whether a child, active or finished, has the given name.
func (l *loop) hasChild(name string) bool {
	for _, c := range l.children {
		if c.spec.Name == name {
			return true
		}
	}
	return false
}

// findActive returns the active child with the given name, or nil. Names are
// unique, so there is at most one.
func (l *loop) findActive(name string) *child {
	for _, id := range l.order {
		c := l.children[id]
		if c.spec.Name == name && c.active() {
			return c
		}
	}
	return nil
}

// stopChild cancels a child and marks it terminal (no restart).
func (l *loop) stopChild(c *child) {
	c.stopRequested = true
	switch c.state {
	case stRunning:
		c.cancel(ErrStopped)
		c.state = stStopping
		c.deadline = time.Now().Add(l.graceFor(c))
	case stBackoff, stQuiesced:
		c.state = stDone
		l.active--
	}
	// A child that is stopped is no longer part of a group restart, which must
	// not wait for it or respawn it.
	c.restartPending = false
	l.maybeGroupRespawn()
}

// handleTimer respawns due backoff children, abandons those whose grace has
// elapsed and fails the supervisor for holds that ran out.
func (l *loop) handleTimer() {
	now := time.Now()
	for _, id := range l.order {
		c := l.children[id]
		if c.deadline.After(now) {
			continue
		}
		switch c.state {
		case stBackoff:
			l.spawn(c)
		case stStopping:
			l.abandon(c)
		case stHeld:
			l.expireHold(c)
		}
	}
}

// abandon applies the child's AbandonPolicy once it ignored cancellation for
// its whole grace period.
func (l *loop) abandon(c *child) {
	grace := l.graceFor(c)
	err := &AbandonedError{Child: c.spec.Name, Elapsed: grace}
	l.emit(Event{Kind: EventAbandoned, Child: c.spec.Name, Extra: grace, Err: err})
	if c.spec.OnAbandon != Replace {
		c.straggler = err
	}
	switch {
	case l.shutting:
		// Run must return within the grace: nothing is held or replaced.
		c.state = stAbandoned
		l.active--
	case c.spec.OnAbandon == Replace:
		l.replace(c)
	default:
		c.state = stHeld
		c.deadline = time.Now().Add(l.holdLimitFor(c))
	}
}

// replace stops waiting for the goroutine of c and, if c is part of a group
// restart, lets the group start a new incarnation next to it.
func (l *loop) replace(c *child) {
	c.gen++ // the old goroutine's exit is now stale
	if c.restartPending {
		c.state = stQuiesced
		l.maybeGroupRespawn()
		return
	}
	c.state = stDone
	l.active--
}

// expireHold fails the supervisor for a child that was held for its whole
// limit: it cannot be stopped, and starting another would give it two owners.
func (l *loop) expireHold(c *child) {
	err := &AbandonedError{Child: c.spec.Name, Elapsed: l.graceFor(c) + l.holdLimitFor(c)}
	l.emit(Event{Kind: EventHoldExpired, Child: c.spec.Name, Extra: err.Elapsed, Err: err})
	c.straggler = err
	c.state = stAbandoned
	c.restartPending = false
	l.active--
	l.fail(err)
}

// beginShutdown cancels all still-active children and moves them toward
// terminal states. It is idempotent.
func (l *loop) beginShutdown() {
	if l.shutting {
		return
	}
	l.shutting = true
	l.cancel(ErrShutdown)
	now := time.Now()
	for _, id := range l.order {
		c := l.children[id]
		c.restartPending = false // no group restarts survive shutdown
		switch c.state {
		case stRunning:
			c.cancel(ErrShutdown)
			c.state = stStopping
			c.deadline = now.Add(l.graceFor(c))
		case stBackoff, stQuiesced:
			// No goroutine running; the pending (re)spawn is cancelled.
			c.state = stDone
			l.active--
		case stHeld:
			// Run returns within the grace; the goroutine stays a straggler.
			c.state = stAbandoned
			l.active--
		}
	}
}

// rearm resets the single owned timer to the earliest pending deadline
// (respawn, grace, hold or heartbeat), or stops it if none is pending.
func (l *loop) rearm() {
	var earliest time.Time
	found := false
	for _, id := range l.order {
		c := l.children[id]
		if c.state != stBackoff && c.state != stStopping && c.state != stHeld {
			continue
		}
		if !found || c.deadline.Before(earliest) {
			earliest = c.deadline
			found = true
		}
	}
	if !l.beat.IsZero() && l.failure == nil && (!found || l.beat.Before(earliest)) {
		earliest = l.beat
		found = true
	}
	if !found {
		l.timer.Stop()
		return
	}
	l.timer.Reset(max(time.Until(earliest), 0))
}

func (l *loop) backoffFor(c *child) Backoff {
	if c.spec.Backoff != (Backoff{}) {
		return c.spec.Backoff
	}
	return l.cfg.DefaultBackoff
}

// resetBackoff forgets the delay history of a child whose incarnation ran long
// enough to count as stable.
func (l *loop) resetBackoff(c *child) {
	after := l.backoffFor(c).ResetAfter
	switch {
	case after > 0:
	case l.cfg.Intensity.enabled():
		after = l.cfg.Intensity.Window
	default:
		after = DefaultResetAfter
	}
	if time.Since(c.startedAt) >= after {
		c.backoff = 0
	}
}

func (l *loop) graceFor(c *child) time.Duration {
	switch {
	case c.spec.Shutdown > 0:
		return c.spec.Shutdown
	case c.spec.sub != nil:
		// The subtree stops its own children within their graces; the margin
		// keeps a healthy subtree from being abandoned at the same instant.
		return c.spec.sub.shutdownBound() + l.cfg.DefaultShutdown
	default:
		return l.cfg.DefaultShutdown
	}
}

func (l *loop) holdLimitFor(c *child) time.Duration {
	if c.spec.HoldLimit > 0 {
		return c.spec.HoldLimit
	}
	return HoldLimitFactor * l.graceFor(c)
}
