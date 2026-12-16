// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package proptest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hegel.dev/go/hegel"

	"src.kyanite.computer/core/supervise"
)

// grace is the shutdown grace of every child. The scripts advance time in
// multiples of it, so abandonment, holds and restarts all happen.
const grace = 10 * time.Millisecond

// childPlan describes one supervised child of a generated tree.
type childPlan struct {
	stubborn bool // ignores cancellation until its gate is opened
	policy   supervise.AbandonPolicy
	restart  supervise.Restart
}

type opKind uint8

const (
	opAdvance opKind = iota // let time pass
	opKill                  // make the running incarnation of a child fail
	opRelease               // open the gate of the stubborn incarnations of a child
	opStop                  // supervise.Stop on a child
)

type op struct {
	kind  opKind
	child int
	delay time.Duration
}

// fixture is the observable side of one child: how many incarnations started,
// are alive and ended, and the gates a script uses to steer them.
type fixture struct {
	plan childPlan

	mu   sync.Mutex
	gate chan struct{} // closed by opRelease; stubborn incarnations wait on it
	kill chan struct{} // closed by opKill

	started, ended atomic.Int64
	maxAlive       atomic.Int64
}

func newFixture(p childPlan) *fixture {
	return &fixture{plan: p, gate: make(chan struct{}), kill: make(chan struct{})}
}

func (f *fixture) alive() int64 { return f.started.Load() - f.ended.Load() }

// fire closes the channel c currently holds and installs a fresh one.
func (f *fixture) fire(c *chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	close(*c)
	*c = make(chan struct{})
}

func (f *fixture) channels() (gate, kill chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gate, f.kill
}

func (f *fixture) start(ctx context.Context) error {
	gate, kill := f.channels()
	n := f.started.Add(1) - f.ended.Load()
	defer f.ended.Add(1)
	for {
		old := f.maxAlive.Load()
		if n <= old || f.maxAlive.CompareAndSwap(old, n) {
			break
		}
	}
	if f.plan.stubborn {
		select {
		case <-gate:
		case <-kill:
			return errors.New("killed")
		}
	}
	select {
	case <-ctx.Done():
		return nil
	case <-kill:
		return errors.New("killed")
	}
}

var (
	childGen = hegel.Composite(func(tc hegel.TestCase) childPlan {
		return childPlan{
			stubborn: hegel.Draw(tc, hegel.Booleans()),
			policy:   hegel.Draw(tc, hegel.SampledFrom([]supervise.AbandonPolicy{supervise.Hold, supervise.Replace})),
			restart:  hegel.Draw(tc, hegel.SampledFrom([]supervise.Restart{supervise.Permanent, supervise.Transient})),
		}
	})
	opGen = hegel.Composite(func(tc hegel.TestCase) op {
		return op{
			kind:  hegel.Draw(tc, hegel.SampledFrom([]opKind{opAdvance, opAdvance, opKill, opRelease, opStop})),
			child: hegel.Draw(tc, hegel.Integers(0, 3)),
			delay: time.Duration(hegel.Draw(tc, hegel.Integers(1, 60))) * time.Millisecond,
		}
	})
	strategyGen = hegel.SampledFrom([]supervise.Strategy{supervise.OneForOne, supervise.OneForAll, supervise.RestForOne})
)

// TestSuperviseInvariants runs random trees through random stops, failures and
// releases, and checks what must hold whatever happens: a Hold slot never has
// two incarnations alive, every incarnation that started is either alive or
// ended and supervise's live count agrees, and Run returns.
func TestSuperviseInvariants(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		plans := hegel.Draw(ht, hegel.Lists(childGen).MinSize(1).MaxSize(4))
		ops := hegel.Draw(ht, hegel.Lists(opGen).MaxSize(25))
		strategy := hegel.Draw(ht, strategyGen)

		var failure string
		synctest.Test(ht.T, func(t *testing.T) {
			failure = runScript(plans, ops, strategy)
		})
		if failure != "" {
			ht.Fatalf("%s\nplans: %+v\nops: %+v\nstrategy: %v", failure, plans, ops, strategy)
		}
	}, hegel.WithTestCases(400))
}

// runScript returns a description of the first violated invariant, or "".
func runScript(plans []childPlan, ops []op, strategy supervise.Strategy) string {
	cfg := supervise.DefaultConfig()
	cfg.Logger = nil
	cfg.Strategy = strategy
	cfg.DefaultShutdown = grace
	cfg.DefaultBackoff = supervise.Backoff{Base: time.Millisecond, Cap: 4 * time.Millisecond}
	cfg.Seed = 1
	s, err := supervise.New("prop", cfg)
	if err != nil {
		return err.Error()
	}
	fixtures := make([]*fixture, len(plans))
	for i, p := range plans {
		fixtures[i] = newFixture(p)
		err := s.Add(supervise.Spec{
			Name:      fmt.Sprintf("c%d", i),
			Start:     fixtures[i].start,
			Restart:   p.restart,
			OnAbandon: p.policy,
		})
		if err != nil {
			return err.Error()
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx) }()
	synctest.Wait()

	check := func(when string) string {
		synctest.Wait()
		var alive int64
		for i, f := range fixtures {
			alive += f.alive()
			if f.plan.policy == supervise.Hold && f.maxAlive.Load() > 1 {
				return fmt.Sprintf("%s: Hold child c%d had %d incarnations alive at once", when, i, f.maxAlive.Load())
			}
		}
		if live := s.Stats().Live; live != alive {
			return fmt.Sprintf("%s: Stats.Live = %d but %d incarnations are alive", when, live, alive)
		}
		return ""
	}

	finished := false
	for i, o := range ops {
		f := fixtures[o.child%len(fixtures)]
		switch o.kind {
		case opAdvance:
			synctest.Sleep(o.delay)
		case opKill:
			f.fire(&f.kill)
		case opRelease:
			f.fire(&f.gate)
		case opStop:
			_ = s.Stop(ctx, fmt.Sprintf("c%d", o.child%len(fixtures)))
		}
		if msg := check(fmt.Sprintf("after op %d", i)); msg != "" {
			cancel()
			releaseAll(fixtures)
			synctest.Wait()
			<-errc
			return msg
		}
		select {
		case <-errc:
			finished = true
		default:
		}
		if finished {
			break
		}
	}

	if !finished {
		cancel()
		synctest.Sleep(10 * grace)
		select {
		case <-errc:
		default:
			releaseAll(fixtures)
			synctest.Wait()
			return "Run did not return within the largest hold after cancellation"
		}
	}
	releaseAll(fixtures)
	synctest.Wait()
	for i, f := range fixtures {
		if f.alive() != 0 {
			return fmt.Sprintf("c%d still has %d incarnations alive after everything was released", i, f.alive())
		}
	}
	if live := s.Stats().Live; live != 0 {
		return fmt.Sprintf("Stats.Live = %d after everything ended", live)
	}
	return ""
}

// releaseAll opens every gate and kills nothing: a stuck goroutine would keep
// the bubble from ending.
func releaseAll(fixtures []*fixture) {
	for _, f := range fixtures {
		f.fire(&f.gate)
	}
}
