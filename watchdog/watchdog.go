// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package watchdog feeds a hardware watchdog only while a supervision tree is
// alive.
//
// A watchdog fed by a child of the tree proves that the child runs, nothing
// more: a stuck supervisor loop would go unnoticed. The [Feeder] therefore
// kicks the hardware only when the tree's [Pulse], in practice the root loop's
// [src.kyanite.computer/core/supervise.Supervisor.Ticks], advanced since the
// last check. A stalled loop stops the kicks and the hardware resets the
// system. So does a failed tree, such as one that gave up on a child holding
// hardware ([src.kyanite.computer/core/supervise.AbandonedError]): its
// loop stops ticking and the feeder, a child itself, is cancelled with the
// rest.
//
// Arming the hardware is up to the platform, which should do it before the
// tree starts so that early boot is covered as well. The feeder never disarms
// it: a feeder that returns leaves the countdown running.
//
//	wd := watchdog.Must(watchdog.Config{Timer: hw, Pulse: op})
//	cfg.Services = append(cfg.Services, operator.Permanent(wd))
package watchdog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
)

// Name is the name the feeder runs under in the supervision tree.
const Name = "watchdog"

// ErrInvalidConfig is wrapped by the errors [New] returns.
var ErrInvalidConfig = errors.New("watchdog: invalid config")

// Timer is the hardware watchdog, as far as the feeder needs it.
type Timer interface {
	// Kick restarts the countdown.
	Kick()
	// Timeout is how long the hardware waits for a kick before it resets the
	// system.
	Timeout() time.Duration
}

// Pulse reports the liveness of what the watchdog guards as a count that
// advances while it is alive.
type Pulse interface {
	Ticks() uint64
}

// PulseFunc adapts a function to a [Pulse], for a platform that builds the
// feeder before the supervision tree it watches:
//
//	var op *operator.Operator
//	pulse := watchdog.PulseFunc(func() uint64 { return op.Ticks() })
type PulseFunc func() uint64

// Ticks calls f.
func (f PulseFunc) Ticks() uint64 { return f() }

// Config describes a [Feeder].
type Config struct {
	// Timer is the armed hardware watchdog.
	Timer Timer
	// Pulse is the root supervisor, or anything else with a count that
	// advances at least once per Interval while healthy.
	Pulse Pulse
	// Interval is the time between checks. It may be at most half the Timer's
	// timeout, so that one lost check does not reset the system. Zero means a
	// sixth of the timeout.
	Interval time.Duration
	// Logger receives a record when the feeder stops and when it resumes
	// kicking. Nil means slog.Default().
	Logger *slog.Logger
}

// Normalize fills the zero fields and reports the first invalid value as an
// error wrapping [ErrInvalidConfig].
func (c *Config) Normalize() error {
	if c.Timer == nil || c.Pulse == nil {
		return fmt.Errorf("%w: a timer and a pulse are required", ErrInvalidConfig)
	}
	timeout := c.Timer.Timeout()
	if timeout <= 0 {
		return fmt.Errorf("%w: non-positive timeout %s", ErrInvalidConfig, timeout)
	}
	if c.Interval == 0 {
		c.Interval = timeout / 6
	}
	if c.Interval <= 0 || c.Interval > timeout/2 {
		return fmt.Errorf("%w: interval %s outside (0, %s]", ErrInvalidConfig, c.Interval, timeout/2)
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return nil
}

// Stats is what the feeder did so far.
type Stats struct {
	// Kicks is the number of times the hardware was kicked.
	Kicks uint64
	// Withheld is the number of checks that found the pulse standing still.
	Withheld uint64
	// Stalled is true while the last check found the pulse standing still.
	Stalled bool
	// LastKick is when the hardware was last kicked, zero if never.
	LastKick time.Time
}

// Feeder kicks the watchdog while the pulse advances. It is a service for the
// supervision tree it watches.
type Feeder struct {
	cfg      Config
	kicks    atomic.Uint64
	withheld atomic.Uint64
	stalled  atomic.Bool
	lastKick atomic.Int64 // unix nanoseconds
}

// New returns a feeder configured by cfg after [Config.Normalize].
func New(cfg Config) (*Feeder, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	return &Feeder{cfg: cfg}, nil
}

// Must is like [New] but panics on an invalid configuration, which is a
// programming error in a platform's main.
func Must(cfg Config) *Feeder {
	f, err := New(cfg)
	if err != nil {
		panic(err)
	}
	return f
}

// Name returns [Name].
func (f *Feeder) Name() string { return Name }

// Stats returns the counters. It is safe to call from any goroutine.
func (f *Feeder) Stats() Stats {
	s := Stats{Kicks: f.kicks.Load(), Withheld: f.withheld.Load(), Stalled: f.stalled.Load()}
	if ns := f.lastKick.Load(); ns != 0 {
		s.LastKick = time.Unix(0, ns)
	}
	return s
}

// Start kicks the hardware once, then at every interval for which the pulse
// advanced, until ctx is done. It leaves the hardware armed.
func (f *Feeder) Start(ctx context.Context) error {
	last := f.cfg.Pulse.Ticks()
	f.kick()

	tick := time.NewTicker(f.cfg.Interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			now := f.cfg.Pulse.Ticks()
			if now != last {
				last = now
				f.kick()
				continue
			}
			f.withhold(now)
		}
	}
}

func (f *Feeder) kick() {
	f.cfg.Timer.Kick()
	f.kicks.Add(1)
	f.lastKick.Store(time.Now().UnixNano())
	if f.stalled.Swap(false) {
		f.cfg.Logger.Info("watchdog: pulse resumed, kicking again")
	}
}

func (f *Feeder) withhold(ticks uint64) {
	f.withheld.Add(1)
	if !f.stalled.Swap(true) {
		f.cfg.Logger.Error("watchdog: pulse stopped, no longer kicking",
			slog.Uint64("ticks", ticks), slog.Duration("timeout", f.cfg.Timer.Timeout()))
	}
}
