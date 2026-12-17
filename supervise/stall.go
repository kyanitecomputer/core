// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"time"
)

type stallCommand struct {
	ctx   context.Context
	d     time.Duration
	reply chan struct{}
}

func (stallCommand) isCommand() {}

// stall blocks the loop goroutine for d or until the context is done.
func (c stallCommand) stall() {
	t := time.NewTimer(c.d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-c.ctx.Done():
	}
}

// Ticks returns how many times the root loop has run through an iteration. It
// advances on every command, exit or timer the loop handles and, with
// [Config.Heartbeat] set, at least once per heartbeat while the loop is idle,
// so a value that stops advancing means the loop is stuck. It stops for good
// once the supervisor has failed, for example after an [*AbandonedError], and
// when Run returns. All supervisors of a tree report the root's count. It is
// safe to call from any goroutine.
func (s *Supervisor) Ticks() uint64 { return s.shared.ticks.Load() }

// Stall blocks the run loop for d, or until ctx is done, to test what depends
// on the loop being alive, such as a watchdog fed from [Supervisor.Ticks]. It
// returns as soon as the loop has taken up the request, which makes the loop
// stop and [Supervisor.Snapshot], [Supervisor.Add] and [Supervisor.Stop] wait
// until the stall is over. It returns [ErrShutdown] if the supervisor is not
// running. Production code has no use for it.
func (s *Supervisor) Stall(ctx context.Context, d time.Duration) error {
	l := s.running()
	if l == nil {
		return ErrShutdown
	}
	reply := make(chan struct{}, 1)
	_, err := send(ctx, l, stallCommand{ctx: ctx, d: d, reply: reply}, reply)
	return err
}
