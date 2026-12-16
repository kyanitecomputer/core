// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import "context"

// Future is the pending result of a function started with [Supervisor.Spawn].
type Future[T any] struct {
	done chan struct{}
	val  T
	err  error
}

// Done returns a channel that closes once the result is available.
func (f *Future[T]) Done() <-chan struct{} { return f.done }

// Wait blocks until the function has finished or ctx is done, and returns its
// result. A panic in the function arrives as a *PanicError and runtime.Goexit
// as a *GoexitError.
func (f *Future[T]) Wait(ctx context.Context) (T, error) {
	select {
	case <-f.done:
		return f.val, f.err
	case <-ctx.Done():
		var zero T
		return zero, context.Cause(ctx)
	}
}

// Spawn runs fn in a guarded goroutine that belongs to the supervisor, and
// returns its future. The goroutine is counted in [Stats.Live], carries the
// supervise.path label and gets a context that is cancelled with ErrShutdown
// when the supervisor stops. It is not restarted. A child that spawns must
// not return before its futures have finished.
//
// Spawn on a supervisor that is not running returns a future that has already
// failed with [ErrShutdown].
func (s *Supervisor) Spawn[T any](name string, fn func(context.Context) (T, error)) *Future[T] {
	f := &Future[T]{done: make(chan struct{})}
	l := s.running()
	if l == nil || l.ctx.Err() != nil {
		f.err = ErrShutdown
		close(f.done)
		return f
	}
	ctx, cancel := context.WithCancelCause(l.ctx)
	l.sh.guard(ctx, name, l.path+"/"+name, false, func(ctx context.Context) error {
		var err error
		f.val, err = fn(ctx)
		return err
	}, func(err error) {
		f.err = err
		cancel(nil)
		close(f.done)
	})
	return f
}
