// SPDX-License-Identifier: Apache-2.0 OR MIT

package supervise

import (
	"context"
	"log/slog"
	"runtime/debug"
	"runtime/pprof"
	"sync/atomic"

	"src.kyanite.computer/core/telemetry/keys"
)

// shared is the state of one supervision tree: the root and every supervisor
// added below it use the same counters and event stream.
type shared struct {
	owner    *Supervisor // the root, which closes events when its Run returns
	logger   *slog.Logger
	events   chan Event
	live     atomic.Int64
	restarts atomic.Uint64
	dropped  atomic.Uint64
	ticks    atomic.Uint64 // root loop iterations, see Supervisor.Ticks
}

// exitMsg is sent by a guard to the supervisor loop when a child returns,
// panics or exits via Goexit. The generation lets the loop drop messages from
// an incarnation it no longer tracks.
type exitMsg struct {
	id  childID
	gen uint64
	err error
}

// guard runs start on a new goroutine labelled with path and reports how it
// ended, exactly once, through report. It is the single go statement in the
// package, so every goroutine supervise owns is contained and counted here.
//
// A panic becomes a *PanicError and runtime.Goexit a *GoexitError. Memory
// faults become panics when panicOnFault is set. The live count is released
// before report runs, so it stays balanced after the supervisor is gone.
func (sh *shared) guard(ctx context.Context, name, path string, panicOnFault bool,
	start func(context.Context) error, report func(error)) {
	sh.live.Add(1)
	go pprof.Do(ctx, pprof.Labels(keys.SupervisePath, path), func(ctx context.Context) {
		var err error
		completed := false
		defer func() {
			if r := recover(); r != nil {
				err = &PanicError{Child: name, Value: r, Stack: debug.Stack()}
			} else if !completed {
				// start never returned and nothing panicked: Goexit is
				// unwinding the stack.
				err = &GoexitError{Child: name, Stack: debug.Stack()}
			}
			sh.live.Add(-1)
			report(err)
		}()
		if panicOnFault {
			defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
		}
		err = start(ctx)
		completed = true
	})
}
