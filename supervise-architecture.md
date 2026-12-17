# `supervise` — supervision trees for Go 1.27

Architecture of `src.kyanite.computer/core/supervise`. Standard library only; the module floor is
`go 1.27`, the same as the TamaGo toolchain the firmware is built with.

`supervise` contains panics and `runtime.Goexit` in the goroutines it starts, restarts them by
policy and accounts for every one of them. That is layers 1 and 2 of the fault domains in §9, and
nothing more: a runtime fatal error, `os.Exit` or a panic in a goroutine it did not start still ends
the process.

---

## 1. Model

- One loop goroutine per supervisor owns all supervisor state. It runs on the caller of `Run`.
- A nested supervisor is a child whose `Start` is its own `Run` (`AddSupervisor`). A bug in a nested
  loop is contained by the parent's guard; a bug in the root loop propagates to the caller of `Run`.
  A nested supervisor can run again after its `Run` returned, which is how a parent restarts it.
- One `go` statement in the package (`(*shared).guard`). Children, futures and the logger all start
  there. `gostmt` (`tools/cmd/gostmt` in kyanitecomputer/.github) rejects `go` statements and
  `time.AfterFunc`/`context.AfterFunc` anywhere else in first-party code.
- No user code runs on the loop. `Start` runs in the child's goroutine. Events leave through a
  bounded channel with a non-blocking send, and `Config.Logger` is called from a guarded goroutine
  of the root.
- One `time.Timer` serves backoff, grace and hold deadlines. The loop sets it to the earliest
  deadline over the children; there is no `time.After`.
- A mutex guards only the hand-off between setup, live `Add` and the loop (`specs`, the current
  loop, the final tree). The loop never blocks on it.
- A tree shares one `shared` value: the live counter, the restart counter, the event channel and the
  logger. `AddSupervisor` moves the child (and its subtrees) into the parent's tree and path.

A child is a bare `func(ctx context.Context) error`. It runs until it is done or `ctx` is cancelled
and returns the reason. There are no error channels and no interface to implement.

## 2. Configuration

A supervisor is configured with a plain struct, as the rest of core is, not with functional options:

```go
cfg := supervise.DefaultConfig()
cfg.Strategy = supervise.OneForAll
s, err := supervise.New("cairn", cfg) // New calls cfg.Normalize
```

`Config` holds `Strategy`, `Intensity`, `DefaultShutdown`, `DefaultBackoff`, `EventBuffer`, `Logger`
and `Seed`. `Normalize` fills zero fields and reports the first invalid value as an error wrapping
`ErrInvalidConfig`. `Add` validates the `Spec` the same way (`ErrInvalidSpec`).

```go
type Spec struct {
	Name         string
	Start        func(context.Context) error
	Restart      Restart       // Permanent | Transient | Temporary
	Shutdown     time.Duration // grace before Abandoned; 0 = Config.DefaultShutdown
	Backoff      Backoff       // 0 = Config.DefaultBackoff
	OnAbandon    AbandonPolicy // Hold (default) | Replace
	HoldLimit    time.Duration // 0 = 4 × Shutdown
	PanicOnFault bool
}
```

## 3. Guard

`guard` runs `Start` on a new goroutine labelled `supervise.path=<tree>/<child>` and reports how it
ended exactly once:

- a panic becomes `*PanicError` (stack taken at the recover point; `panic(nil)` arrives as a
  `*runtime.PanicNilError` value; a panic in a deferred function replaces the original, and the
  guard reports the last one). `PanicError.Unwrap` returns the value when it is an error;
- `runtime.Goexit` is recognised by a `completed` flag that is still false and becomes
  `*GoexitError`;
- with `Spec.PanicOnFault`, `debug.SetPanicOnFault(true)` is in force for that goroutine, so a bad
  `unsafe` or MMIO pointer becomes a panic. It is best effort: a fault inside the runtime stays
  fatal. The setting is per goroutine, so it is a `Spec` field and not a supervisor option.

The live counter is incremented before the `go` statement and decremented in the guard before it
reports, so it balances after the supervisor is gone. `Stats().Live` is therefore the number of
goroutines `supervise` started that are still running, and after the root's `Run` returned it is
the exact number of stragglers.

## 4. Exit classification

The loop decides from the child's own state, not from the returned error.

| Exit | Class | Permanent | Transient | Temporary | Counts toward intensity |
|---|---|---|---|---|---|
| nil, state running | normal | restart | no | no | if restarted |
| error, panic or Goexit, state running | failure | restart | restart | no | yes |
| any exit, state stopping | stopped | per the reason for the stop | per the reason | no | no |
| no exit within `Shutdown` | abandoned | per `OnAbandon` | per `OnAbandon` | no | no |

A OneForAll or RestForOne group restart counts as one restart. Every exit message carries the
child's id and incarnation, and a message from an incarnation the loop no longer tracks is dropped
as a late reap. A subtree that fails with `*AbandonedError` is the one exception to "never inspect
the error": a parent does not restart it and fails with the same error.

## 5. Stop and abandonment

1. The loop cancels the child's context with the cause: `ErrShutdown`, `ErrStopped` or
   `*SiblingFailure`. Children see the parent's values but not its cancellation, so the cause is
   always one of these (or the failure that shuts the tree down).
2. The grace deadline is armed.
3. An exit in time is a normal stop.
4. If the deadline comes first, the child is *abandoned*: `EventAbandoned` is emitted and
   `Spec.OnAbandon` applies.

| `OnAbandon` | Behaviour | Use for |
|---|---|---|
| `Hold` (default) | The slot stays occupied. A late exit releases it and the restart policy then applies; a group restart waits for it. If `HoldLimit` elapses first, `EventHoldExpired` is emitted and the supervisor fails with `*AbandonedError`, which parents propagate without restarting. | anything that owns hardware, a socket, a file or a lock |
| `Replace` | A new incarnation starts while the old goroutine still runs; the old exit is dropped as a late reap. | stateless, idempotent children |

During shutdown nothing is held or replaced, so `Run` returns within the largest grace after
cancellation and the goroutine stays a straggler in `Stats().Live`. The default grace of a child
that is a nested supervisor covers the time its subtree needs to stop.

`HoldLimit` defaults to `HoldLimitFactor` (4) graces. When it expires, the tree fails and the root's
`Run` returns the `*AbandonedError`. That error, and `EventHoldExpired`, are what a platform uses to
stop feeding its hardware watchdog (layer 4).

The watchdog also needs to know that the loop itself is alive. `Supervisor.Ticks` counts the root
loop's iterations, and `Config.Heartbeat` makes an idle loop wake and count at least once per
heartbeat. A failed tree stops ticking at once, which is how a feeder sees `EventHoldExpired` and
`*IntensityError` without consuming the event stream. `core/watchdog` feeds the hardware only while
the count advances. `Supervisor.Stall` blocks the loop on purpose, to test exactly that.

## 6. Restart engine

Policies (`Permanent`, `Transient`, `Temporary`), strategies (`OneForOne`, `OneForAll`,
`RestForOne`; victims restart in declaration order) and the restart-intensity ring are as in Erlang.
Exceeding the intensity fails the supervisor with `*IntensityError`, which escalates up the tree.

Backoff is decorrelated jitter, validated when it is configured (`0 < Base <= Cap`):

```go
hi := min(b.Cap, prev*3)
if hi <= b.Base {
	return b.Base
}
return b.Base + r.N(hi-b.Base) // (*rand.Rand).N, Go 1.27
```

`r` is owned by the loop; `Config.Seed` makes it reproducible. `prev` goes back to zero, so the next
delay is `Base`, once an incarnation has run for `Backoff.ResetAfter` (by default the intensity
window, or a minute without intensity).

A child stopped with `Stop` leaves the restart set it may be part of; it is not restarted.

## 7. Events, stats and snapshots

- `Events() <-chan Event` is one bounded channel for the whole tree, closed when the root's `Run`
  returns. A full buffer drops the event and counts it in `Stats().EventsDropped`. With
  `Config.Logger` set the root drains the channel itself, so nothing else should receive from it.
- `Stats()` returns `Live`, `Restarts` and `EventsDropped` for the tree.
- `Snapshot()` returns a `Tree` of plain data (names, states, restart policies, start counts,
  subtrees), before, during and after `Run`. `StateAbandoned` covers both a held slot and one given
  up.

## 8. Futures

`s.Spawn[T](name, fn)` is a generic method (Go 1.27). It runs `fn` in a guarded goroutine of the
supervisor, with a context cancelled with `ErrShutdown` when the supervisor stops, and returns a
`*Future[T]` with `Wait(ctx)` and `Done()`. A child that spawns must not return before its futures
have finished.

## 9. Fault domains

In Go the fault domain of anything `recover` cannot see is the whole process, so resilience needs
four layers; `supervise` is layers 1 and 2.

| Layer | Handles | Mechanism |
|---|---|---|
| 1. Guard | panic, `runtime.Goexit`, opt-in memory faults, in guarded goroutines | `recover`, the `completed` flag, `debug.SetPanicOnFault` |
| 2. Tree | crash loops, hung children, dependent restarts | policies, intensity, abandonment and holds, escalation |
| 3. Crash capture | what nothing can contain | `debug.SetCrashOutput` into a retained record; Go 1.27 tracebacks print the `supervise.path` label of the owning child |
| 4. External restart | process or system death | the init system, or on bare metal a hardware watchdog with a reset reason and crash record |

Not containable in process: runtime fatal errors (concurrent map access, stack overflow, out of
memory, unlock of an unlocked mutex, any runtime throw), `os.Exit` and `log.Fatal` in any
dependency, a panic in a goroutine the guard did not start (including the callbacks of
`time.AfterFunc`, `context.AfterFunc` and `runtime.AddCleanup`), and crashes in foreign code.

Rules that follow for first-party code:

- `Start` returns only after every goroutine it caused has exited.
- No bare `go` statement, `time.AfterFunc` or `context.AfterFunc` outside the guard (`gostmt`).
- A library that owns background goroutines and has a `Close` runs as its own child: construct,
  block on `<-ctx.Done()`, call `Close`, all on the guarded goroutine.
- Attribution survives into library goroutines (labels are inherited at `go`); cancellation only if
  the library passes the context on; panic containment and accounting never do.

## 10. Tests

All time-dependent behaviour is tested in `testing/synctest` bubbles with `synctest.Sleep`; nothing
sleeps in real time. `testkit/leakcheck.Assert` reads the `goroutineleak` profile (default in Go
1.27, and its output carries goroutine labels) and fails on a goroutine that still has a
`supervise.path` label. It lives in `testkit` so production binaries do not link `testing`. It does
not see goroutines that are blocked on something a running goroutine still references, so a
straggler check should also compare `Stats().Live`. A Hegel test in `internal/proptest` runs random
trees through random failures and checks that a Hold slot never has two incarnations alive, that
`Stats().Live` equals the number of running incarnations, and that `Run` returns.

## 11. Not done

- `All`, `Race` and `Replicate` combinators.
- The `runtime.AddCleanup` tripwire for dropped futures.
- A min-heap of deadlines: the loop scans its children, which is fine for dozens.
- A heartbeat per nested supervisor: only the root's loop ticks, so a stalled nested loop is seen
  through its parent's guard and restart handling, not by the watchdog.
- `Backoff`, `Intensity` and the strategy are per supervisor and child, not changeable while
  running.
