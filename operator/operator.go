// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package operator assembles and runs a Kyanite device microkernel: a
// declarative set of services supervised together with panic/Goexit containment
// and per-service restart policies.
//
// It is the single entry point shared by the device runtimes (vein, cairn).
// Each hardware platform's main builds a [Config] describing the services it
// needs and calls [New] then Run; the operator translates that set into a
// [supervise.Supervisor] tree. This keeps platform mains declarative — a
// caller-owned list of services plus a few knobs — instead of registering
// goroutines one by one.
//
// The configuration model is a plain struct with a [DefaultConfig] baseline,
// not functional options, keeping memory ownership explicit and avoiding the
// closure/slice allocations variadic options imply on constrained targets. The
// Services slice is owned by the caller; the operator never grows it. The
// supervisor is configured through [Config.Supervise], a [supervise.Config].
//
//	svcs := []operator.Service{
//		operator.PermanentFunc("net-tx", netLoop),
//		operator.Permanent(lldp),
//	}
//	cfg := operator.DefaultConfig()
//	cfg.Name = "vein"
//	cfg.MemoryLimit = 192 * 1024 * 1024
//	cfg.Services = svcs
//	op, err := operator.New(cfg)
//	if err != nil {
//		panic(err)
//	}
//	err = op.Run(context.Background())
package operator

import (
	"context"
	"fmt"
	"runtime/debug"
	"time"

	"src.kyanite.computer/core/service"
	"src.kyanite.computer/core/supervise"
)

// DefaultName is the operator name used when [Config.Name] is left empty.
const DefaultName = "operator"

// Operator is itself a service, so it can be nested or tested uniformly.
var _ service.Service = (*Operator)(nil)

// Service pairs a supervised unit of work with its supervision settings for
// declarative registration with an [Operator].
type Service struct {
	// Service is the unit of work to supervise.
	Service service.Service
	// Restart controls whether and when the service is restarted.
	Restart supervise.Restart
	// Shutdown is the grace the service gets to stop before it is abandoned.
	// Zero uses the supervisor default.
	Shutdown time.Duration
	// OnAbandon says what happens to a service that ignores cancellation. The
	// zero value, [supervise.Hold], keeps its slot until it exits; use
	// [supervise.Replace] only for stateless services.
	OnAbandon supervise.AbandonPolicy
	// PanicOnFault turns memory faults in the service (bad MMIO pointers) into
	// panics the supervisor contains.
	PanicOnFault bool
}

// Permanent wraps svc so it is always restarted when it stops (the policy for
// long-running loops that must always be present).
func Permanent(svc service.Service) Service {
	return Service{Service: svc, Restart: supervise.Permanent}
}

// Transient wraps svc so it is restarted only if it stops with an error.
func Transient(svc service.Service) Service {
	return Service{Service: svc, Restart: supervise.Transient}
}

// Temporary wraps svc so it runs at most once (never restarted).
func Temporary(svc service.Service) Service {
	return Service{Service: svc, Restart: supervise.Temporary}
}

// PermanentFunc wraps a ctx-aware function as a Permanent service.
func PermanentFunc(name string, fn func(ctx context.Context) error) Service {
	return Permanent(service.New(name, fn))
}

// PermanentChan wraps a blocking done-channel loop (fn returns when the channel
// is closed) as a Permanent service. Convenient for protocol agents whose loop
// takes a <-chan struct{}.
func PermanentChan(name string, fn func(done <-chan struct{})) Service {
	return Permanent(service.NewChan(name, fn))
}

// Config describes the microkernel a platform wants to run. Construct a
// baseline with [DefaultConfig], set the fields the platform needs, and pass it
// to [New]. Unset fields are filled from the defaults by New.
type Config struct {
	// Name identifies the operator in logs and as its service name. Empty means
	// [DefaultName].
	Name string
	// MemoryLimit is a soft heap limit (bytes) applied via
	// runtime/debug.SetMemoryLimit before services start. A value <= 0 leaves
	// the runtime default in place.
	MemoryLimit int64
	// Supervise configures the supervisor: strategy, restart intensity,
	// default shutdown grace and backoff, event buffer and logger. Start from
	// [DefaultConfig], whose logger is slog.Default() at the time of the call,
	// so initialise telemetry first.
	Supervise supervise.Config
	// Services is the caller-owned set of services to supervise. The operator
	// reads this slice but never appends to it.
	Services []Service
}

// Default restart intensity: with the default backoff a hard crash loop uses
// up the budget within about 12 s, while a service that fails a few times an
// hour never does.
const (
	DefaultMaxRestarts = 5
	DefaultWindow      = time.Minute
)

// DefaultConfig returns a baseline configuration by value. A service that
// restarts more than [DefaultMaxRestarts] times within [DefaultWindow] fails
// the operator, so that the platform can reset instead of limping on.
func DefaultConfig() Config {
	sc := supervise.DefaultConfig()
	sc.Intensity = supervise.Intensity{MaxRestarts: DefaultMaxRestarts, Window: DefaultWindow}
	return Config{
		Name:      DefaultName,
		Supervise: sc,
	}
}

func (c *Config) normalize() {
	if c.Name == "" {
		c.Name = DefaultName
	}
}

// Operator supervises a fixed, declarative set of services. Construct one with
// [New].
type Operator struct {
	cfg Config
	sup *supervise.Supervisor
}

// New returns an Operator configured by cfg. An empty Name becomes
// [DefaultName] and zero fields of [Config.Supervise] take the supervise
// defaults. It fails if the supervisor configuration or a service is invalid,
// or if two services have the same name ([supervise.ErrDuplicateChild]).
//
// The supervision tree is assembled here, so [Operator.Tree] can describe the
// services before Run starts them.
func New(cfg Config) (*Operator, error) {
	cfg.normalize()
	sup, err := supervise.New(cfg.Name, cfg.Supervise)
	if err != nil {
		return nil, fmt.Errorf("operator %s: %w", cfg.Name, err)
	}
	for _, s := range cfg.Services {
		if s.Service == nil {
			continue
		}
		err := sup.Add(supervise.Spec{
			Name:         s.Service.Name(),
			Start:        s.Service.Start,
			Restart:      s.Restart,
			Shutdown:     s.Shutdown,
			OnAbandon:    s.OnAbandon,
			PanicOnFault: s.PanicOnFault,
		})
		if err != nil {
			return nil, fmt.Errorf("operator %s: %w", cfg.Name, err)
		}
	}
	return &Operator{cfg: cfg, sup: sup}, nil
}

// Name returns the operator's configured name.
func (o *Operator) Name() string { return o.cfg.Name }

// Run applies the optional memory limit and runs the supervisor holding every
// configured service until ctx is cancelled. An Operator runs once. A panic,
// Goexit, or error in one service never propagates to the others: the
// supervisor contains and restarts it per its policy. Run returns the
// supervisor's result: ctx.Err() on graceful shutdown, or the error that
// failed the tree, for example a [*supervise.AbandonedError] for a service
// that could not be stopped, which a platform treats as a reason to reset.
func (o *Operator) Run(ctx context.Context) error {
	if o.cfg.MemoryLimit > 0 {
		debug.SetMemoryLimit(o.cfg.MemoryLimit)
	}

	return o.sup.Run(ctx)
}

// Tree describes the supervised services as data: their names, restart
// policies and current states. Before Run every service is idle; while it
// runs the states are the supervisor's own; after it returned they are final.
// Safe to call from any goroutine.
func (o *Operator) Tree() supervise.Tree { return o.sup.Snapshot() }

// Stats returns the supervisor's counters. It is safe to call from any
// goroutine.
func (o *Operator) Stats() supervise.Stats { return o.sup.Stats() }

// Ticks returns the supervisor's root loop count, which advances while the loop
// is alive; see [supervise.Supervisor.Ticks]. A watchdog feeder takes it as its
// pulse. It is safe to call from any goroutine.
func (o *Operator) Ticks() uint64 { return o.sup.Ticks() }

// Stall blocks the supervisor loop for d, or until ctx is done, to inject the
// fault a watchdog should catch; see [supervise.Supervisor.Stall].
func (o *Operator) Stall(ctx context.Context, d time.Duration) error { return o.sup.Stall(ctx, d) }

// Start satisfies [service.Service] so an Operator can be nested as a child of
// another supervisor. It is equivalent to [Operator.Run].
func (o *Operator) Start(ctx context.Context) error { return o.Run(ctx) }
