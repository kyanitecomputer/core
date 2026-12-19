// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// DefaultEventBuffer is the lifecycle-event buffer used when
// [Config.EventBuffer] is zero.
const DefaultEventBuffer = 64

// DefaultShutdown is the grace period between cancelling a child and declaring
// it abandoned, used when neither the Spec nor [Config.DefaultShutdown] sets one.
const DefaultShutdown = 5 * time.Second

// ErrInvalidConfig is wrapped by the errors [Config.Normalize] and [New] return.
var ErrInvalidConfig = errors.New("supervise: invalid config")

// ErrInvalidSpec is wrapped by the errors [Supervisor.Add] returns for a Spec
// that cannot be supervised.
var ErrInvalidSpec = errors.New("supervise: invalid spec")

// ErrDuplicateChild is wrapped by the error [Supervisor.Add] returns for a Spec
// whose name another child of the supervisor already has.
var ErrDuplicateChild = errors.New("supervise: duplicate child name")

// ErrUnknownChild is wrapped by the error [Supervisor.Stop] returns for a name
// that no child of the supervisor has.
var ErrUnknownChild = errors.New("supervise: unknown child")

// Config describes a [Supervisor]. Start from [DefaultConfig], change what the
// platform needs and pass it to [New], which calls [Config.Normalize].
type Config struct {
	// Strategy is the restart strategy. The zero value is [OneForOne].
	Strategy Strategy
	// Intensity bounds restarts: per child under OneForOne, per supervisor
	// under OneForAll and RestForOne, where a group restart counts once. The
	// zero value disables the limit.
	Intensity Intensity
	// DefaultShutdown is the shutdown grace of a child whose Spec leaves
	// Shutdown zero. Zero means [DefaultShutdown].
	DefaultShutdown time.Duration
	// DefaultBackoff is the restart backoff of a child whose Spec leaves
	// Backoff zero. The zero value means [DefaultBackoff].
	DefaultBackoff Backoff
	// EventBuffer is the capacity of the [Supervisor.Events] stream. Zero means
	// [DefaultEventBuffer].
	EventBuffer int
	// Heartbeat is how long the root loop may sit idle before it records a
	// beat anyway, so that [Supervisor.Ticks] advances for as long as the loop
	// runs. Zero disables the timer; Ticks then only counts loop iterations.
	// Only the root supervisor's value is used.
	Heartbeat time.Duration
	// Logger receives every lifecycle event. Nil disables logging.
	Logger *slog.Logger
	// Seed seeds the backoff jitter. Zero picks a random seed; tests set it to
	// make restarts reproducible.
	Seed uint64
}

// DefaultConfig returns the baseline configuration. Its Logger is
// slog.Default() as set at the time of the call.
func DefaultConfig() Config {
	return Config{
		Strategy:        OneForOne,
		DefaultShutdown: DefaultShutdown,
		DefaultBackoff:  DefaultBackoff,
		EventBuffer:     DefaultEventBuffer,
		Logger:          slog.Default(),
	}
}

// Normalize fills zero fields from [DefaultConfig] and reports the first
// invalid value as an error wrapping [ErrInvalidConfig].
func (c *Config) Normalize() error {
	if c.DefaultShutdown == 0 {
		c.DefaultShutdown = DefaultShutdown
	}
	if c.DefaultBackoff == (Backoff{}) {
		c.DefaultBackoff = DefaultBackoff
	}
	if c.EventBuffer == 0 {
		c.EventBuffer = DefaultEventBuffer
	}
	switch {
	case c.Strategy > RestForOne:
		return fmt.Errorf("%w: unknown strategy %d", ErrInvalidConfig, c.Strategy)
	case c.DefaultShutdown < 0:
		return fmt.Errorf("%w: negative default shutdown %s", ErrInvalidConfig, c.DefaultShutdown)
	case c.EventBuffer < 0:
		return fmt.Errorf("%w: negative event buffer %d", ErrInvalidConfig, c.EventBuffer)
	case c.Heartbeat < 0:
		return fmt.Errorf("%w: negative heartbeat %s", ErrInvalidConfig, c.Heartbeat)
	}
	if err := c.Intensity.validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if err := c.DefaultBackoff.validate(); err != nil {
		return fmt.Errorf("%w: default %w", ErrInvalidConfig, err)
	}
	return nil
}

// validate checks the fields of a Spec that Add can verify without a Config.
func (s *Spec) validate() error {
	switch {
	case s.Name == "":
		return fmt.Errorf("%w: empty name", ErrInvalidSpec)
	case s.Start == nil:
		return fmt.Errorf("%w: %q has no Start", ErrInvalidSpec, s.Name)
	case s.Restart > Temporary:
		return fmt.Errorf("%w: %q has unknown restart policy %d", ErrInvalidSpec, s.Name, s.Restart)
	case s.OnAbandon > Replace:
		return fmt.Errorf("%w: %q has unknown abandon policy %d", ErrInvalidSpec, s.Name, s.OnAbandon)
	case s.Shutdown < 0:
		return fmt.Errorf("%w: %q has negative shutdown %s", ErrInvalidSpec, s.Name, s.Shutdown)
	case s.HoldLimit < 0:
		return fmt.Errorf("%w: %q has negative hold limit %s", ErrInvalidSpec, s.Name, s.HoldLimit)
	}
	if s.Backoff != (Backoff{}) {
		if err := s.Backoff.validate(); err != nil {
			return fmt.Errorf("%w: %q: %w", ErrInvalidSpec, s.Name, err)
		}
	}
	return nil
}
