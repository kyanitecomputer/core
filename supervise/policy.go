// SPDX-License-Identifier: Apache-2.0 OR MIT

package supervise

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"time"
)

// Restart is a child's restart policy.
type Restart uint8

const (
	// Permanent restarts the child whenever it stops, for any reason. Use it
	// for long-running loops that must always be present.
	Permanent Restart = iota
	// Transient restarts the child only when it stops with an error, panic, or
	// Goexit; a clean (nil) return is treated as successful completion.
	Transient
	// Temporary never restarts the child; it runs at most once.
	Temporary
)

// String returns the policy name.
func (r Restart) String() string {
	switch r {
	case Permanent:
		return "permanent"
	case Transient:
		return "transient"
	case Temporary:
		return "temporary"
	default:
		return "unknown"
	}
}

// Strategy governs which children a supervisor restarts when one fails.
type Strategy uint8

const (
	// OneForOne restarts only the failed child.
	OneForOne Strategy = iota
	// OneForAll restarts every child when any one fails.
	OneForAll
	// RestForOne restarts the failed child and every child declared after it.
	RestForOne
)

// String returns the strategy name.
func (s Strategy) String() string {
	switch s {
	case OneForOne:
		return "one_for_one"
	case OneForAll:
		return "one_for_all"
	case RestForOne:
		return "rest_for_one"
	default:
		return "unknown"
	}
}

// Backoff configures the delay between restarts using decorrelated jitter,
// which spreads restarts to avoid thundering herds without shared state. A
// Backoff is either the zero value (inherit the default) or satisfies
// 0 < Base <= Cap.
type Backoff struct {
	// Base is the minimum (and initial) delay.
	Base time.Duration
	// Cap bounds the delay.
	Cap time.Duration
}

// DefaultBackoff is the restart backoff used when none is configured.
var DefaultBackoff = Backoff{
	Base: 100 * time.Millisecond,
	Cap:  30 * time.Second,
}

// maxBackoff is the largest Cap that cannot overflow when next triples it.
const maxBackoff = time.Duration(math.MaxInt64 / 3)

// validate reports whether b satisfies 0 < Base <= Cap <= maxBackoff.
func (b Backoff) validate() error {
	switch {
	case b.Base <= 0:
		return fmt.Errorf("backoff base %s must be positive", b.Base)
	case b.Cap < b.Base:
		return fmt.Errorf("backoff cap %s is below base %s", b.Cap, b.Base)
	case b.Cap > maxBackoff:
		return fmt.Errorf("backoff cap %s is too large", b.Cap)
	}
	return nil
}

// next computes the next decorrelated-jitter delay given the previous one.
// The recurrence is next = min(cap, rand[base, prev*3]). math/rand/v2 top-level
// functions are concurrency-safe and require no seeding.
func (b Backoff) next(prev time.Duration) time.Duration {
	if prev < b.Base {
		prev = b.Base
	}
	span := int64(prev)*3 - int64(b.Base)
	if span <= 0 {
		return b.Base
	}
	d := min(time.Duration(rand.N(span))+b.Base, b.Cap)
	return d
}

// Intensity bounds how often a child may restart before the supervisor gives
// up and fails (escalating in a tree). A zero MaxRestarts disables the limit —
// the child restarts indefinitely, paced only by Backoff. This is the default
// for the device runtimes, whose permanent services must survive transient
// faults forever.
type Intensity struct {
	// MaxRestarts is the number of restarts tolerated within Window. Zero
	// disables the limit.
	MaxRestarts int
	// Window is the sliding time window over which restarts are counted.
	Window time.Duration
}

// validate reports whether i is either disabled or a complete limit.
func (i Intensity) validate() error {
	switch {
	case i.MaxRestarts < 0 || i.Window < 0:
		return errors.New("negative intensity")
	case i.MaxRestarts > 0 && i.Window == 0:
		return errors.New("intensity needs a window")
	}
	return nil
}

// enabled reports whether the intensity limit is active.
func (i Intensity) enabled() bool { return i.MaxRestarts > 0 && i.Window > 0 }
