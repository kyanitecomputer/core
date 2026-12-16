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
	// ResetAfter is how long an incarnation must run before the next restart
	// starts again from Base. Zero means the intensity window, or
	// [DefaultResetAfter] when intensity is not limited.
	ResetAfter time.Duration
}

// DefaultBackoff is the restart backoff used when none is configured.
var DefaultBackoff = Backoff{
	Base: 100 * time.Millisecond,
	Cap:  30 * time.Second,
}

// DefaultResetAfter is the stable run time that resets a backoff when neither
// the Backoff nor an intensity window says otherwise.
const DefaultResetAfter = time.Minute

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
	case b.ResetAfter < 0:
		return fmt.Errorf("negative backoff reset %s", b.ResetAfter)
	}
	return nil
}

// next returns the delay that follows prev, drawn uniformly from
// [Base, min(Cap, 3*prev)). A prev of zero, the state after a reset, yields
// Base. The caller owns r, which is not safe for concurrent use.
func (b Backoff) next(prev time.Duration, r *rand.Rand) time.Duration {
	hi := min(b.Cap, prev*3)
	if hi <= b.Base {
		return b.Base
	}
	return b.Base + r.N(hi-b.Base)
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
