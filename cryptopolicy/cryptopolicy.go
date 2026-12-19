// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package cryptopolicy is the runtime downgrade control shared by the TLS
// (core/pqtls) and SSH (core/sshd) servers.
//
// A build lists the algorithms it allows in [Tiers], strongest first. The
// server starts at level 0, which enables the first tier only. An operator may
// raise the level to enable the weaker tiers one at a time, for a legacy
// client, but never past the last tier the build lists: what the build leaves
// out can not be turned on at runtime.
//
// One [Dial] serves all the lists of a protocol. A list shorter than the
// level allows simply stays at its weakest tier.
package cryptopolicy

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
)

// Level is how many tiers below the strongest a server also accepts. Level 0
// is the strongest policy and the default.
type Level int

// ErrOutsideAllowed is returned, wrapped, by [Dial.Set] for a level the build
// does not allow.
var ErrOutsideAllowed = errors.New("cryptopolicy: level outside the allowed set")

// ErrInvalidTiers is returned, wrapped, by [Tiers.Validate].
var ErrInvalidTiers = errors.New("cryptopolicy: invalid tiers")

// Tiers lists the allowed options of one kind (key exchange groups, ciphers,
// host keys), strongest tier first. Options within a tier are of equal
// strength and enabled together.
type Tiers[T comparable] [][]T

// Validate reports an empty list, an empty tier, or an option in two tiers.
func (t Tiers[T]) Validate() error {
	if len(t) == 0 {
		return fmt.Errorf("%w: no tier", ErrInvalidTiers)
	}
	var seen []T
	for i, tier := range t {
		if len(tier) == 0 {
			return fmt.Errorf("%w: tier %d is empty", ErrInvalidTiers, i)
		}
		for _, v := range tier {
			if slices.Contains(seen, v) {
				return fmt.Errorf("%w: %v is listed twice", ErrInvalidTiers, v)
			}
			seen = append(seen, v)
		}
	}
	return nil
}

// Len returns the number of tiers.
func (t Tiers[T]) Len() int { return len(t) }

// Enabled returns the options enabled at level l, strongest first. A level
// past the last tier enables all of them.
func (t Tiers[T]) Enabled(l Level) []T {
	n := min(max(int(l), 0)+1, len(t))
	var out []T
	for _, tier := range t[:n] {
		out = append(out, tier...)
	}
	return out
}

// Allowed returns every option of every tier, strongest first: what a build
// allows, whatever the level.
func (t Tiers[T]) Allowed() []T {
	return t.Enabled(Level(len(t)))
}

// Clone returns a copy that shares nothing with t.
func (t Tiers[T]) Clone() Tiers[T] {
	out := make(Tiers[T], len(t))
	for i, tier := range t {
		out[i] = slices.Clone(tier)
	}
	return out
}

// Dial holds the level of one server. The zero value is level 0 with no
// weaker level allowed; use [NewDial]. It is safe for concurrent use.
type Dial struct {
	levels int
	cur    atomic.Int32
}

// NewDial returns a dial at level 0. The tier counts are those of the lists
// the dial serves; the build allows as many levels as the longest list has
// tiers.
func NewDial(tierCounts ...int) *Dial {
	d := &Dial{levels: 1}
	for _, n := range tierCounts {
		d.levels = max(d.levels, n)
	}
	return d
}

// Levels returns the number of levels the build allows. The levels are
// 0 to Levels()-1.
func (d *Dial) Levels() int { return d.levels }

// Level returns the current level.
func (d *Dial) Level() Level { return Level(d.cur.Load()) }

// Set makes l the level for the connections that start afterwards. A level the
// build does not allow is refused and the level stays as it was.
func (d *Dial) Set(l Level) error {
	if l < 0 || int(l) >= d.levels {
		return fmt.Errorf("%w: %d, allowed 0 to %d", ErrOutsideAllowed, l, d.levels-1)
	}
	d.cur.Store(int32(l))
	return nil
}
