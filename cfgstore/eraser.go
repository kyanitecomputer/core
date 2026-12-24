// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package cfgstore

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// EraseDeleted erases from the flash what the volume of the store no longer
// holds, in all namespaces: a removed or replaced value otherwise stays
// readable until the journal has compacted twice. It erases the whole journal,
// which takes seconds on NOR flash; access to the volume meanwhile waits for a
// few erase blocks, seldom for a whole journal region. After an error
// or a loss of power old values may be left. An [Eraser] calls it at a good
// time, and again until it succeeded.
func (st *Store) EraseDeleted() error { return st.s.EraseDeleted() }

// Defaults of EraserConfig.
const (
	DefaultEraseDelay    = 10 * time.Second
	DefaultEraseInterval = 10 * time.Minute
)

// EraserConfig configures an Eraser.
type EraserConfig struct {
	// Delay is how long the erase waits after a change, for the request that
	// made it to be answered and for other changes: DefaultEraseDelay.
	Delay time.Duration
	// Interval is the least time between two erases, also after one that
	// failed: DefaultEraseInterval. It bounds the wear of the flash by whoever
	// may change a secret as often as he likes, while Run runs: a new Run does
	// not know when the last one erased.
	Interval time.Duration
}

// DefaultEraserConfig returns the defaults.
func DefaultEraserConfig() EraserConfig {
	return EraserConfig{Delay: DefaultEraseDelay, Interval: DefaultEraseInterval}
}

// Normalize fills the unset fields with their defaults and reports whether
// the configuration is usable.
func (c *EraserConfig) Normalize() error {
	c.Delay = cmp.Or(c.Delay, DefaultEraseDelay)
	c.Interval = cmp.Or(c.Interval, DefaultEraseInterval)
	if c.Delay < 0 || c.Interval < 0 {
		return errors.New("cfgstore: negative time in EraserConfig")
	}
	return nil
}

// The marker that an erase is due is in a namespace of its own, so that it
// does not show up among the keys of others.
const (
	eraserNamespace = "eraser"
	eraserKey       = "due"
)

// Eraser erases removed secrets from the flash in the background. Whoever
// removes or replaces one brackets that with Begin. An erase that did not
// happen, as the power failed or the flash did, is made up for at the next
// start of Run: Begin leaves a marker on the volume until it is done. An
// Eraser is safe for concurrent use; a volume should have one.
type Eraser struct {
	cfg  EraserConfig
	mark *Store
	wake chan struct{}

	mu sync.Mutex
	// due is set while there may be something to erase, and marked while the
	// volume says so. busy counts the changes between Begin and its end, and
	// changes all of them.
	due, marked   bool
	busy, changes int
}

// NewEraser returns the Eraser of the volume of st.
func NewEraser(st *Store, cfg EraserConfig) (*Eraser, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	mark, err := st.Namespace(eraserNamespace)
	if err != nil {
		return nil, fmt.Errorf("cfgstore: eraser: %w", err)
	}
	e := &Eraser{cfg: cfg, mark: mark, wake: make(chan struct{}, 1)}
	switch _, err := mark.Get(eraserKey); {
	case err == nil:
		e.due, e.marked = true, true
		e.signal()
	case !errors.Is(err, ErrNotFound):
		return nil, fmt.Errorf("cfgstore: eraser: %w", err)
	}
	return e, nil
}

// Begin says that a secret is about to be removed from the volume, and end
// that it was, or that it was not after all. The erase comes after end. If the
// marker cannot be written, which the log says, the erase still comes, unless
// the device restarts before.
func (e *Eraser) Begin() (end func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.marked {
		if err := e.mark.Set(eraserKey, []byte{1}); err != nil {
			slog.Warn("cfgstore: a restart would forget to erase removed secrets", "err", err)
		} else {
			e.marked = true
		}
	}
	e.due = true
	e.busy++
	e.changes++
	return sync.OnceFunc(func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.busy--; e.busy == 0 {
			e.signal()
		}
	})
}

func (e *Eraser) signal() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Run erases when it is due, until ctx ends.
func (e *Eraser) Run(ctx context.Context) error {
	e.signal() // a Run that panicked or was stopped may have used up the wake
	var next time.Time
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-e.wake:
		}
		if !e.ready() {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(max(e.cfg.Delay, time.Until(next))):
		}
		erased, err := e.erase()
		if err != nil {
			slog.Error("cfgstore: removed secrets are still on the flash, trying again", "in", e.cfg.Interval, "err", err)
			e.signal()
		}
		if erased {
			next = time.Now().Add(e.cfg.Interval)
		}
	}
}

// ready reports whether there is something to erase and no change is under
// way; the end of one wakes Run.
func (e *Eraser) ready() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.due && e.busy == 0
}

// erase erases unless a change is under way, and reports whether the flash
// was asked to, also if that failed.
func (e *Eraser) erase() (erased bool, err error) {
	e.mu.Lock()
	changes, ok := e.changes, e.due && e.busy == 0
	e.mu.Unlock()
	if !ok {
		return false, nil
	}
	start := time.Now()
	if err := e.mark.EraseDeleted(); err != nil {
		return true, err
	}
	slog.Info("cfgstore: removed secrets erased from the flash", "took", time.Since(start).Round(time.Millisecond))

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.changes != changes {
		return true, nil // one began meanwhile, and its end wakes Run
	}
	if e.marked {
		if err := e.mark.Delete(eraserKey); err != nil {
			return true, err
		}
	}
	e.due, e.marked = false, false
	return true, nil
}
