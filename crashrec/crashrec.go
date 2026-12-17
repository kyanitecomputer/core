// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package crashrec keeps what a system printed while it died in RAM that
// survives a warm reset, and reports it after the next boot.
//
// Some failures cannot be contained in the process: a runtime fatal error, an
// exit from a dependency, a hang that ends in a watchdog reset. The best that
// can be done is to record them, and the only place to do that is memory the
// reset leaves alone. The platform reserves such a region and hands it to
// [Open] on every boot. Open reads what the previous boot left there, clears
// it, and returns a [Store] whose [Writer] takes the crash output of this
// boot: whatever receives the runtime's output while it crashes, for example
// the target of runtime/debug.SetCrashOutput or a tee on the runtime's own
// console writer. [Previous.Report] then writes the previous boot's record and
// the reason for the reset to the central logger, which hands the traceback to
// the journal and the OTLP export.
//
// The region holds a control block, which counts boots and carries the
// intention of a deliberate restart, and one record. Everything is protected by
// CRC-32C: a record torn by a reset or damaged by a memory that was not
// retained is reported as such and never as a crash. The format is documented
// in format.go. The region must be at least [MinSize] bytes, and should not be
// cached unless the platform cleans it before it resets, because the record has
// to be in memory by then.
package crashrec

import (
	"errors"
	"fmt"
	"time"
)

// ErrCorrupt is wrapped by [Previous.Err] when the region holds the remains of a
// record, but not one that passes its checks.
var ErrCorrupt = errors.New("crashrec: damaged record")

// ErrTooSmall is returned by [Open] for a region below [MinSize].
var ErrTooSmall = errors.New("crashrec: region too small")

// Reason is why the system started, as far as the platform can tell.
type Reason uint8

// The reasons a system starts.
const (
	// ReasonUnknown means the platform could not tell.
	ReasonUnknown Reason = iota
	// ReasonPowerOn is a start after power was applied.
	ReasonPowerOn
	// ReasonExternal is a reset from a pin or another device.
	ReasonExternal
	// ReasonWatchdog is a reset by a watchdog timeout.
	ReasonWatchdog
	// ReasonSoftware is a deliberate restart by the software itself.
	ReasonSoftware
	// ReasonCrash is a reset by the crash handler after the runtime exited,
	// from a fatal error, an unrecovered panic or an exit of a dependency.
	ReasonCrash
)

// String returns the reason in words.
func (r Reason) String() string {
	switch r {
	case ReasonPowerOn:
		return "power-on"
	case ReasonExternal:
		return "external"
	case ReasonWatchdog:
		return "watchdog"
	case ReasonSoftware:
		return "software"
	case ReasonCrash:
		return "crash"
	default:
		return "unknown"
	}
}

// Reset describes why this boot started, as the platform decoded it from its
// reset status registers.
type Reset struct {
	// Reason is the cause. [Open] turns a watchdog reset that the previous boot
	// asked for with [Store.Restart] into [ReasonSoftware], and one that
	// followed [Store.Exited] into [ReasonCrash].
	Reason Reason
	// Source names the hardware that caused it, for example "wdt1".
	Source string
	// Raw is the status register the platform decoded.
	Raw uint32
}

// Intent is what a boot asked for before it ended the system itself.
type Intent uint8

// The intents.
const (
	// IntentNone means nothing was asked for.
	IntentNone Intent = iota
	// IntentRestart means the software restarts the system on purpose.
	IntentRestart
	// IntentExit means the runtime exited and the crash handler resets the
	// system.
	IntentExit
)

// Config configures [Open].
type Config struct {
	// Reset is why this boot started.
	Reset Reset
	// Uptime returns the time since this boot started. Nil measures from the
	// call to [Open].
	Uptime func() time.Duration
}

// Record is a crash record of the previous boot.
type Record struct {
	// Boot is the boot counter of the boot that wrote the record.
	Boot uint32
	// Reason is why that boot had started.
	Reason Reason
	// Reset is the raw reset status of that boot.
	Reset uint32
	// Uptime is how long that boot had run when the record began.
	Uptime time.Duration
	// Truncated is set when the output did not fit and its tail was dropped.
	Truncated bool
	// Text is the output, normally the panic message and the tracebacks.
	Text string
}

// Previous is what the previous boot left in the region.
type Previous struct {
	// Boot is the previous boot's counter, zero when unknown.
	Boot uint32
	// Intent is what the previous boot asked for before it ended.
	Intent Intent
	// Record is the crash record, nil if the previous boot wrote none.
	Record *Record
	// Err wraps [ErrCorrupt] when the region held a record that failed its
	// checks.
	Err error
	// Salvaged is what a damaged record claimed to contain. It is not
	// trustworthy, and meant for a human looking at what happened.
	Salvaged string
}

// Load decodes the region without changing it. A region without a record, such
// as fresh RAM after power-on, yields an empty Previous with no error.
func Load(mem []byte) (Previous, error) {
	if len(mem) < MinSize {
		return Previous{}, fmt.Errorf("%w: %d bytes, need %d", ErrTooSmall, len(mem), MinSize)
	}
	var p Previous
	if c, ok := getControl(mem); ok {
		p.Boot, p.Intent = c.boot, c.intent
	}
	if !hasMagic(mem) {
		return p, nil
	}
	h, ok := getHeader(mem)
	n := int(min(uint64(h.length), uint64(capacity(len(mem)))))
	payload := mem[recOff+hdrSize : recOff+hdrSize+n]
	switch {
	case !ok:
		p.Err = fmt.Errorf("%w: header checksum", ErrCorrupt)
	case uint64(h.length) > uint64(capacity(len(mem))):
		p.Err = fmt.Errorf("%w: length %d exceeds the region", ErrCorrupt, h.length)
	case crc(payload) != h.payload:
		p.Err = fmt.Errorf("%w: payload checksum", ErrCorrupt)
	}
	if p.Err != nil {
		p.Salvaged = string(payload)
		return p, nil
	}
	p.Record = &Record{
		Boot:      h.boot,
		Reason:    h.reason,
		Reset:     h.reset,
		Uptime:    time.Duration(h.uptime),
		Truncated: h.flags&flagTruncated != 0,
		Text:      string(payload),
	}
	return p, nil
}

// Store is the region of the running boot.
type Store struct {
	mem    []byte
	boot   uint32
	reset  Reset
	uptime func() time.Duration
	w      Writer
}

// Open reads what the previous boot left in mem, then clears the record and
// starts this boot's accounting. The caller must report the returned
// [Previous], for example with [Previous.Report]: the record is gone from the
// region once Open returned.
//
// The error is only [ErrTooSmall]; damage to the contents is [Previous.Err].
func Open(mem []byte, cfg Config) (*Store, Previous, error) {
	prev, err := Load(mem)
	if err != nil {
		return nil, Previous{}, err
	}
	boot := prev.Boot + 1
	if cfg.Reset.Reason == ReasonWatchdog {
		switch prev.Intent {
		case IntentRestart:
			cfg.Reset.Reason = ReasonSoftware
		case IntentExit:
			cfg.Reset.Reason = ReasonCrash
		}
	}
	uptime := cfg.Uptime
	if uptime == nil {
		start := time.Now()
		uptime = func() time.Duration { return time.Since(start) }
	}

	clearMagic(mem)
	putControl(mem, control{boot: boot})
	s := &Store{mem: mem, boot: boot, reset: cfg.Reset, uptime: uptime}
	s.w.s = s
	return s, prev, nil
}

// Boot returns the boot counter: the number of boots since the region was last
// found empty, this one included.
func (s *Store) Boot() uint32 { return s.boot }

// Reset returns why this boot started, as given to [Open].
func (s *Store) Reset() Reset { return s.reset }

// Restart records that the software is about to restart the system on purpose,
// so that the next boot reports a software restart instead of a failure. Call
// it just before triggering the reset.
func (s *Store) Restart() {
	putControl(s.mem, control{boot: s.boot, intent: IntentRestart})
}

// Exited records that the runtime exited and the crash handler is about to
// reset the system, so that the next boot reports a crash, with the record the
// output left, and not a hang. It does not allocate.
func (s *Store) Exited() {
	putControl(s.mem, control{boot: s.boot, intent: IntentExit})
}

// Writer returns the writer for this boot's crash output.
func (s *Store) Writer() *Writer { return &s.w }
