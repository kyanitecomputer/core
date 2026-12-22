// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package telemetry is the central logger of the Kyanite device runtimes
// (vein, cairn): one [log/slog] pipeline that fans every record out to a set
// of sinks.
//
//   - console: readable, CR-LF terminated lines on os.Stdout, which maps to
//     the serial UART on bare-metal TamaGo targets;
//   - ring: the last [Config.RingSize] records in RAM, for the shell and the
//     management API ([RecentLogs]);
//   - journal: a [Journal] that will persist records in the store (the source
//     of the Redfish log service); only an in-memory stub exists so far;
//   - extra [Sink]s supplied by the caller (syslog, OTLP, NATS, ...).
//
// Usage:
//
//	cfg := telemetry.DefaultConfig()
//	cfg.ServiceName = "cairn"
//	logger, err := telemetry.Init(cfg)
//	slog.Info("link up", slog.String("port", "eth0"))
//	svcs = append(svcs, operator.Permanent(logger)) // drains the sinks
//
// # Blocking policy
//
// A log call never waits for a slow sink. The ring is a short critical section
// that copies the record. Every other sink has its own bounded queue; when it
// is full the record is dropped for that sink only and counted
// ([Logger.Stats]); the console then writes a one-line notice with the count
// once it catches up. The queues are drained by [Logger.Run], which the
// supervisor runs as a service. Before Run starts (early boot, no supervisor
// yet) and after it returned, the logging call drains the queues itself, so
// output keeps flowing but then does wait for the sinks, as a plain write to
// the UART would.
//
// The pipeline does not run the OpenTelemetry SDK on the device: its batch
// processor is heavy for bare metal. Exporters are sinks fed from the same
// records.
package telemetry

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"src.kyanite.computer/core/telemetry/keys"
)

// Defaults applied by [Config.Normalize].
const (
	// DefaultRingSize is the number of records the ring keeps. At ~200
	// bytes/record this is ~200 KB of RAM.
	DefaultRingSize = 1024
	// DefaultConsoleQueueBytes is the size of the console's byte queue.
	DefaultConsoleQueueBytes = 16 * 1024
	// DefaultQueueSize is the number of records a journal or extra sink may
	// have waiting.
	DefaultQueueSize = 256

	minConsoleQueueBytes = 256
)

// Level constants matching slog severity names.
const (
	LevelDebug = slog.LevelDebug
	LevelInfo  = slog.LevelInfo
	LevelWarn  = slog.LevelWarn
	LevelError = slog.LevelError
)

// Sinks selects the built-in sinks.
type Sinks uint8

const (
	// SinkConsole writes CR-LF terminated lines to [Config.Console].
	SinkConsole Sinks = 1 << iota
	// SinkRing keeps the last [Config.RingSize] records in RAM.
	SinkRing

	sinksAll = SinkConsole | SinkRing
)

// Config describes the logger. Construct a baseline with [DefaultConfig], set
// what differs and pass it to [Init] or [New]; unset fields are filled by
// [Config.Normalize].
type Config struct {
	// ServiceName is attached to every record as service.name. Empty omits it.
	ServiceName string
	// Resource are further attributes describing the emitter (device id,
	// software version, boot id), attached to every record next to
	// service.name. The console does not print them.
	Resource []slog.Attr
	// Level is the minimum severity of records. The zero value is Info. It can
	// be changed at run time with [Logger.SetLevel].
	Level slog.Level
	// Sinks selects the built-in sinks. Zero means all of them.
	Sinks Sinks
	// Console is where the console sink writes. Nil means os.Stdout.
	Console io.Writer
	// RingSize is the capacity of the ring in records. Zero means
	// [DefaultRingSize].
	RingSize int
	// ConsoleQueueBytes is the capacity of the console queue in bytes. Zero
	// means [DefaultConsoleQueueBytes].
	ConsoleQueueBytes int
	// QueueSize is the capacity of the journal and extra sink queues in
	// records. Zero means [DefaultQueueSize].
	QueueSize int
	// Journal, when non-nil, receives every record through its own queue.
	Journal Journal
	// Extra are additional sinks, each behind its own queue.
	Extra []Sink
}

// DefaultConfig returns a baseline configuration by value: Info level, the
// console and the ring.
func DefaultConfig() Config {
	return Config{
		Sinks:             sinksAll,
		RingSize:          DefaultRingSize,
		ConsoleQueueBytes: DefaultConsoleQueueBytes,
		QueueSize:         DefaultQueueSize,
	}
}

// Normalize fills unset fields from [DefaultConfig] and reports invalid ones.
func (c *Config) Normalize() error {
	if c.Sinks == 0 {
		c.Sinks = sinksAll
	}
	if c.Sinks&^sinksAll != 0 {
		return errors.New("telemetry: unknown sink selected")
	}
	if c.RingSize < 0 || c.ConsoleQueueBytes < 0 || c.QueueSize < 0 {
		return errors.New("telemetry: negative size")
	}
	if c.RingSize == 0 {
		c.RingSize = DefaultRingSize
	}
	if c.ConsoleQueueBytes == 0 {
		c.ConsoleQueueBytes = DefaultConsoleQueueBytes
	}
	if c.ConsoleQueueBytes < minConsoleQueueBytes {
		return errors.New("telemetry: console queue too small")
	}
	if c.QueueSize == 0 {
		c.QueueSize = DefaultQueueSize
	}
	if c.Console == nil {
		c.Console = os.Stdout
	}
	for _, s := range c.Extra {
		if s == nil {
			return errors.New("telemetry: nil extra sink")
		}
	}
	return nil
}

// Logger is the fan-out pipeline. Construct it with [New] or [Init]. It is
// safe for concurrent use.
type Logger struct {
	cfg      Config
	level    slog.LevelVar
	resource []slog.Attr

	console *consoleSink // nil when disabled
	ring    *ringSink    // nil when disabled
	queued  []*entrySink // journal and extra sinks

	// flushMu serialises draining: only one goroutine writes to the sinks.
	flushMu sync.Mutex
	// async is true while Run drains the queues; callers then only wake it.
	async atomic.Bool
	wake  chan struct{}
	// dirty is set by inline logging calls that found data to write.
	dirty atomic.Bool
}

// New builds a logger from cfg without installing it.
func New(cfg Config) (*Logger, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	l := &Logger{cfg: cfg, wake: make(chan struct{}, 1)}
	l.level.Set(cfg.Level)
	if cfg.ServiceName != "" {
		l.resource = append(l.resource, slog.String(keys.ServiceName, cfg.ServiceName))
	}
	l.resource = append(l.resource, cfg.Resource...)
	if cfg.Sinks&SinkConsole != 0 {
		l.console = newConsoleSink(cfg.Console, cfg.ConsoleQueueBytes)
	}
	if cfg.Sinks&SinkRing != 0 {
		l.ring = newRingSink(cfg.RingSize)
	}
	if cfg.Journal != nil {
		l.queued = append(l.queued, newEntrySink(journalSink{cfg.Journal}, cfg.QueueSize))
	}
	for _, s := range cfg.Extra {
		l.queued = append(l.queued, newEntrySink(s, cfg.QueueSize))
	}
	return l, nil
}

var def atomic.Pointer[Logger]

// Init builds a logger from cfg and installs it as the slog default and as
// the logger behind [RecentLogs]. Call it once at startup before any logging.
// Records are stamped with trace correlation (trace_id/span_id from the
// active span context, WARN+ escalated to span events) before they reach the
// sinks.
func Init(cfg Config) (*Logger, error) {
	l, err := New(cfg)
	if err != nil {
		return nil, err
	}
	def.Store(l)
	slog.SetDefault(l.Slog())
	return l, nil
}

// Default returns the logger installed by [Init], or nil.
func Default() *Logger { return def.Load() }

// Shutdown flushes the installed logger's queues. It is kept for API
// compatibility with future exporters.
func Shutdown(_ context.Context) error {
	if l := def.Load(); l != nil {
		l.Flush()
	}
	return nil
}

// Slog returns a [slog.Logger] writing to the sinks.
func (l *Logger) Slog() *slog.Logger { return slog.New(l.Handler()) }

// Handler returns the logger's [slog.Handler]. Groups are flattened:
// attributes are recorded without a group prefix.
func (l *Logger) Handler() slog.Handler {
	return traceHandler{inner: &handler{l: l}}
}

// SetLevel changes the minimum severity of records.
func (l *Logger) SetLevel(level slog.Level) { l.level.Set(level) }

// Level returns the minimum severity of records.
func (l *Logger) Level() slog.Level { return l.level.Level() }

// Name identifies the logger as a supervised service.
func (l *Logger) Name() string { return "telemetry" }

// Start runs the logger as a supervised service: it is [Logger.Run].
func (l *Logger) Start(ctx context.Context) error { return l.Run(ctx) }

// Run drains the sink queues until ctx is cancelled, then drains what is left
// and returns nil. While it runs, logging calls only enqueue and wake it, so
// they never wait for a sink. Run once, as a supervised service.
func (l *Logger) Run(ctx context.Context) error {
	l.async.Store(true)
	l.Flush()

	for {
		select {
		case <-l.wake:
			l.Flush()
		case <-ctx.Done():
			l.async.Store(false)
			l.Flush()
			return nil
		}
	}
}

// Flush writes everything queued to the sinks and returns when the queues are
// empty. It waits for the sinks; call it from shutdown and crash paths, not
// from hot paths.
func (l *Logger) Flush() {
	l.flushMu.Lock()
	defer l.flushMu.Unlock() // also when a sink panics
	l.drain()
}

// Console returns a writer for text that belongs on the console but is not a
// log record (the boot banner): it goes through the console queue, in order
// with the records, and "\n" is written as "\r\n". It is never kept in the
// ring or the journal. Returns [io.Discard] when the console sink is disabled.
func (l *Logger) Console() io.Writer {
	if l.console == nil {
		return io.Discard
	}
	return consoleWriter{l}
}

// Recent returns the last n records from the ring, oldest first. If n <= 0 or
// n exceeds the ring size, all records are returned.
func (l *Logger) Recent(n int) []Record {
	if l.ring == nil {
		return nil
	}
	return l.ring.recent(n, l.resource)
}

// SinkStats is the accounting of one sink.
type SinkStats struct {
	// Name is the sink name.
	Name string
	// Written counts records handed to the sink.
	Written uint64
	// Dropped counts records discarded because the sink's queue was full.
	Dropped uint64
	// Errors counts failed writes. The record is not retried.
	Errors uint64
	// Queued is the number of records (console: bytes) waiting.
	Queued int
}

// Stats reports every enabled sink.
func (l *Logger) Stats() []SinkStats {
	var out []SinkStats
	if l.console != nil {
		out = append(out, l.console.stats())
	}
	if l.ring != nil {
		out = append(out, l.ring.stats())
	}
	for _, s := range l.queued {
		out = append(out, s.stats())
	}
	return out
}

// RecentLogs returns the last n records of the installed logger (oldest
// first), or nil before [Init]. If n <= 0 or n exceeds the ring size, all
// available records are returned.
func RecentLogs(n int) []Record {
	if l := def.Load(); l != nil {
		return l.Recent(n)
	}
	return nil
}

// dispatch hands one record to every sink.
func (l *Logger) dispatch(e *Entry) {
	if l.console != nil {
		l.console.put(e)
	}
	if l.ring != nil {
		l.ring.put(e)
	}
	for _, s := range l.queued {
		s.put(e)
	}
	l.kick()
}

// kick makes sure queued data gets written: it wakes Run, or drains inline
// when Run is not active.
func (l *Logger) kick() {
	if l.async.Load() {
		select {
		case l.wake <- struct{}{}:
		default:
		}
		return
	}
	// Inline: drain unless another goroutine (or, for a sink that logs, this
	// one) already is. The dirty flag guarantees that holder looks again, so
	// the record is never stranded.
	l.dirty.Store(true)
	for l.dirty.Load() {
		if !l.tryFlush() {
			return
		}
	}
}

// tryFlush is Flush unless another goroutine is draining, which it reports as
// false.
func (l *Logger) tryFlush() bool {
	if !l.flushMu.TryLock() {
		return false
	}
	defer l.flushMu.Unlock()
	l.dirty.Store(false)
	l.drain()
	return true
}

// drain writes every queue out. The caller holds flushMu.
func (l *Logger) drain() {
	for {
		progress := false
		if l.console != nil && l.console.drain() {
			progress = true
		}
		for _, s := range l.queued {
			if s.drain() {
				progress = true
			}
		}
		if !progress {
			return
		}
	}
}

// handler is the slog.Handler behind a Logger. It holds only the attributes
// added with WithAttrs; the sinks live in the Logger.
type handler struct {
	l     *Logger
	attrs []slog.Attr
}

func (h *handler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.l.level.Level()
}

func (h *handler) Handle(_ context.Context, r slog.Record) error {
	e := Entry{Time: r.Time, Level: r.Level, Message: r.Message, Resource: h.l.resource}
	if n := len(h.attrs) + r.NumAttrs(); n > 0 {
		e.Attrs = make([]slog.Attr, 0, n)
		e.Attrs = append(e.Attrs, h.attrs...)
		r.Attrs(func(a slog.Attr) bool {
			a.Value = a.Value.Resolve()
			e.Attrs = append(e.Attrs, a)
			return true
		})
	}
	h.l.dispatch(&e)
	return nil
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	if len(as) == 0 {
		return h
	}
	na := make([]slog.Attr, 0, len(h.attrs)+len(as))
	na = append(na, h.attrs...)
	for _, a := range as {
		a.Value = a.Value.Resolve()
		na = append(na, a)
	}
	return &handler{l: h.l, attrs: na}
}

// WithGroup flattens groups: attributes are recorded without a prefix.
func (h *handler) WithGroup(string) slog.Handler { return h }

// Entry is one log record as the sinks see it. Sinks must treat it as
// read-only: the Attrs slice is shared between sinks.
type Entry struct {
	Time    time.Time
	Level   slog.Level
	Message string
	// Attrs are the attributes added with With followed by those of the call,
	// with their values resolved. Values of kind Any must not be mutated after
	// the call, as queued sinks read them later.
	Attrs []slog.Attr
	// Resource describes the emitter (service.name and [Config.Resource]). It
	// is the same for every record.
	Resource []slog.Attr
}

// Sink receives records behind its own bounded queue, from the goroutine that
// runs [Logger.Run] (or the logging call when Run is not active). Write may
// be slow, but while it runs it holds up the other queued sinks, so it should
// bound its own work. A sink may log through the same logger; its records are
// queued and written after it returns.
type Sink interface {
	// Name identifies the sink in [Logger.Stats].
	Name() string
	// Write consumes one record. A returned error is counted and the record
	// is not retried.
	Write(e Entry) error
}
