// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package telemetry

import (
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"src.kyanite.computer/core/telemetry/keys"
)

// Record is a JSON-serialisable log entry returned by [RecentLogs].
type Record struct {
	Time    time.Time      `json:"time"`
	Level   string         `json:"level"`
	Message string         `json:"message"`
	Attrs   map[string]any `json:"attrs,omitempty"`
}

// TimeString returns the record timestamp as an RFC 3339 string.
func (r Record) TimeString() string { return r.Time.Format(time.RFC3339) }

// LevelString returns the severity level string.
func (r Record) LevelString() string { return r.Level }

// MessageString returns the log message body.
func (r Record) MessageString() string { return r.Message }

func (e *Entry) record(resource []slog.Attr) Record {
	rec := Record{Time: e.Time, Level: e.Level.String(), Message: e.Message}
	if n := len(resource) + len(e.Attrs); n > 0 {
		rec.Attrs = make(map[string]any, n)
		for _, a := range resource {
			rec.Attrs[a.Key] = jsonValue(a.Value)
		}
		for _, a := range e.Attrs {
			rec.Attrs[a.Key] = jsonValue(a.Value)
		}
	}
	return rec
}

// jsonValue returns v for a [Record]: an error, which mostly encodes as {},
// becomes its text.
func jsonValue(v slog.Value) any {
	if _, ok := v.Any().(error); ok {
		return v.String() // not err.Error, which panics on a nil pointer
	}
	return v.Any()
}

// consoleSink formats records into a bounded byte queue that drain writes to
// the console writer. Formatting is CPU only; the caller never touches the
// writer unless it drains inline.
type consoleSink struct {
	w io.Writer

	mu   sync.Mutex
	buf  []byte
	r, n int // read offset and bytes queued

	written  atomic.Uint64
	dropped  atomic.Uint64
	errs     atomic.Uint64
	reported uint64 // dropped count already announced (drain only)
}

func newConsoleSink(w io.Writer, size int) *consoleSink {
	return &consoleSink{w: w, buf: make([]byte, size)}
}

func (s *consoleSink) put(e *Entry) {
	var tmp [256]byte
	if s.enqueue(appendLine(tmp[:0], e), false) {
		s.written.Add(1)
	}
}

// enqueue copies p into the queue, or drops all of it when it does not fit.
// With crlf, bare "\n" is stored as "\r\n".
func (s *consoleSink) enqueue(p []byte, crlf bool) bool {
	need := len(p)
	if crlf {
		for i, c := range p {
			if c == '\n' && (i == 0 || p[i-1] != '\r') {
				need++
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if need > len(s.buf)-s.n {
		s.dropped.Add(1)
		return false
	}
	w := (s.r + s.n) % len(s.buf)
	for i, c := range p {
		if crlf && c == '\n' && (i == 0 || p[i-1] != '\r') {
			s.buf[w] = '\r'
			w = (w + 1) % len(s.buf)
		}
		s.buf[w] = c
		w = (w + 1) % len(s.buf)
	}
	s.n += need
	return true
}

// drain writes the queue to the writer and reports whether it wrote anything.
func (s *consoleSink) drain() bool {
	progress := false
	for {
		s.mu.Lock()
		m := min(s.n, len(s.buf)-s.r)
		seg := s.buf[s.r : s.r+m]
		s.mu.Unlock()
		if m == 0 {
			break
		}
		// The segment stays reserved until released below, so producers only
		// write elsewhere in buf.
		if _, err := s.w.Write(seg); err != nil {
			s.errs.Add(1)
		}
		s.mu.Lock()
		s.r = (s.r + m) % len(s.buf)
		s.n -= m
		s.mu.Unlock()
		progress = true
	}
	if d := s.dropped.Load(); d > s.reported {
		var tmp [96]byte
		b := append(tmp[:0], "WRN telemetry dropped console records count="...)
		b = strconv.AppendUint(b, d-s.reported, 10)
		b = append(b, '\r', '\n')
		s.reported = d
		if _, err := s.w.Write(b); err != nil {
			s.errs.Add(1)
		}
		progress = true
	}
	return progress
}

func (s *consoleSink) stats() SinkStats {
	s.mu.Lock()
	q := s.n
	s.mu.Unlock()
	return SinkStats{Name: "console", Written: s.written.Load(), Dropped: s.dropped.Load(), Errors: s.errs.Load(), Queued: q}
}

// consoleWriter is the io.Writer returned by Logger.Console.
type consoleWriter struct{ l *Logger }

func (w consoleWriter) Write(p []byte) (int, error) {
	if !w.l.console.enqueue(p, true) {
		return 0, ErrDropped
	}
	w.l.kick()
	return len(p), nil
}

// appendLine formats e as "LVL [component] message key=value ...\r\n". The
// format is terse and allocation-light for an 80-column console. Resource
// attributes and tracebacks are not printed. A message or value with control
// characters is quoted: it may come from the network, and the terminal would
// act on them.
func appendLine(b []byte, e *Entry) []byte {
	b = append(b, levelTag(e.Level)...)
	b = append(b, ' ')
	for _, a := range e.Attrs {
		if a.Key == keys.Component {
			b = append(b, '[')
			b = appendValue(b, a.Value)
			b = append(b, ']', ' ')
			break
		}
	}
	b = appendText(b, e.Message)
	for _, a := range e.Attrs {
		if a.Key != keys.Component && a.Key != keys.ExceptionStacktrace {
			b = appendAttr(b, a)
		}
	}
	return append(b, '\r', '\n')
}

func levelTag(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return "DBG"
	case l < slog.LevelWarn:
		return "INF"
	case l < slog.LevelError:
		return "WRN"
	default:
		return "ERR"
	}
}

func appendAttr(b []byte, a slog.Attr) []byte {
	if a.Equal(slog.Attr{}) {
		return b
	}
	b = append(b, ' ')
	b = append(b, a.Key...)
	b = append(b, '=')
	return appendValue(b, a.Value)
}

func appendText(b []byte, s string) []byte {
	if !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return strconv.AppendQuote(b, s)
	}
	return append(b, s...)
}

func appendValue(b []byte, v slog.Value) []byte {
	switch v.Kind() {
	case slog.KindString:
		b = appendText(b, v.String())
	case slog.KindInt64:
		b = strconv.AppendInt(b, v.Int64(), 10)
	case slog.KindUint64:
		b = strconv.AppendUint(b, v.Uint64(), 10)
	case slog.KindBool:
		b = strconv.AppendBool(b, v.Bool())
	case slog.KindFloat64:
		b = strconv.AppendFloat(b, v.Float64(), 'g', -1, 64)
	case slog.KindDuration:
		b = append(b, v.Duration().String()...)
	default:
		b = appendText(b, v.String())
	}
	return b
}

// ringSink keeps the last len(buf) entries.
type ringSink struct {
	mu   sync.Mutex
	buf  []Entry
	head int // next write position
	used int // number of valid entries

	written atomic.Uint64
}

func newRingSink(size int) *ringSink { return &ringSink{buf: make([]Entry, size)} }

func (s *ringSink) put(e *Entry) {
	s.mu.Lock()
	s.buf[s.head] = *e
	s.head = (s.head + 1) % len(s.buf)
	if s.used < len(s.buf) {
		s.used++
	}
	s.mu.Unlock()
	s.written.Add(1)
}

func (s *ringSink) recent(n int, resource []slog.Attr) []Record {
	s.mu.Lock()
	count := s.used
	if n > 0 && n < count {
		count = n
	}
	es := make([]Entry, count)
	start := (s.head - count + len(s.buf)) % len(s.buf)
	for i := range es {
		es[i] = s.buf[(start+i)%len(s.buf)]
	}
	s.mu.Unlock()

	if count == 0 {
		return nil
	}
	out := make([]Record, count)
	for i := range es {
		out[i] = es[i].record(resource)
	}
	return out
}

func (s *ringSink) stats() SinkStats {
	s.mu.Lock()
	q := s.used
	s.mu.Unlock()
	return SinkStats{Name: "ring", Written: s.written.Load(), Queued: q}
}

// entrySink is a queued sink: a bounded FIFO of entries and the Sink they are
// delivered to.
type entrySink struct {
	sink Sink

	mu   sync.Mutex
	q    []Entry
	r, n int

	written atomic.Uint64
	dropped atomic.Uint64
	errs    atomic.Uint64
}

func newEntrySink(s Sink, size int) *entrySink { return &entrySink{sink: s, q: make([]Entry, size)} }

func (s *entrySink) put(e *Entry) {
	s.mu.Lock()
	if s.n == len(s.q) {
		s.mu.Unlock()
		s.dropped.Add(1)
		return
	}
	s.q[(s.r+s.n)%len(s.q)] = *e
	s.n++
	s.mu.Unlock()
}

func (s *entrySink) drain() bool {
	progress := false
	for {
		s.mu.Lock()
		if s.n == 0 {
			s.mu.Unlock()
			return progress
		}
		e := s.q[s.r]
		s.q[s.r] = Entry{}
		s.r = (s.r + 1) % len(s.q)
		s.n--
		s.mu.Unlock()

		if err := s.sink.Write(e); err != nil {
			s.errs.Add(1)
		} else {
			s.written.Add(1)
		}
		progress = true
	}
}

func (s *entrySink) stats() SinkStats {
	s.mu.Lock()
	q := s.n
	s.mu.Unlock()
	return SinkStats{Name: s.sink.Name(), Written: s.written.Load(), Dropped: s.dropped.Load(), Errors: s.errs.Load(), Queued: q}
}
