// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"src.kyanite.computer/core/telemetry/keys"
)

// syncBuffer is a goroutine-safe bytes.Buffer.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newTestLogger(t *testing.T, mod func(*Config)) (*Logger, *syncBuffer) {
	t.Helper()
	buf := new(syncBuffer)
	cfg := DefaultConfig()
	cfg.Console = buf
	if mod != nil {
		mod(&cfg)
	}
	l, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l, buf
}

func TestConfigNormalize(t *testing.T) {
	tests := []struct {
		name    string
		in      Config
		check   func(*testing.T, Config)
		wantErr bool
	}{
		{name: "zero value", check: func(t *testing.T, c Config) {
			if c.Sinks != SinkConsole|SinkRing || c.RingSize != DefaultRingSize ||
				c.ConsoleQueueBytes != DefaultConsoleQueueBytes || c.QueueSize != DefaultQueueSize || c.Console == nil {
				t.Fatalf("defaults not applied: %+v", c)
			}
		}},
		{name: "kept", in: Config{Sinks: SinkRing, RingSize: 7, QueueSize: 3, ConsoleQueueBytes: 512}, check: func(t *testing.T, c Config) {
			if c.Sinks != SinkRing || c.RingSize != 7 || c.QueueSize != 3 || c.ConsoleQueueBytes != 512 {
				t.Fatalf("values changed: %+v", c)
			}
		}},
		{name: "negative ring", in: Config{RingSize: -1}, wantErr: true},
		{name: "negative queue", in: Config{QueueSize: -1}, wantErr: true},
		{name: "tiny console queue", in: Config{ConsoleQueueBytes: 8}, wantErr: true},
		{name: "unknown sink", in: Config{Sinks: 1 << 5}, wantErr: true},
		{name: "nil extra", in: Config{Extra: []Sink{nil}}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := tt.in
			err := c.Normalize()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil {
				tt.check(t, c)
			}
		})
	}
}

func TestConsoleFormat(t *testing.T) {
	tests := []struct {
		name string
		log  func(*slog.Logger)
		want string
	}{
		{name: "plain", log: func(l *slog.Logger) { l.Info("link up") }, want: "INF link up\r\n"},
		{name: "attrs", log: func(l *slog.Logger) {
			l.Warn("careful", slog.Int("port", 3), slog.String("speed", "1000"), slog.Bool("up", true))
		}, want: "WRN careful port=3 speed=1000 up=true\r\n"},
		{name: "error level", log: func(l *slog.Logger) { l.Error("bad") }, want: "ERR bad\r\n"},
		{name: "component prefix", log: func(l *slog.Logger) {
			l.Info("ready", slog.String(keys.Component, "cfg"), slog.String("host", "bmc"))
		}, want: "INF [cfg] ready host=bmc\r\n"},
		{name: "with attrs", log: func(l *slog.Logger) { l.With("svc", "net").Info("started") }, want: "INF started svc=net\r\n"},
		{name: "with component", log: func(l *slog.Logger) {
			l.With(slog.String(keys.Component, "bmc")).Info("chassis ready", "power", "off")
		}, want: "INF [bmc] chassis ready power=off\r\n"},
		{name: "traceback left out", log: func(l *slog.Logger) {
			l.Error("crashed", slog.String(keys.ExceptionStacktrace, "goroutine 1\nmain.main()"), slog.Int("boot", 4))
		}, want: "ERR crashed boot=4\r\n"},
		{name: "control characters quoted", log: func(l *slog.Logger) {
			l.Warn("a\x1b[2Jb", "user", "x\r\n", "csi", "\x9b2J", "err", errors.New("\x1bc"), "name", "Jörg")
		}, want: `WRN "a\x1b[2Jb" user="x\r\n" csi="\x9b2J" err="\x1bc" name=Jörg` + "\r\n"},
		{name: "debug filtered", log: func(l *slog.Logger) { l.Debug("hidden") }, want: ""},
		{name: "group flattened", log: func(l *slog.Logger) { l.WithGroup("g").Info("m", "k", 1) }, want: "INF m k=1\r\n"},
		{name: "resource not printed", log: func(l *slog.Logger) { l.Info("m") }, want: "INF m\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, buf := newTestLogger(t, func(c *Config) {
				c.ServiceName = "test"
				c.Resource = []slog.Attr{slog.String("host.id", "x")}
			})
			tt.log(l.Slog())
			if got := buf.String(); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLevel(t *testing.T) {
	l, buf := newTestLogger(t, func(c *Config) { c.Level = LevelWarn })
	log := l.Slog()
	log.Info("no")
	log.Warn("yes")
	if got := buf.String(); got != "WRN yes\r\n" {
		t.Fatalf("got %q", got)
	}
	l.SetLevel(LevelDebug)
	log.Debug("now")
	if !strings.HasSuffix(buf.String(), "DBG now\r\n") {
		t.Fatalf("got %q", buf.String())
	}
	if l.Level() != LevelDebug {
		t.Fatalf("Level() = %v", l.Level())
	}
}

func TestSinkSelection(t *testing.T) {
	tests := []struct {
		name        string
		sinks       Sinks
		wantConsole bool
		wantRing    bool
	}{
		{"default", 0, true, true},
		{"console", SinkConsole, true, false},
		{"ring", SinkRing, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, buf := newTestLogger(t, func(c *Config) { c.Sinks = tt.sinks })
			l.Slog().Info("m")
			if got := buf.Len() > 0; got != tt.wantConsole {
				t.Errorf("console wrote = %v, want %v", got, tt.wantConsole)
			}
			if got := len(l.Recent(0)) > 0; got != tt.wantRing {
				t.Errorf("ring has records = %v, want %v", got, tt.wantRing)
			}
			if l.Console() == io.Discard == tt.wantConsole {
				t.Errorf("Console() discard = %v, want %v", !tt.wantConsole, tt.wantConsole)
			}
		})
	}
}

func (s *syncBuffer) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

func TestRing(t *testing.T) {
	tests := []struct {
		name  string
		size  int
		logs  int
		n     int
		first int // message index of the oldest returned record
		count int
	}{
		{name: "empty", size: 4, logs: 0, n: 0, count: 0},
		{name: "partial", size: 4, logs: 3, n: 0, first: 0, count: 3},
		{name: "exactly full", size: 4, logs: 4, n: 0, first: 0, count: 4},
		{name: "wrapped", size: 4, logs: 10, n: 0, first: 6, count: 4},
		{name: "last two", size: 4, logs: 10, n: 2, first: 8, count: 2},
		{name: "n larger than ring", size: 4, logs: 10, n: 100, first: 6, count: 4},
		{name: "size one", size: 1, logs: 3, n: 0, first: 2, count: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, _ := newTestLogger(t, func(c *Config) { c.RingSize = tt.size; c.ServiceName = "svc" })
			for i := range tt.logs {
				l.Slog().Info(fmt.Sprint("m", i), "i", i)
			}
			got := l.Recent(tt.n)
			if len(got) != tt.count {
				t.Fatalf("%d records, want %d", len(got), tt.count)
			}
			for i, r := range got {
				if want := fmt.Sprint("m", tt.first+i); r.Message != want {
					t.Fatalf("record %d = %q, want %q", i, r.Message, want)
				}
				if r.Attrs["i"] != int64(tt.first+i) || r.Attrs[keys.ServiceName] != "svc" || r.Level != "INFO" {
					t.Fatalf("record %d = %+v", i, r)
				}
			}
		})
	}
}

func TestRecordEncodesErrorsAsText(t *testing.T) {
	l, _ := newTestLogger(t, func(c *Config) { c.Resource = []slog.Attr{slog.Any("boot", errors.New("cold"))} })
	l.Slog().Info("m", "err", errors.New("disk full"), "n", 1, "nil", (*fs.PathError)(nil))
	got, err := json.Marshal(l.Recent(1)[0].Attrs)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"boot":"cold","err":"disk full","n":1,"nil":"\u003cnil\u003e"}`; string(got) != want {
		t.Errorf("attrs = %s, want %s", got, want)
	}
}

func TestInitInstallsDefault(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)
	defer def.Store(def.Load())

	cfg := DefaultConfig()
	cfg.Console = io.Discard
	cfg.ServiceName = "init-test"
	l, err := Init(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if Default() != l {
		t.Fatal("Default() is not the installed logger")
	}
	slog.Info("via default", "k", "v")
	got := RecentLogs(1)
	if len(got) != 1 || got[0].Message != "via default" || got[0].Attrs["k"] != "v" || got[0].Attrs[keys.ServiceName] != "init-test" {
		t.Fatalf("RecentLogs = %+v", got)
	}
	if err := Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(Config{RingSize: -1}); err == nil {
		t.Fatal("Init accepted an invalid config")
	}
}

func TestConsoleWriter(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"lf", "a\nb\n", "a\r\nb\r\n"},
		{"already crlf", "a\r\nb\r\n", "a\r\nb\r\n"},
		{"leading lf", "\nx", "\r\nx"},
		{"none", "x", "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, buf := newTestLogger(t, nil)
			w := l.Console()
			l.Slog().Info("before")
			if _, err := io.WriteString(w, tt.in); err != nil {
				t.Fatal(err)
			}
			l.Slog().Info("after")
			want := "INF before\r\n" + tt.want + "INF after\r\n"
			if got := buf.String(); got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
			if n := len(l.Recent(0)); n != 2 {
				t.Fatalf("ring has %d records, banner text must not be in it", n)
			}
		})
	}
}

// gatedWriter blocks every Write until its gate is closed.
type gatedWriter struct {
	gate chan struct{}
	buf  syncBuffer
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	<-g.gate
	return g.buf.Write(p)
}

func TestSlowConsoleNeverBlocksCallerAndDropsAreCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &gatedWriter{gate: make(chan struct{})}
		cfg := DefaultConfig()
		cfg.Console = w
		cfg.ConsoleQueueBytes = minConsoleQueueBytes // ~10 short lines
		l, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- l.Run(ctx) }()
		synctest.Wait()

		log := l.Slog()
		const total = 20
		for i := range total {
			log.Info("0123456789", "i", i%10) // ~24 bytes per line
		}
		// Every call returned although the writer is stuck: the drainer is
		// blocked in Write, the caller only queued or dropped.
		st := l.Stats()[0]
		if st.Dropped == 0 || st.Written+st.Dropped != total {
			t.Fatalf("stats = %+v, want some drops and written+dropped == %d", st, total)
		}

		close(w.gate)
		synctest.Wait()
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		out := w.buf.String()
		if !strings.Contains(out, fmt.Sprintf("WRN telemetry dropped console records count=%d\r\n", st.Dropped)) {
			t.Fatalf("no drop notice for %d in %q", st.Dropped, out)
		}
		if n := strings.Count(out, "INF 0123456789"); uint64(n) != st.Written {
			t.Fatalf("%d lines written, want %d", n, st.Written)
		}
		// The ring is independent of the console and kept everything.
		if n := len(l.Recent(0)); n != total {
			t.Fatalf("ring has %d records, want %d", n, total)
		}
	})
}

func TestRunDrainsAndFallsBackToInline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, buf := newTestLogger(t, nil)
		log := l.Slog()
		log.Info("early") // before Run: written inline
		if buf.String() != "INF early\r\n" {
			t.Fatalf("early = %q", buf.String())
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- l.Start(ctx) }()
		synctest.Wait()
		log.Info("running")
		synctest.Wait()
		if got := buf.String(); got != "INF early\r\nINF running\r\n" {
			t.Fatalf("running = %q", got)
		}

		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		log.Info("late")
		if got := buf.String(); !strings.HasSuffix(got, "INF late\r\n") {
			t.Fatalf("late = %q", got)
		}
		if l.Name() != "telemetry" {
			t.Fatalf("Name = %q", l.Name())
		}
	})
}

type funcSink struct {
	name string
	fn   func(Entry) error
}

func (s funcSink) Name() string        { return s.name }
func (s funcSink) Write(e Entry) error { return s.fn(e) }
func (s funcSink) String() string      { return s.name }
func (errJournal) Append(Entry) error  { return errors.New("flash busy") }
func (errJournal) String() string      { return "errJournal" }

type errJournal struct{}

func TestQueuedSinks(t *testing.T) {
	var mu sync.Mutex
	var got []string
	extra := funcSink{name: "extra", fn: func(e Entry) error {
		mu.Lock()
		got = append(got, e.Message)
		mu.Unlock()
		if e.Message == "fail" {
			return errors.New("sink failed")
		}
		return nil
	}}
	mj := NewMemoryJournal(2)
	l, _ := newTestLogger(t, func(c *Config) {
		c.Journal = mj
		c.Extra = []Sink{extra}
		c.ServiceName = "svc"
	})
	log := l.Slog()
	for _, m := range []string{"a", "fail", "b"} {
		log.Info(m, "k", m)
	}

	if want := []string{"a", "fail", "b"}; !equal(got, want) {
		t.Fatalf("extra got %v, want %v", got, want)
	}
	// The journal keeps the last two, with resource and attributes.
	es := mj.Entries()
	if len(es) != 2 || es[0].Message != "fail" || es[1].Message != "b" {
		t.Fatalf("journal = %+v", es)
	}
	if es[1].Attrs[0].Key != "k" || es[1].Resource[0].Value.String() != "svc" || es[1].Level != LevelInfo {
		t.Fatalf("journal entry = %+v", es[1])
	}

	stats := map[string]SinkStats{}
	for _, s := range l.Stats() {
		stats[s.Name] = s
	}
	if s := stats["extra"]; s.Written != 2 || s.Errors != 1 || s.Dropped != 0 {
		t.Errorf("extra stats = %+v", s)
	}
	if s := stats["journal"]; s.Written != 3 || s.Errors != 0 {
		t.Errorf("journal stats = %+v", s)
	}
	for _, name := range []string{"console", "ring"} {
		if stats[name].Written != 3 {
			t.Errorf("%s written = %d, want 3", name, stats[name].Written)
		}
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestJournalErrorsAreCounted(t *testing.T) {
	l, _ := newTestLogger(t, func(c *Config) { c.Journal = errJournal{} })
	l.Slog().Info("x")
	for _, s := range l.Stats() {
		if s.Name == "journal" && (s.Errors != 1 || s.Written != 0) {
			t.Fatalf("journal stats = %+v", s)
		}
	}
}

func TestQueuedSinkDropsWhenFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		var n int
		slow := funcSink{name: "slow", fn: func(Entry) error { <-gate; n++; return nil }}
		l, _ := newTestLogger(t, func(c *Config) { c.Extra = []Sink{slow}; c.QueueSize = 2 })
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- l.Run(ctx) }()
		synctest.Wait()

		log := l.Slog()
		log.Info("1") // taken by the drainer, which then blocks in Write
		synctest.Wait()
		for range 5 { // 2 fit in the queue, 3 are dropped
			log.Info("x")
		}
		var st SinkStats
		for _, s := range l.Stats() {
			if s.Name == "slow" {
				st = s
			}
		}
		if st.Dropped != 3 || st.Queued != 2 {
			t.Fatalf("stats = %+v, want 3 dropped and 2 queued", st)
		}
		close(gate)
		synctest.Wait()
		cancel()
		<-done
		if n != 3 {
			t.Fatalf("slow sink wrote %d records, want 3", n)
		}
	})
}

func TestSinkMayLog(t *testing.T) {
	buf := new(syncBuffer)
	var l *Logger
	chatty := funcSink{name: "chatty", fn: func(e Entry) error {
		if e.Message == "trigger" {
			l.Slog().Info("from sink")
		}
		return nil
	}}
	cfg := DefaultConfig()
	cfg.Console = buf
	cfg.Extra = []Sink{chatty}
	var err error
	if l, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	l.Slog().Info("trigger") // must not deadlock
	if got := buf.String(); got != "INF trigger\r\nINF from sink\r\n" {
		t.Fatalf("got %q", got)
	}
}

func TestLoggerSurvivesASinkPanic(t *testing.T) {
	recovered := func(f func()) (v any) {
		defer func() { v = recover() }()
		f()
		return nil
	}
	tests := []struct {
		name string
		run  func(context.Context, *Logger)
	}{
		{"in Run", func(ctx context.Context, l *Logger) {
			l.async.Store(true) // the record waits for Run
			l.Slog().Info("bad")
			_ = l.Run(ctx)
		}},
		{"in a logging call", func(_ context.Context, l *Logger) { l.Slog().Info("bad") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			l, _ := newTestLogger(t, func(c *Config) {
				c.Extra = []Sink{funcSink{name: "flaky", fn: func(e Entry) error {
					if e.Message == "bad" {
						panic("flaky")
					}
					got = append(got, e.Message)
					return nil
				}}}
			})
			if v := recovered(func() { tt.run(t.Context(), l) }); v != "flaky" {
				t.Fatalf("recovered %v, want the panic of the sink", v)
			}
			if !l.flushMu.TryLock() {
				t.Fatal("the panic left the queues locked")
			}
			l.flushMu.Unlock()
			l.Slog().Info("good")
			l.Flush()
			if len(got) != 1 || got[0] != "good" {
				t.Errorf("sink got %q after the panic, want good", got)
			}
		})
	}
}

func TestConcurrentLogging(t *testing.T) {
	l, buf := newTestLogger(t, func(c *Config) { c.ConsoleQueueBytes = 1 << 20 })
	log := l.Slog()
	const workers, each = 8, 100
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range each {
				log.Info("m", "w", w, "i", i)
			}
		})
	}
	wg.Wait()
	l.Flush()
	if n := strings.Count(buf.String(), "\r\n"); n != workers*each {
		t.Fatalf("%d lines, want %d", n, workers*each)
	}
}

func TestLogAllocations(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Console = io.Discard
	l, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	log := l.Slog()
	got := testing.AllocsPerRun(100, func() {
		log.Info("link up", "port", 3, "speed", "1000")
	})
	// One for the shared attribute slice; slog's own record is stack-held.
	if got > 2 {
		t.Fatalf("%v allocations per record, want <= 2", got)
	}
}
