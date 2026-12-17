// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package crashrec_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"src.kyanite.computer/core/crashrec"
)

const size = 4096

func open(t *testing.T, mem []byte, cfg crashrec.Config) (*crashrec.Store, crashrec.Previous) {
	t.Helper()
	s, prev, err := crashrec.Open(mem, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s, prev
}

func write(t *testing.T, s *crashrec.Store, text string) {
	t.Helper()
	n, err := s.Writer().Write([]byte(text))
	if err != nil || n != len(text) {
		t.Fatalf("Write = %d, %v, want %d, nil", n, err, len(text))
	}
}

func TestRecordSurvivesTheNextOpen(t *testing.T) {
	mem := make([]byte, size)
	cfg := crashrec.Config{
		Reset:  crashrec.Reset{Reason: crashrec.ReasonPowerOn, Source: "srst", Raw: 1},
		Uptime: func() time.Duration { return 3 * time.Second },
	}
	s, prev := open(t, mem, cfg)
	if prev.Record != nil || prev.Err != nil || prev.Boot != 0 || s.Boot() != 1 {
		t.Fatalf("fresh region: prev %+v, boot %d", prev, s.Boot())
	}
	write(t, s, "fatal error: concurrent map writes\n")
	write(t, s, "goroutine 7 [running]:\n")

	_, prev = open(t, mem, crashrec.Config{Reset: crashrec.Reset{Reason: crashrec.ReasonWatchdog}})
	want := crashrec.Record{
		Boot: 1, Reason: crashrec.ReasonPowerOn, Reset: 1, Uptime: 3 * time.Second,
		Text: "fatal error: concurrent map writes\ngoroutine 7 [running]:\n",
	}
	if prev.Record == nil || *prev.Record != want {
		t.Fatalf("record = %+v, want %+v", prev.Record, want)
	}
	if prev.Boot != 1 || prev.Err != nil {
		t.Errorf("prev = %+v", prev)
	}

	s, prev = open(t, mem, crashrec.Config{})
	if prev.Record != nil || s.Boot() != 3 {
		t.Errorf("after the report: record %+v, boot %d, want none and 3", prev.Record, s.Boot())
	}
}

func TestUptimeIsTakenAtTheFirstWrite(t *testing.T) {
	mem := make([]byte, size)
	now := time.Second
	s, _ := open(t, mem, crashrec.Config{Uptime: func() time.Duration { return now }})
	write(t, s, "a")
	now = time.Minute
	write(t, s, "b")
	_, prev := open(t, mem, crashrec.Config{})
	if prev.Record == nil || prev.Record.Uptime != time.Second || prev.Record.Text != "ab" {
		t.Errorf("record = %+v", prev.Record)
	}
}

func TestOutputBeyondTheRegionIsDroppedAndFlagged(t *testing.T) {
	mem := make([]byte, crashrec.MinSize)
	s, _ := open(t, mem, crashrec.Config{})
	text := strings.Repeat("x", 100)
	write(t, s, text)
	write(t, s, text)
	w := s.Writer()
	if w.Len() != 64 || w.Dropped() != 136 {
		t.Errorf("Len %d, Dropped %d, want 64 and 136", w.Len(), w.Dropped())
	}
	_, prev := open(t, mem, crashrec.Config{})
	if prev.Record == nil || !prev.Record.Truncated || prev.Record.Text != text[:64] {
		t.Errorf("record = %+v", prev.Record)
	}
}

func TestRegionTooSmall(t *testing.T) {
	_, _, err := crashrec.Open(make([]byte, crashrec.MinSize-1), crashrec.Config{})
	if !errors.Is(err, crashrec.ErrTooSmall) {
		t.Errorf("Open = %v, want ErrTooSmall", err)
	}
}

func TestBootCounter(t *testing.T) {
	mem := make([]byte, size)
	for want := uint32(1); want <= 3; want++ {
		if s, _ := open(t, mem, crashrec.Config{}); s.Boot() != want {
			t.Fatalf("boot = %d, want %d", s.Boot(), want)
		}
	}
	mem[9] ^= 0xff // the counter
	if s, prev := open(t, mem, crashrec.Config{}); s.Boot() != 1 || prev.Boot != 0 {
		t.Errorf("after damage: boot %d, previous %d, want 1 and 0", s.Boot(), prev.Boot)
	}
}

func TestPowerOnRAMIsNotACrash(t *testing.T) {
	for _, fill := range []byte{0x00, 0xff, 0xa5} {
		mem := bytes.Repeat([]byte{fill}, size)
		s, prev := open(t, mem, crashrec.Config{})
		if prev.Record != nil || prev.Err != nil || s.Boot() != 1 {
			t.Errorf("fill %#x: prev %+v, boot %d", fill, prev, s.Boot())
		}
	}
}

func TestRestartTurnsAWatchdogResetIntoASoftwareRestart(t *testing.T) {
	tests := []struct {
		name    string
		restart bool
		reset   crashrec.Reason
		want    crashrec.Reason
	}{
		{name: "requested", restart: true, reset: crashrec.ReasonWatchdog, want: crashrec.ReasonSoftware},
		{name: "not requested", restart: false, reset: crashrec.ReasonWatchdog, want: crashrec.ReasonWatchdog},
		{name: "requested but power was lost", restart: true, reset: crashrec.ReasonPowerOn, want: crashrec.ReasonPowerOn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mem := make([]byte, size)
			s, _ := open(t, mem, crashrec.Config{})
			if tt.restart {
				s.Restart()
			}
			s, prev := open(t, mem, crashrec.Config{Reset: crashrec.Reset{Reason: tt.reset}})
			if got := s.Reset().Reason; got != tt.want {
				t.Errorf("reason = %v, want %v", got, tt.want)
			}
			if tt.restart != (prev.Intent == crashrec.IntentRestart) {
				t.Errorf("intent = %v", prev.Intent)
			}
			_, prev = open(t, mem, crashrec.Config{})
			if prev.Intent != crashrec.IntentNone {
				t.Error("the intent outlived the boot that read it")
			}
		})
	}
}

func TestExitedTurnsAWatchdogResetIntoACrash(t *testing.T) {
	mem := make([]byte, size)
	s, _ := open(t, mem, crashrec.Config{})
	s.Exited()
	s, prev := open(t, mem, crashrec.Config{Reset: crashrec.Reset{Reason: crashrec.ReasonWatchdog}})
	if got := s.Reset().Reason; got != crashrec.ReasonCrash || prev.Intent != crashrec.IntentExit {
		t.Errorf("reason %v, intent %v, want crash and exit", got, prev.Intent)
	}
	if crashrec.ReasonCrash.String() != "crash" {
		t.Error("the reason has no name")
	}
}

func TestAnyDamageToTheRecordIsDetected(t *testing.T) {
	mem := make([]byte, size)
	s, _ := open(t, mem, crashrec.Config{})
	write(t, s, "fatal error: out of memory\n")
	good := bytes.Clone(mem)

	const start, end = 64, 64 + 48 + 27
	for i := start; i < end; i++ {
		for _, flip := range []byte{0x01, 0x80, 0xff} {
			mem := bytes.Clone(good)
			mem[i] ^= flip
			prev, err := crashrec.Load(mem)
			if err != nil {
				t.Fatal(err)
			}
			if prev.Record != nil {
				t.Fatalf("byte %d ^ %#x: the damaged record was accepted: %+v", i, flip, prev.Record)
			}
		}
	}
}

func TestDamagedRecordIsSalvaged(t *testing.T) {
	mem := make([]byte, size)
	s, _ := open(t, mem, crashrec.Config{})
	write(t, s, "fatal error: out of memory\n")
	mem[64+48+6] ^= 0x20 // a payload byte
	prev, err := crashrec.Load(mem)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(prev.Err, crashrec.ErrCorrupt) || prev.Record != nil {
		t.Fatalf("prev = %+v, want ErrCorrupt and no record", prev)
	}
	if !strings.HasPrefix(prev.Salvaged, "fatal ") || len(prev.Salvaged) != len("fatal error: out of memory\n") {
		t.Errorf("salvaged %q", prev.Salvaged)
	}
}

// captured is the records of a logger.
type captured struct{ recs []slog.Record }

func (c *captured) Enabled(context.Context, slog.Level) bool { return true }
func (c *captured) Handle(_ context.Context, r slog.Record) error {
	c.recs = append(c.recs, r)
	return nil
}
func (c *captured) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *captured) WithGroup(string) slog.Handler      { return c }

func attrs(r slog.Record) map[string]string {
	m := map[string]string{}
	r.Attrs(func(a slog.Attr) bool {
		m[a.Key] = a.Value.String()
		return true
	})
	return m
}

func TestReport(t *testing.T) {
	mem := make([]byte, size)
	s, _ := open(t, mem, crashrec.Config{Reset: crashrec.Reset{Reason: crashrec.ReasonPowerOn}})
	write(t, s, "panic: boom\n\ngoroutine 1 [running]:\nmain.main()")

	s, prev := open(t, mem, crashrec.Config{Reset: crashrec.Reset{Reason: crashrec.ReasonWatchdog, Source: "wdt1", Raw: 4}})
	var h captured
	var console bytes.Buffer
	s.Report(context.Background(), slog.New(&h), &console, prev)

	if len(h.recs) != 2 {
		t.Fatalf("%d records, want 2", len(h.recs))
	}
	boot, crash := h.recs[0], h.recs[1]
	if boot.Level != slog.LevelWarn || boot.Message != "reset reason: watchdog" {
		t.Errorf("boot record: %v %q", boot.Level, boot.Message)
	}
	want := map[string]string{"component": "boot", "boot.count": "2", "reset.reason": "watchdog", "reset.source": "wdt1", "reset.status": "0x4"}
	for k, v := range want {
		if got := attrs(boot)[k]; got != v {
			t.Errorf("boot %s = %q, want %q", k, got, v)
		}
	}
	if crash.Level != slog.LevelError || crash.Message != "previous boot crashed" {
		t.Errorf("crash record: %v %q", crash.Level, crash.Message)
	}
	a := attrs(crash)
	if a["exception.stacktrace"] != "panic: boom\n\ngoroutine 1 [running]:\nmain.main()" || a["boot.count"] != "1" || a["reset.reason"] != "power-on" {
		t.Errorf("crash attrs = %v", a)
	}
	if got := console.String(); got != "panic: boom\n\ngoroutine 1 [running]:\nmain.main()\n" {
		t.Errorf("console = %q", got)
	}
}

func TestReportWithoutACrash(t *testing.T) {
	s, prev := open(t, make([]byte, size), crashrec.Config{Reset: crashrec.Reset{Reason: crashrec.ReasonPowerOn}})
	var h captured
	s.Report(context.Background(), slog.New(&h), nil, prev)
	if len(h.recs) != 1 || h.recs[0].Level != slog.LevelInfo || attrs(h.recs[0])["first"] != "true" {
		t.Errorf("records = %+v", h.recs)
	}
}

func TestReportDamagedRecord(t *testing.T) {
	mem := make([]byte, size)
	s, _ := open(t, mem, crashrec.Config{})
	write(t, s, "panic: boom\n")
	mem[64+48] ^= 1
	s, prev := open(t, mem, crashrec.Config{})
	var h captured
	var console bytes.Buffer
	s.Report(context.Background(), slog.New(&h), &console, prev)
	if len(h.recs) != 2 || h.recs[1].Message != "crash record damaged" || h.recs[1].Level != slog.LevelWarn {
		t.Fatalf("records = %+v", h.recs)
	}
	if console.Len() == 0 {
		t.Error("the salvaged text was not shown on the console")
	}
}

func TestWriteDoesNotAllocate(t *testing.T) {
	s, _ := open(t, make([]byte, size), crashrec.Config{})
	w := s.Writer()
	line := []byte("goroutine 1 [running]:\n")
	if n := testing.AllocsPerRun(100, func() {
		_, _ = w.Write(line)
		_ = w.WriteByte('x')
	}); n != 0 {
		t.Errorf("Write allocates %v times", n)
	}
}
