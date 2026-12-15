// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlpslog_test

import (
	"errors"
	"log/slog"
	"math"
	"testing"
	"time"

	"src.kyanite.computer/core/telemetry/otlp"
	"src.kyanite.computer/core/telemetry/otlp/otlpslog"
)

func TestSeverity(t *testing.T) {
	tests := []struct {
		level slog.Level
		want  otlp.Severity
		text  string
	}{
		{slog.LevelDebug, otlp.SeverityDebug, "DEBUG"},
		{slog.LevelInfo, otlp.SeverityInfo, "INFO"},
		{slog.LevelWarn, otlp.SeverityWarn, "WARN"},
		{slog.LevelError, otlp.SeverityError, "ERROR"},
		{slog.LevelDebug - 1, otlp.SeverityDebug - 1, "TRACE4"},
		{slog.LevelDebug - 4, otlp.SeverityTrace, "TRACE"},
		{slog.LevelInfo + 2, otlp.SeverityInfo + 2, "INFO3"},
		{slog.LevelError + 1, otlp.SeverityError + 1, "ERROR2"},
		{slog.LevelError + 4, otlp.SeverityFatal, "FATAL"},
		{slog.LevelError + 7, 24, "FATAL4"},
		{slog.LevelError + 8, 24, "FATAL4"},
		{slog.Level(-100), otlp.SeverityTrace, "TRACE"},
		{slog.Level(math.MaxInt32), 24, "FATAL4"},
		{slog.Level(math.MinInt32), otlp.SeverityTrace, "TRACE"},
	}
	for _, tt := range tests {
		got := otlpslog.Severity(tt.level)
		if got != tt.want || got.String() != tt.text {
			t.Errorf("SeverityFromSlog(%d) = %d %q, want %d %q", tt.level, got, got.String(), tt.want, tt.text)
		}
	}
}

type valuer struct{ v any }

func (l valuer) LogValue() slog.Value { return slog.AnyValue(l.v) }

func TestValue(t *testing.T) {
	when := time.Unix(1_700_000_000, 5)
	tests := []struct {
		name string
		in   slog.Value
		want otlp.Value
	}{
		{"string", slog.StringValue("s"), otlp.StringValue("s")},
		{"int", slog.IntValue(-3), otlp.IntValue(-3)},
		{"uint64", slog.Uint64Value(7), otlp.IntValue(7)},
		{"uint64 max int64", slog.Uint64Value(math.MaxInt64), otlp.IntValue(math.MaxInt64)},
		{"uint64 above int64", slog.Uint64Value(math.MaxUint64), otlp.StringValue("18446744073709551615")},
		{"float", slog.Float64Value(2.5), otlp.DoubleValue(2.5)},
		{"bool", slog.BoolValue(true), otlp.BoolValue(true)},
		{"duration", slog.DurationValue(1500 * time.Millisecond), otlp.IntValue(1_500_000_000)},
		{"time", slog.TimeValue(when), otlp.IntValue(1_700_000_000_000_000_005)},
		{"bytes", slog.AnyValue([]byte{1, 2}), otlp.BytesValue([]byte{1, 2})},
		{"error", slog.AnyValue(errors.New("boom")), otlp.StringValue("boom")},
		{"other", slog.AnyValue(struct{ A int }{1}), otlp.StringValue("{1}")},
		{"nil", slog.AnyValue(nil), otlp.StringValue("<nil>")},
		{"log valuer", slog.AnyValue(valuer{int64(9)}), otlp.IntValue(9)},
		{"group", slog.GroupValue(slog.Int("a", 1), slog.Group("g", slog.String("b", "x"))),
			otlp.KVListValue([]otlp.KeyValue{otlp.Int("a", 1), otlp.String("g.b", "x")})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Comparing the encodings compares kind and content.
			got := otlp.AppendLogRecord(nil, &otlp.LogRecord{Body: otlpslog.Value(tt.in)})
			want := otlp.AppendLogRecord(nil, &otlp.LogRecord{Body: tt.want})
			if string(got) != string(want) {
				t.Fatalf("got % x\nwant % x", got, want)
			}
		})
	}
}

func TestRecord(t *testing.T) {
	when := time.Unix(1_700_000_000, 7)
	rec := slog.NewRecord(when, slog.LevelWarn, "fan stalled", 0)
	rec.AddAttrs(
		slog.Int("fan", 3),
		slog.Group("pwm", slog.Int("duty", 40), slog.Group("", slog.Bool("inline", true)), slog.Group("empty")),
		slog.Attr{},
		slog.Any("err", errors.New("stuck")),
	)
	pre := []otlp.KeyValue{otlp.String("bound", "yes")}
	got := otlpslog.Record(rec, "mod.", pre)

	want := otlp.LogRecord{
		Time: 1_700_000_000_000_000_007, Severity: otlp.SeverityWarn, SeverityText: "WARN",
		Body: otlp.StringValue("fan stalled"),
		Attrs: []otlp.KeyValue{
			otlp.String("bound", "yes"),
			otlp.Int("mod.fan", 3),
			otlp.Int("mod.pwm.duty", 40),
			otlp.Bool("mod.pwm.inline", true),
			otlp.String("mod.err", "stuck"),
		},
	}
	if g, w := otlp.AppendLogRecord(nil, &got), otlp.AppendLogRecord(nil, &want); string(g) != string(w) {
		t.Errorf("got % x\nwant % x", g, w)
	}
	if n := len(got.Attrs); n != 5 {
		t.Errorf("%d attributes, want 5: %v", n, got.Attrs)
	}

	zero := otlpslog.Record(slog.NewRecord(time.Time{}, slog.LevelInfo, "m", 0), "", nil)
	if zero.Time != 0 || zero.Severity != otlp.SeverityInfo || zero.Body.String() != "m" || len(zero.Attrs) != 0 {
		t.Errorf("zero time record = %+v", zero)
	}
	before := slog.NewRecord(time.Unix(-5, 0), slog.LevelInfo, "m", 0)
	if got := otlpslog.Record(before, "", nil); got.Time != 0 {
		t.Errorf("time before 1970 = %d, want 0", got.Time)
	}
}

func TestRecordAllocations(t *testing.T) {
	rec := slog.NewRecord(time.Unix(1, 0), slog.LevelInfo, "link up", 0)
	rec.AddAttrs(slog.String("port", "eth0"), slog.Int("speed", 1000), slog.Bool("up", true), slog.Duration("d", time.Second))
	attrs := make([]otlp.KeyValue, 0, 8)
	buf := make([]byte, 0, 512)
	n := testing.AllocsPerRun(100, func() {
		lr := otlpslog.Record(rec, "", attrs[:0])
		buf = otlp.AppendLogRecord(buf[:0], &lr)
	})
	if n != 0 {
		t.Fatalf("%v allocations per record, want 0", n)
	}
}
