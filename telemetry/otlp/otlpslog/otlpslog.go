// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package otlpslog converts log/slog records into OTLP log records for
// [otlp.AppendLogsRequest]. It is separate from package otlp so that the
// encoder does not depend on log/slog.
package otlpslog

import (
	"log/slog"
	"math"
	"strconv"
	"time"

	"src.kyanite.computer/core/telemetry/otlp"
)

// maxSeverity is FATAL4, the highest OTLP severity number.
const maxSeverity = otlp.SeverityFatal + 3

// Severity maps a slog level to an OTLP severity number the way the
// OpenTelemetry slog bridge does: the number is the level plus nine, so
// slog.LevelDebug is DEBUG (5), LevelInfo is INFO (9), LevelWarn is WARN (13)
// and LevelError is ERROR (17), and the levels in between keep their offset
// (LevelInfo+2 is INFO3). Levels outside TRACE..FATAL4 are clamped.
func Severity(l slog.Level) otlp.Severity {
	// Compare before adding: on a 32-bit int, l+9 overflows for a huge level.
	const offset = 9
	switch {
	case l < slog.Level(int(otlp.SeverityTrace)-offset):
		return otlp.SeverityTrace
	case l > slog.Level(int(maxSeverity)-offset):
		return maxSeverity
	}
	return otlp.Severity(int(l) + offset)
}

// Value converts a slog value, resolving LogValuers first.
//
// Strings, integers, bools, floats and bytes keep their type. A uint64 above
// the int64 range becomes its decimal string. Durations are integer
// nanoseconds and times integer nanoseconds since the Unix epoch. A group
// becomes a key-value list, an error its message, and any other value the
// text slog formats for it.
func Value(v slog.Value) otlp.Value {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return otlp.StringValue(v.String())
	case slog.KindInt64:
		return otlp.IntValue(v.Int64())
	case slog.KindUint64:
		u := v.Uint64()
		if u > math.MaxInt64 {
			return otlp.StringValue(strconv.FormatUint(u, 10))
		}
		return otlp.IntValue(int64(u))
	case slog.KindFloat64:
		return otlp.DoubleValue(v.Float64())
	case slog.KindBool:
		return otlp.BoolValue(v.Bool())
	case slog.KindDuration:
		return otlp.IntValue(int64(v.Duration()))
	case slog.KindTime:
		return otlp.IntValue(v.Time().UnixNano())
	case slog.KindGroup:
		var kvs []otlp.KeyValue
		for _, a := range v.Group() {
			kvs = AppendAttr(kvs, "", a)
		}
		return otlp.KVListValue(kvs)
	}
	switch x := v.Any().(type) {
	case []byte:
		return otlp.BytesValue(x)
	case error:
		return otlp.StringValue(x.Error())
	}
	return otlp.StringValue(v.String())
}

// AppendAttr appends a to dst as an OTLP attribute, with prefix
// prepended to the key. A group is flattened: its attributes get the group
// key and a dot as additional prefix, and an inline group (empty key)
// adds no prefix. Empty attributes are skipped, as slog handlers do.
func AppendAttr(dst []otlp.KeyValue, prefix string, a slog.Attr) []otlp.KeyValue {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return dst
	}
	if a.Value.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p += a.Key + "."
		}
		for _, g := range a.Value.Group() {
			dst = AppendAttr(dst, p, g)
		}
		return dst
	}
	return append(dst, otlp.KeyValue{Key: prefix + a.Key, Value: Value(a.Value)})
}

// Record converts r. The record's attributes, with prefix
// prepended to their keys, are appended to attrs (which may already hold the
// attributes bound to a handler) and the result is the Attrs of the returned
// record. Reusing the attrs slice between calls avoids an allocation per
// record.
//
// The returned record carries time, severity, message and attributes.
// ObservedTime, TraceID, SpanID, Flags and EventName are for the caller to
// set. A zero r.Time leaves Time zero.
func Record(r slog.Record, prefix string, attrs []otlp.KeyValue) otlp.LogRecord {
	r.Attrs(func(a slog.Attr) bool {
		attrs = AppendAttr(attrs, prefix, a)
		return true
	})
	lr := otlp.LogRecord{
		Severity: Severity(r.Level),
		Body:     otlp.StringValue(r.Message),
		Attrs:    attrs,
	}
	lr.SeverityText = lr.Severity.String()
	if !r.Time.IsZero() {
		lr.Time = unixNano(r.Time)
	}
	return lr
}

func unixNano(t time.Time) uint64 {
	n := t.UnixNano()
	if n < 0 {
		return 0
	}
	return uint64(n)
}
