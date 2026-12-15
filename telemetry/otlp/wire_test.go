// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp_test

import (
	"strings"
	"testing"

	"src.kyanite.computer/core/telemetry/otlp"
)

// Lengths are written after their message, so every size at which the
// varint grows is a place the body shifts. The sizes are the last and first
// of the one, two and three byte lengths, in the innermost message and,
// through the string, in every message around it.
func TestLengthPrefixBoundaries(t *testing.T) {
	sizes := []int{0, 1, 100, 124, 125, 126, 127, 128, 129, 130, 16380, 16383, 16384, 16385, 16390, 1 << 21, 1<<21 + 5}
	for _, n := range sizes {
		t.Run(itoa(n), func(t *testing.T) {
			if testing.Short() && n > 1<<16 {
				t.Skip("large message")
			}
			s := strings.Repeat("x", n)
			req := oneScopeLogs(
				otlp.LogRecord{Body: otlp.StringValue(s), Attrs: []otlp.KeyValue{otlp.String("k", s)}},
				otlp.LogRecord{Body: otlp.StringValue("after")},
			)
			checkWire(t, otlp.AppendLogsRequest(nil, req), expectedLogs(req))
		})
	}
}

// Packed repeated fields and arrays take the same path.
func TestLengthPrefixPackedAndNested(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 2047, 2048, 2049} {
		counts := make([]uint64, n)
		bounds := make([]float64, n)
		vals := make([]otlp.Value, n)
		for i := range counts {
			counts[i] = uint64(i) * 1000003
			bounds[i] = float64(i)
			vals[i] = otlp.IntValue(int64(i))
		}
		req := oneScopeMetrics(otlp.Metric{
			Name: "h", Kind: otlp.MetricHistogram,
			Histograms: []otlp.HistogramPoint{{
				Count: 1, BucketCounts: counts, Bounds: bounds,
				Attrs: []otlp.KeyValue{otlp.Array("a", vals...)},
			}},
		})
		checkWire(t, otlp.AppendMetricsRequest(nil, req), expectedMetrics(req))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// A device logs and exports without allocating: the encoder only appends to
// the caller's buffer.
func TestAppendDoesNotAllocate(t *testing.T) {
	logs := oneScopeLogs(otlp.LogRecord{
		Time: 1, Severity: otlp.SeverityInfo, Body: otlp.StringValue("message"),
		Attrs:   []otlp.KeyValue{otlp.String("a", "b"), otlp.Int("n", 1), otlp.Double("d", 1), otlp.Bool("b", true)},
		TraceID: testTrace, SpanID: testSpan,
	})
	spans := oneScopeSpans(otlp.Span{
		TraceID: testTrace, SpanID: testSpan, Name: "op", Start: 1, End: 2,
		Attrs:  []otlp.KeyValue{otlp.String("a", "b")},
		Events: []otlp.SpanEvent{{Name: "e", Attrs: []otlp.KeyValue{otlp.Int("n", 1)}}},
	})
	metrics := oneScopeMetrics(
		otlp.Metric{Name: "g", Kind: otlp.MetricGauge, Numbers: []otlp.NumberPoint{{Time: 1, Double: 2}}},
		otlp.Metric{Name: "h", Kind: otlp.MetricHistogram, Histograms: []otlp.HistogramPoint{{BucketCounts: []uint64{1, 2}, Bounds: []float64{1}}}},
	)
	rec := logs.Resources[0].Scopes[0].Records[0]
	buf := make([]byte, 0, 4096)

	tests := []struct {
		name string
		fn   func()
	}{
		{"logs", func() { buf = otlp.AppendLogsRequest(buf[:0], logs) }},
		{"log record", func() { buf = otlp.AppendLogRecord(buf[:0], &rec) }},
		{"traces", func() { buf = otlp.AppendTraceRequest(buf[:0], spans) }},
		{"metrics", func() { buf = otlp.AppendMetricsRequest(buf[:0], metrics) }},
	}
	for _, tt := range tests {
		if n := testing.AllocsPerRun(100, tt.fn); n != 0 {
			t.Errorf("%s: %v allocations per call, want 0", tt.name, n)
		}
	}
}

func BenchmarkAppendLogsRequest(b *testing.B) {
	for _, n := range []int{1, 16, 128} {
		recs := make([]otlp.LogRecord, n)
		for i := range recs {
			recs[i] = otlp.LogRecord{
				Time: uint64(i), Severity: otlp.SeverityInfo, Body: otlp.StringValue("link up"),
				Attrs: []otlp.KeyValue{otlp.String("port", "eth0"), otlp.Int("speed", 1000), otlp.Bool("duplex", true)},
			}
		}
		req := oneScopeLogs(recs...)
		b.Run(itoa(n), func(b *testing.B) {
			buf := make([]byte, 0, 64<<10)
			b.ReportAllocs()
			for b.Loop() {
				buf = otlp.AppendLogsRequest(buf[:0], req)
			}
			b.SetBytes(int64(len(buf)))
		})
	}
}
