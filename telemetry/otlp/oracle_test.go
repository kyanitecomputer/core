// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp_test

import (
	"bytes"
	"testing"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	"src.kyanite.computer/core/telemetry/otlp"
)

// The oracle: the official generated OTLP types. LogsData, TracesData and
// MetricsData have the same wire layout as the Export*ServiceRequest
// messages (one repeated resource field, number 1), without the gRPC
// service packages those live in.

// The expected* functions build the official message for a value of this
// package without sharing any code with the encoder. They state what the
// OTLP specification and proto3 prescribe: zero scalars are not sent, an
// invalid UTF-8 byte becomes U+FFFD, an all-zero ID is no ID.

func validUTF8(s string) string { return string([]rune(s)) }

func idBytes(b []byte) []byte {
	if bytes.Equal(b, make([]byte, len(b))) {
		return nil
	}
	return append([]byte(nil), b...)
}

func expectedAnyValue(v otlp.Value) *commonpb.AnyValue {
	switch v.Kind() {
	case otlp.KindString:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: validUTF8(v.String())}}
	case otlp.KindInt:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: v.Int()}}
	case otlp.KindBool:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_BoolValue{BoolValue: v.Bool()}}
	case otlp.KindDouble:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: v.Double()}}
	case otlp.KindBytes:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: append([]byte{}, v.Bytes()...)}}
	case otlp.KindArray:
		arr := &commonpb.ArrayValue{}
		for _, e := range v.Array() {
			arr.Values = append(arr.Values, expectedAnyValue(e))
		}
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{ArrayValue: arr}}
	case otlp.KindKVList:
		return &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{Values: expectedAttrs(v.KVList())}}}
	}
	return &commonpb.AnyValue{}
}

func expectedAttrs(kvs []otlp.KeyValue) []*commonpb.KeyValue {
	var out []*commonpb.KeyValue
	for _, kv := range kvs {
		out = append(out, &commonpb.KeyValue{Key: validUTF8(kv.Key), Value: expectedAnyValue(kv.Value)})
	}
	return out
}

func expectedResource(r otlp.Resource) *resourcepb.Resource {
	return &resourcepb.Resource{Attributes: expectedAttrs(r.Attrs), DroppedAttributesCount: r.DroppedAttrs}
}

func expectedScope(s otlp.Scope) *commonpb.InstrumentationScope {
	return &commonpb.InstrumentationScope{
		Name: validUTF8(s.Name), Version: validUTF8(s.Version),
		Attributes: expectedAttrs(s.Attrs), DroppedAttributesCount: s.DroppedAttrs,
	}
}

func expectedLogRecord(r otlp.LogRecord) *logspb.LogRecord {
	lr := &logspb.LogRecord{
		TimeUnixNano:           r.Time,
		ObservedTimeUnixNano:   r.ObservedTime,
		SeverityNumber:         logspb.SeverityNumber(r.Severity),
		SeverityText:           validUTF8(r.SeverityText),
		Attributes:             expectedAttrs(r.Attrs),
		DroppedAttributesCount: r.DroppedAttrs,
		Flags:                  r.Flags,
		TraceId:                idBytes(r.TraceID[:]),
		SpanId:                 idBytes(r.SpanID[:]),
		EventName:              validUTF8(r.EventName),
	}
	if r.Body.Kind() != otlp.KindEmpty {
		lr.Body = expectedAnyValue(r.Body)
	}
	return lr
}

func expectedLogs(req *otlp.LogsRequest) *logspb.LogsData {
	out := &logspb.LogsData{}
	for _, rl := range req.Resources {
		o := &logspb.ResourceLogs{Resource: expectedResource(rl.Resource), SchemaUrl: validUTF8(rl.SchemaURL)}
		for _, sl := range rl.Scopes {
			s := &logspb.ScopeLogs{Scope: expectedScope(sl.Scope), SchemaUrl: validUTF8(sl.SchemaURL)}
			for _, r := range sl.Records {
				s.LogRecords = append(s.LogRecords, expectedLogRecord(r))
			}
			for _, p := range sl.Encoded {
				var r logspb.LogRecord
				if err := proto.Unmarshal(p, &r); err != nil {
					panic(err)
				}
				s.LogRecords = append(s.LogRecords, &r)
			}
			o.ScopeLogs = append(o.ScopeLogs, s)
		}
		out.ResourceLogs = append(out.ResourceLogs, o)
	}
	return out
}

func expectedSpan(s otlp.Span) *tracepb.Span {
	o := &tracepb.Span{
		TraceId:                idBytes(s.TraceID[:]),
		SpanId:                 idBytes(s.SpanID[:]),
		TraceState:             validUTF8(s.TraceState),
		ParentSpanId:           idBytes(s.ParentSpanID[:]),
		Name:                   validUTF8(s.Name),
		Kind:                   tracepb.Span_SpanKind(s.Kind),
		StartTimeUnixNano:      s.Start,
		EndTimeUnixNano:        s.End,
		Attributes:             expectedAttrs(s.Attrs),
		DroppedAttributesCount: s.DroppedAttrs,
		DroppedEventsCount:     s.DroppedEvents,
		DroppedLinksCount:      s.DroppedLinks,
		Flags:                  s.Flags,
	}
	for _, e := range s.Events {
		o.Events = append(o.Events, &tracepb.Span_Event{
			TimeUnixNano: e.Time, Name: validUTF8(e.Name),
			Attributes: expectedAttrs(e.Attrs), DroppedAttributesCount: e.DroppedAttrs,
		})
	}
	for _, l := range s.Links {
		o.Links = append(o.Links, &tracepb.Span_Link{
			TraceId: idBytes(l.TraceID[:]), SpanId: idBytes(l.SpanID[:]),
			TraceState: validUTF8(l.TraceState), Attributes: expectedAttrs(l.Attrs),
			DroppedAttributesCount: l.DroppedAttrs, Flags: l.Flags,
		})
	}
	if s.StatusCode != otlp.StatusUnset || s.StatusMsg != "" {
		o.Status = &tracepb.Status{Code: tracepb.Status_StatusCode(s.StatusCode), Message: validUTF8(s.StatusMsg)}
	}
	return o
}

func expectedTraces(req *otlp.TraceRequest) *tracepb.TracesData {
	out := &tracepb.TracesData{}
	for _, rs := range req.Resources {
		o := &tracepb.ResourceSpans{Resource: expectedResource(rs.Resource), SchemaUrl: validUTF8(rs.SchemaURL)}
		for _, ss := range rs.Scopes {
			s := &tracepb.ScopeSpans{Scope: expectedScope(ss.Scope), SchemaUrl: validUTF8(ss.SchemaURL)}
			for _, sp := range ss.Spans {
				s.Spans = append(s.Spans, expectedSpan(sp))
			}
			o.ScopeSpans = append(o.ScopeSpans, s)
		}
		out.ResourceSpans = append(out.ResourceSpans, o)
	}
	return out
}

func expectedNumberPoint(p otlp.NumberPoint) *metricspb.NumberDataPoint {
	o := &metricspb.NumberDataPoint{
		Attributes: expectedAttrs(p.Attrs), StartTimeUnixNano: p.Start, TimeUnixNano: p.Time, Flags: p.Flags,
	}
	if p.Int {
		o.Value = &metricspb.NumberDataPoint_AsInt{AsInt: p.IntVal}
	} else {
		o.Value = &metricspb.NumberDataPoint_AsDouble{AsDouble: p.Double}
	}
	return o
}

func expectedHistogramPoint(p otlp.HistogramPoint) *metricspb.HistogramDataPoint {
	o := &metricspb.HistogramDataPoint{
		Attributes: expectedAttrs(p.Attrs), StartTimeUnixNano: p.Start, TimeUnixNano: p.Time,
		Count: p.Count, BucketCounts: p.BucketCounts, ExplicitBounds: p.Bounds, Flags: p.Flags,
	}
	if p.HasSum {
		o.Sum = &p.Sum
	}
	if p.HasMinMax {
		o.Min, o.Max = &p.Min, &p.Max
	}
	return o
}

func expectedMetrics(req *otlp.MetricsRequest) *metricspb.MetricsData {
	out := &metricspb.MetricsData{}
	for _, rm := range req.Resources {
		o := &metricspb.ResourceMetrics{Resource: expectedResource(rm.Resource), SchemaUrl: validUTF8(rm.SchemaURL)}
		for _, sm := range rm.Scopes {
			s := &metricspb.ScopeMetrics{Scope: expectedScope(sm.Scope), SchemaUrl: validUTF8(sm.SchemaURL)}
			for _, m := range sm.Metrics {
				if m.Kind < otlp.MetricGauge || m.Kind > otlp.MetricHistogram {
					continue
				}
				e := &metricspb.Metric{Name: validUTF8(m.Name), Description: validUTF8(m.Description), Unit: validUTF8(m.Unit)}
				temporality := metricspb.AggregationTemporality(m.Temporality)
				switch m.Kind {
				case otlp.MetricGauge:
					g := &metricspb.Gauge{}
					for _, p := range m.Numbers {
						g.DataPoints = append(g.DataPoints, expectedNumberPoint(p))
					}
					e.Data = &metricspb.Metric_Gauge{Gauge: g}
				case otlp.MetricSum:
					sum := &metricspb.Sum{AggregationTemporality: temporality, IsMonotonic: m.Monotonic}
					for _, p := range m.Numbers {
						sum.DataPoints = append(sum.DataPoints, expectedNumberPoint(p))
					}
					e.Data = &metricspb.Metric_Sum{Sum: sum}
				case otlp.MetricHistogram:
					h := &metricspb.Histogram{AggregationTemporality: temporality}
					for _, p := range m.Histograms {
						h.DataPoints = append(h.DataPoints, expectedHistogramPoint(p))
					}
					e.Data = &metricspb.Metric_Histogram{Histogram: h}
				}
				s.Metrics = append(s.Metrics, e)
			}
			o.ScopeMetrics = append(o.ScopeMetrics, s)
		}
		out.ResourceMetrics = append(out.ResourceMetrics, o)
	}
	return out
}

// checkWire decodes got into a message of want's type and requires that it
// equals want, and that got is exactly the canonical protobuf encoding of
// want: shortest varints, fields in number order, no zero values.
func checkWire(t testing.TB, got []byte, want proto.Message) {
	t.Helper()
	decoded := want.ProtoReflect().New().Interface()
	if err := proto.Unmarshal(got, decoded); err != nil {
		t.Fatalf("official decoder rejects the encoding: %v\n% x", err, got)
	}
	if !proto.Equal(want, decoded) {
		t.Fatalf("decoded message differs from expected\nwant:\n%s\ngot:\n%s", prototext.Format(want), prototext.Format(decoded))
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(want)
	if err != nil {
		t.Fatalf("marshal expected: %v", err)
	}
	if !bytes.Equal(got, canonical) {
		t.Fatalf("encoding is not canonical protobuf\n got % x\nwant % x", got, canonical)
	}
}
