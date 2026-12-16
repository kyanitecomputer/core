// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp_test

import (
	"math"
	"testing"

	"src.kyanite.computer/core/telemetry/otlp"
)

// gen turns the bytes of a fuzz input into message values. It never fails:
// when the input runs out every choice is zero, so shorter inputs make
// simpler messages, and the fuzzer can minimise them.
type gen struct {
	data []byte
}

func (g *gen) u8() byte {
	if len(g.data) == 0 {
		return 0
	}
	b := g.data[0]
	g.data = g.data[1:]
	return b
}

func (g *gen) u64() uint64 {
	var v uint64
	for range 8 {
		v = v<<8 | uint64(g.u8())
	}
	return v
}

// n returns a count from 0 to limit-1.
func (g *gen) n(limit int) int { return int(g.u8()) % limit }

// str returns a string of arbitrary bytes, so invalid UTF-8 is common. One
// in sixteen is long enough to move a length prefix over a varint boundary.
func (g *gen) str() string {
	n := g.n(12)
	if g.u8()%16 == 15 {
		n = 100 + int(g.u8())*int(g.u8())%20000
		pattern := []byte{g.u8()%0x80 + 1, g.u8(), g.u8()}
		b := make([]byte, n)
		for i := range b {
			b[i] = pattern[i%len(pattern)]
		}
		return string(b)
	}
	if n > len(g.data) {
		n = len(g.data)
	}
	s := string(g.data[:n])
	g.data = g.data[n:]
	return s
}

func (g *gen) bytes() []byte {
	if g.u8()%4 == 0 {
		return nil
	}
	return []byte(g.str())
}

func (g *gen) float() float64 {
	switch g.u8() % 8 {
	case 0:
		return math.NaN()
	case 1:
		return math.Inf(int(g.u8()%2)*2 - 1)
	case 2:
		return 0
	}
	return math.Float64frombits(g.u64())
}

func (g *gen) value(depth int) otlp.Value {
	k := g.u8() % 8
	if depth <= 0 && k >= 6 {
		k = 1
	}
	switch k {
	case 1:
		return otlp.StringValue(g.str())
	case 2:
		return otlp.IntValue(int64(g.u64()) >> (g.u8() % 64))
	case 3:
		return otlp.BoolValue(g.u8()%2 == 1)
	case 4:
		return otlp.DoubleValue(g.float())
	case 5:
		return otlp.BytesValue(g.bytes())
	case 6:
		vs := make([]otlp.Value, g.n(4))
		for i := range vs {
			vs[i] = g.value(depth - 1)
		}
		return otlp.ArrayValue(vs)
	case 7:
		return otlp.KVListValue(g.attrs(depth - 1))
	}
	return otlp.Value{}
}

func (g *gen) attrs(depth int) []otlp.KeyValue {
	kvs := make([]otlp.KeyValue, g.n(4))
	for i := range kvs {
		kvs[i] = otlp.KeyValue{Key: g.str(), Value: g.value(depth)}
	}
	return kvs
}

func (g *gen) trace() (t otlp.TraceID) {
	if g.u8()%2 == 0 {
		return t
	}
	for i := range t {
		t[i] = g.u8()
	}
	return t
}

func (g *gen) span() (s otlp.SpanID) {
	if g.u8()%2 == 0 {
		return s
	}
	for i := range s {
		s[i] = g.u8()
	}
	return s
}

// u64z returns zero half of the time, since zero is where proto3 changes
// what it sends.
func (g *gen) u64z() uint64 {
	if g.u8()%2 == 0 {
		return 0
	}
	return g.u64()
}

func (g *gen) u32z() uint32 { return uint32(g.u64z()) }

func (g *gen) resource() otlp.Resource {
	return otlp.Resource{Attrs: g.attrs(2), DroppedAttrs: g.u32z()}
}

func (g *gen) scope() otlp.Scope {
	return otlp.Scope{Name: g.str(), Version: g.str(), Attrs: g.attrs(1), DroppedAttrs: g.u32z()}
}

func (g *gen) logRecord() otlp.LogRecord {
	return otlp.LogRecord{
		Time: g.u64z(), ObservedTime: g.u64z(),
		Severity: otlp.Severity(g.u8() % 26), SeverityText: g.str(),
		Body: g.value(2), Attrs: g.attrs(2), DroppedAttrs: g.u32z(), Flags: g.u32z(),
		TraceID: g.trace(), SpanID: g.span(), EventName: g.str(),
	}
}

func (g *gen) logsRequest() *otlp.LogsRequest {
	req := &otlp.LogsRequest{}
	for range g.n(3) {
		rl := otlp.ResourceLogs{Resource: g.resource(), SchemaURL: g.str()}
		for range g.n(3) {
			sl := otlp.ScopeLogs{Scope: g.scope(), SchemaURL: g.str()}
			for range g.n(4) {
				sl.Records = append(sl.Records, g.logRecord())
			}
			for range g.n(3) {
				r := g.logRecord()
				sl.Encoded = append(sl.Encoded, otlp.AppendLogRecord(nil, &r))
			}
			rl.Scopes = append(rl.Scopes, sl)
		}
		req.Resources = append(req.Resources, rl)
	}
	return req
}

func (g *gen) span1() otlp.Span {
	s := otlp.Span{
		TraceID: g.trace(), SpanID: g.span(), TraceState: g.str(), ParentSpanID: g.span(),
		Name: g.str(), Kind: otlp.SpanKind(g.u8() % 7), Start: g.u64z(), End: g.u64z(),
		Attrs: g.attrs(2), DroppedAttrs: g.u32z(), DroppedEvents: g.u32z(), DroppedLinks: g.u32z(),
		StatusCode: otlp.StatusCode(g.u8() % 4), StatusMsg: g.str(), Flags: g.u32z(),
	}
	for range g.n(3) {
		s.Events = append(s.Events, otlp.SpanEvent{Time: g.u64z(), Name: g.str(), Attrs: g.attrs(1), DroppedAttrs: g.u32z()})
	}
	for range g.n(3) {
		s.Links = append(s.Links, otlp.SpanLink{
			TraceID: g.trace(), SpanID: g.span(), TraceState: g.str(),
			Attrs: g.attrs(1), DroppedAttrs: g.u32z(), Flags: g.u32z(),
		})
	}
	return s
}

func (g *gen) traceRequest() *otlp.TraceRequest {
	req := &otlp.TraceRequest{}
	for range g.n(3) {
		rs := otlp.ResourceSpans{Resource: g.resource(), SchemaURL: g.str()}
		for range g.n(3) {
			ss := otlp.ScopeSpans{Scope: g.scope(), SchemaURL: g.str()}
			for range g.n(3) {
				ss.Spans = append(ss.Spans, g.span1())
			}
			rs.Scopes = append(rs.Scopes, ss)
		}
		req.Resources = append(req.Resources, rs)
	}
	return req
}

func (g *gen) metric() otlp.Metric {
	m := otlp.Metric{
		Name: g.str(), Description: g.str(), Unit: g.str(),
		Kind:        otlp.MetricKind(g.u8() % 5),
		Temporality: otlp.Temporality(g.u8() % 3), Monotonic: g.u8()%2 == 1,
	}
	for range g.n(3) {
		m.Numbers = append(m.Numbers, otlp.NumberPoint{
			Attrs: g.attrs(1), Start: g.u64z(), Time: g.u64z(),
			Int: g.u8()%2 == 1, IntVal: int64(g.u64()), Double: g.float(), Flags: g.u32z(),
		})
	}
	for range g.n(3) {
		p := otlp.HistogramPoint{
			Attrs: g.attrs(1), Start: g.u64z(), Time: g.u64z(), Count: g.u64z(),
			Sum: g.float(), HasSum: g.u8()%2 == 1,
			Min: g.float(), Max: g.float(), HasMinMax: g.u8()%2 == 1, Flags: g.u32z(),
		}
		for range g.n(5) {
			p.BucketCounts = append(p.BucketCounts, g.u64())
		}
		for range g.n(5) {
			p.Bounds = append(p.Bounds, g.float())
		}
		m.Histograms = append(m.Histograms, p)
	}
	return m
}

func (g *gen) metricsRequest() *otlp.MetricsRequest {
	req := &otlp.MetricsRequest{}
	for range g.n(3) {
		rm := otlp.ResourceMetrics{Resource: g.resource(), SchemaURL: g.str()}
		for range g.n(3) {
			sm := otlp.ScopeMetrics{Scope: g.scope(), SchemaURL: g.str()}
			for range g.n(3) {
				sm.Metrics = append(sm.Metrics, g.metric())
			}
			rm.Scopes = append(rm.Scopes, sm)
		}
		req.Resources = append(req.Resources, rm)
	}
	return req
}

// The fuzz targets build a random request from the input, encode it, and
// require that the official decoder accepts the bytes, finds the message the
// input describes, and that the bytes are canonical.

func seedInputs(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1})
	f.Add([]byte("\x02\x02\x01\x01\x02\x05hello\x01\x01\x01\x01\x04\xff\xfe\xfd\xfc\x03\x02\x01"))
	f.Add([]byte{2, 2, 2, 2, 9, 255, 255, 255, 255, 255, 255, 255, 255, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3})
	f.Add([]byte{2, 2, 2, 15, 200, 200, 'a', 'b', 'c', 1, 3, 3, 15, 255, 255, 7, 7, 7, 15, 1, 1})
	long := make([]byte, 300)
	for i := range long {
		long[i] = byte(i*7 + 3)
	}
	f.Add(long)
}

func FuzzLogsRequest(f *testing.F) {
	seedInputs(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		req := (&gen{in}).logsRequest()
		checkWire(t, otlp.AppendLogsRequest(nil, req), expectedLogs(req))
	})
}

func FuzzTraceRequest(f *testing.F) {
	seedInputs(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		req := (&gen{in}).traceRequest()
		checkWire(t, otlp.AppendTraceRequest(nil, req), expectedTraces(req))
	})
}

func FuzzMetricsRequest(f *testing.F) {
	seedInputs(f)
	f.Fuzz(func(t *testing.T, in []byte) {
		req := (&gen{in}).metricsRequest()
		checkWire(t, otlp.AppendMetricsRequest(nil, req), expectedMetrics(req))
	})
}
