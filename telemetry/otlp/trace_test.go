// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp_test

import (
	"encoding/hex"
	"testing"

	"src.kyanite.computer/core/telemetry/otlp"
	"src.kyanite.computer/core/testkit/golden"
)

func oneScopeSpans(spans ...otlp.Span) *otlp.TraceRequest {
	return &otlp.TraceRequest{Resources: []otlp.ResourceSpans{{
		Resource: testResource,
		Scopes:   []otlp.ScopeSpans{{Scope: otlp.Scope{Name: "cairn"}, Spans: spans}},
	}}}
}

var (
	testTrace  = otlp.TraceID{0xaa, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xbb}
	testSpan   = otlp.SpanID{1, 2, 3, 4, 5, 6, 7, 8}
	testParent = otlp.SpanID{8, 7, 6, 5, 4, 3, 2, 1}
)

func TestTraceRequest(t *testing.T) {
	tests := []struct {
		name string
		req  *otlp.TraceRequest
	}{
		{name: "no resources", req: &otlp.TraceRequest{}},
		{name: "empty span", req: oneScopeSpans(otlp.Span{})},
		{name: "root span", req: oneScopeSpans(otlp.Span{
			TraceID: testTrace, SpanID: testSpan, Name: "GET /redfish/v1", Kind: otlp.SpanKindServer,
			Start: 100, End: 250,
		})},
		{name: "child span with status", req: oneScopeSpans(otlp.Span{
			TraceID: testTrace, SpanID: testSpan, ParentSpanID: testParent, Name: "i2c.read", Kind: otlp.SpanKindInternal,
			Start: 100, End: 250, StatusCode: otlp.StatusError, StatusMsg: "nack",
			Attrs: []otlp.KeyValue{otlp.Int("hw.bus", 3), otlp.Int("hw.addr", 0x50)},
		})},
		{name: "status code only", req: oneScopeSpans(otlp.Span{StatusCode: otlp.StatusOK})},
		{name: "status message only", req: oneScopeSpans(otlp.Span{StatusMsg: "why"})},
		{name: "every field", req: oneScopeSpans(otlp.Span{
			TraceID: testTrace, SpanID: testSpan, TraceState: "vendor=1", ParentSpanID: testParent,
			Name: "op", Kind: otlp.SpanKindConsumer, Start: 1, End: 2,
			Attrs: []otlp.KeyValue{otlp.String("a", "b"), otlp.Bool("c", true)}, DroppedAttrs: 4,
			Events: []otlp.SpanEvent{
				{Time: 5, Name: "retry", Attrs: []otlp.KeyValue{otlp.Int("n", 2)}, DroppedAttrs: 1},
				{Name: "bare"},
			},
			DroppedEvents: 6,
			Links: []otlp.SpanLink{
				{TraceID: otlp.TraceID{9}, SpanID: otlp.SpanID{9}, TraceState: "x=y", Attrs: []otlp.KeyValue{otlp.String("k", "v")}, DroppedAttrs: 2, Flags: 1},
				{},
			},
			DroppedLinks: 7, StatusCode: otlp.StatusOK, StatusMsg: "fine", Flags: 0x101,
		})},
		{name: "invalid utf-8", req: oneScopeSpans(otlp.Span{
			Name: "bad\xff", StatusMsg: "\xfe", TraceState: "\xc3",
			Events: []otlp.SpanEvent{{Name: "\x80", Attrs: []otlp.KeyValue{otlp.String("\xff", "\xff")}}},
		})},
		{name: "several spans, scopes and resources", req: &otlp.TraceRequest{Resources: []otlp.ResourceSpans{
			{Resource: testResource, SchemaURL: "https://example.com/s", Scopes: []otlp.ScopeSpans{
				{Scope: otlp.Scope{Name: "a", Version: "1"}, Spans: []otlp.Span{{Name: "1"}, {Name: "2"}}},
				{Scope: otlp.Scope{Name: "b"}, SchemaURL: "https://example.com/t", Spans: []otlp.Span{{Name: "3"}}},
			}},
			{Scopes: []otlp.ScopeSpans{{Spans: []otlp.Span{{Name: "4"}}}}},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := otlp.AppendTraceRequest(nil, tt.req)
			checkWire(t, got, expectedTraces(tt.req))
		})
	}
}

func TestAppendSpan(t *testing.T) {
	s := otlp.Span{TraceID: testTrace, SpanID: testSpan, Name: "op", Start: 1, End: 2}
	body := otlp.AppendSpan(nil, &s)
	// The body of a span is a Span message: it equals the span inside a
	// request, minus tag and length.
	req := otlp.AppendTraceRequest(nil, oneScopeSpans(s))
	if !contains(req, body) {
		t.Fatalf("span body % x not found in request % x", body, req)
	}
}

func contains(haystack, needle []byte) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if string(haystack[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}

func TestTraceGolden(t *testing.T) {
	req := &otlp.TraceRequest{Resources: []otlp.ResourceSpans{{
		Resource: otlp.Resource{Attrs: []otlp.KeyValue{otlp.String("service.name", "cairn")}},
		Scopes: []otlp.ScopeSpans{{
			Scope: otlp.Scope{Name: "cairn"},
			Spans: []otlp.Span{{
				TraceID: testTrace, SpanID: testSpan, ParentSpanID: testParent,
				Name: "power.on", Kind: otlp.SpanKindServer,
				Start: 1_700_000_000_000_000_000, End: 1_700_000_000_500_000_000,
				Attrs:      []otlp.KeyValue{otlp.String("slot", "3")},
				Events:     []otlp.SpanEvent{{Time: 1_700_000_000_250_000_000, Name: "retry", Attrs: []otlp.KeyValue{otlp.Int("n", 1)}}},
				StatusCode: otlp.StatusError, StatusMsg: "timeout", Flags: 1,
			}},
		}},
	}}}
	got := otlp.AppendTraceRequest(nil, req)
	checkWire(t, got, expectedTraces(req))
	golden.CheckString(t, "trace_request", hex.Dump(got))
}
