// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp_test

import (
	"encoding/hex"
	"math"
	"strings"
	"testing"

	"src.kyanite.computer/core/telemetry/otlp"
	"src.kyanite.computer/core/testkit/golden"
)

var testResource = otlp.Resource{Attrs: []otlp.KeyValue{
	otlp.String("service.name", "cairn"),
	otlp.String("host.name", "mj11"),
	otlp.Int("process.pid", 1),
}}

func oneScopeLogs(recs ...otlp.LogRecord) *otlp.LogsRequest {
	return &otlp.LogsRequest{Resources: []otlp.ResourceLogs{{
		Resource: testResource,
		Scopes:   []otlp.ScopeLogs{{Scope: otlp.Scope{Name: "cairn"}, Records: recs}},
	}}}
}

func TestLogsRequest(t *testing.T) {
	allKinds := []otlp.KeyValue{
		otlp.String("s", "text"),
		otlp.String("empty", ""),
		otlp.Int("neg", -1),
		otlp.Int("zero", 0),
		otlp.Int("min", math.MinInt64),
		otlp.Int("max", math.MaxInt64),
		otlp.Bool("t", true),
		otlp.Bool("f", false),
		otlp.Double("d", 1.5),
		otlp.Double("nan", math.NaN()),
		otlp.Double("inf", math.Inf(-1)),
		otlp.Double("zerod", 0),
		otlp.Bytes("b", []byte{0, 1, 0xff}),
		otlp.Bytes("nilbytes", nil),
		otlp.Array("arr", otlp.IntValue(1), otlp.StringValue("x"), otlp.ArrayValue([]otlp.Value{otlp.BoolValue(true)}), otlp.Value{}),
		otlp.Array("noarr"),
		otlp.KVList("kv", otlp.String("a", "b"), otlp.KVList("deeper", otlp.Int("n", 7))),
		otlp.KVList("nokv"),
		{Key: "emptyvalue"},
		{Key: "", Value: otlp.StringValue("emptykey")},
	}
	tests := []struct {
		name string
		req  *otlp.LogsRequest
	}{
		{name: "no resources", req: &otlp.LogsRequest{}},
		{name: "empty resource and scope", req: &otlp.LogsRequest{Resources: []otlp.ResourceLogs{{Scopes: []otlp.ScopeLogs{{}}}}}},
		{name: "resource without scopes", req: &otlp.LogsRequest{Resources: []otlp.ResourceLogs{{Resource: testResource}}}},
		{name: "minimal record", req: oneScopeLogs(otlp.LogRecord{Body: otlp.StringValue("hello")})},
		{name: "empty record", req: oneScopeLogs(otlp.LogRecord{})},
		{name: "empty message", req: oneScopeLogs(otlp.LogRecord{Body: otlp.StringValue("")})},
		{name: "all fields", req: oneScopeLogs(otlp.LogRecord{
			Time: 1_700_000_000_123_456_789, ObservedTime: 1_700_000_001_000_000_000,
			Severity: otlp.SeverityWarn + 2, SeverityText: "WARN3",
			Body:         otlp.StringValue("disk almost full"),
			Attrs:        []otlp.KeyValue{otlp.String("disk", "/dev/mmcblk0"), otlp.Double("used", 0.97)},
			DroppedAttrs: 3, Flags: 1,
			TraceID:   otlp.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			SpanID:    otlp.SpanID{8, 7, 6, 5, 4, 3, 2, 1},
			EventName: "disk.full",
		})},
		{name: "attribute kinds", req: oneScopeLogs(otlp.LogRecord{Body: otlp.StringValue("kinds"), Attrs: allKinds})},
		{name: "body kinds", req: oneScopeLogs(
			otlp.LogRecord{Body: otlp.IntValue(0)},
			otlp.LogRecord{Body: otlp.BoolValue(false)},
			otlp.LogRecord{Body: otlp.DoubleValue(0)},
			otlp.LogRecord{Body: otlp.BytesValue([]byte("raw"))},
			otlp.LogRecord{Body: otlp.KVListValue(allKinds)},
		)},
		{name: "zero ids omitted", req: oneScopeLogs(otlp.LogRecord{Body: otlp.StringValue("x"), TraceID: otlp.TraceID{}, SpanID: otlp.SpanID{}})},
		{name: "only span id", req: oneScopeLogs(otlp.LogRecord{SpanID: otlp.SpanID{0, 0, 0, 0, 0, 0, 0, 1}})},
		{name: "invalid utf-8", req: oneScopeLogs(otlp.LogRecord{
			Body:  otlp.StringValue("bad \xff\xfe byte \xe2\x82 truncated"),
			Attrs: []otlp.KeyValue{otlp.String("k\xc0", "v\x80"), {Key: "a", Value: otlp.ArrayValue([]otlp.Value{otlp.StringValue("\xed\xa0\x80")})}},
		})},
		{name: "valid multibyte utf-8", req: oneScopeLogs(otlp.LogRecord{Body: otlp.StringValue("grüße 日本語 😀 \u0000 nul")})},
		{name: "scope and schema", req: &otlp.LogsRequest{Resources: []otlp.ResourceLogs{{
			Resource:  otlp.Resource{Attrs: testResource.Attrs, DroppedAttrs: 2},
			SchemaURL: "https://opentelemetry.io/schemas/1.26.0",
			Scopes: []otlp.ScopeLogs{{
				Scope:     otlp.Scope{Name: "a", Version: "1.2.3", Attrs: []otlp.KeyValue{otlp.String("k", "v")}, DroppedAttrs: 1},
				SchemaURL: "https://example.com/schema",
				Records:   []otlp.LogRecord{{Body: otlp.StringValue("one")}},
			}},
		}}}},
		{name: "several resources and scopes", req: &otlp.LogsRequest{Resources: []otlp.ResourceLogs{
			{Resource: testResource, Scopes: []otlp.ScopeLogs{
				{Scope: otlp.Scope{Name: "a"}, Records: []otlp.LogRecord{{Body: otlp.StringValue("a1")}, {Body: otlp.StringValue("a2")}}},
				{Scope: otlp.Scope{Name: "b"}, Records: []otlp.LogRecord{{Body: otlp.StringValue("b1")}}},
			}},
			{Resource: otlp.Resource{Attrs: []otlp.KeyValue{otlp.String("service.name", "other")}}, Scopes: []otlp.ScopeLogs{
				{Scope: otlp.Scope{Name: "c"}, Records: []otlp.LogRecord{{Body: otlp.StringValue("c1")}}},
			}},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := otlp.AppendLogsRequest(nil, tt.req)
			checkWire(t, got, expectedLogs(tt.req))
		})
	}
}

func TestLogsRequestAppends(t *testing.T) {
	req := oneScopeLogs(otlp.LogRecord{Body: otlp.StringValue("hello")})
	want := otlp.AppendLogsRequest(nil, req)
	prefix := []byte("HEADER")
	got := otlp.AppendLogsRequest(prefix, req)
	if string(got[:len(prefix)]) != "HEADER" || string(got[len(prefix):]) != string(want) {
		t.Fatalf("append does not keep the prefix and add the same bytes:\n got % x\nwant % x", got, want)
	}
	// A reused buffer gives the same bytes: the encoder must not read what
	// was in its spare capacity.
	buf := make([]byte, 0, 4096)
	for i := range buf[:cap(buf)] {
		buf = append(buf[:i], 0xAA)
	}
	if again := otlp.AppendLogsRequest(buf[:0], req); string(again) != string(want) {
		t.Fatalf("dirty buffer changes the encoding:\n got % x\nwant % x", again, want)
	}
}

func TestEncodedLogRecords(t *testing.T) {
	recs := []otlp.LogRecord{
		{Time: 5, Severity: otlp.SeverityInfo, Body: otlp.StringValue("first"), Attrs: []otlp.KeyValue{otlp.Int("n", 1)}},
		{Severity: otlp.SeverityError, Body: otlp.StringValue(strings.Repeat("long ", 100)), TraceID: otlp.TraceID{1}},
	}
	var enc [][]byte
	for i := range recs {
		enc = append(enc, otlp.AppendLogRecord(nil, &recs[i]))
	}
	scope := otlp.Scope{Name: "q"}
	viaValues := &otlp.LogsRequest{Resources: []otlp.ResourceLogs{{Resource: testResource, Scopes: []otlp.ScopeLogs{{Scope: scope, Records: recs}}}}}
	viaBytes := &otlp.LogsRequest{Resources: []otlp.ResourceLogs{{Resource: testResource, Scopes: []otlp.ScopeLogs{{Scope: scope, Encoded: enc}}}}}
	mixed := &otlp.LogsRequest{Resources: []otlp.ResourceLogs{{Resource: testResource, Scopes: []otlp.ScopeLogs{{Scope: scope, Records: recs[:1], Encoded: enc[1:]}}}}}
	want := otlp.AppendLogsRequest(nil, viaValues)
	checkWire(t, want, expectedLogs(viaValues))
	for name, req := range map[string]*otlp.LogsRequest{"encoded": viaBytes, "mixed": mixed} {
		if got := otlp.AppendLogsRequest(nil, req); string(got) != string(want) {
			t.Errorf("%s: pre-encoded records change the request:\n got % x\nwant % x", name, got, want)
		}
	}
}

func TestLogsGolden(t *testing.T) {
	req := &otlp.LogsRequest{Resources: []otlp.ResourceLogs{{
		Resource: otlp.Resource{Attrs: []otlp.KeyValue{otlp.String("service.name", "cairn")}},
		Scopes: []otlp.ScopeLogs{{
			Scope: otlp.Scope{Name: "cairn", Version: "0.1.0"},
			Records: []otlp.LogRecord{{
				Time: 1_700_000_000_000_000_001, ObservedTime: 1_700_000_000_000_000_002,
				Severity: otlp.SeverityWarn, SeverityText: "WARN",
				Body:    otlp.StringValue("fan 3 stalled"),
				Attrs:   []otlp.KeyValue{otlp.Int("fan", 3), otlp.Double("rpm", 0), otlp.Bool("retry", true)},
				Flags:   1,
				TraceID: otlp.TraceID{0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xca, 0xfe},
				SpanID:  otlp.SpanID{1, 2, 3, 4, 5, 6, 7, 8},
			}},
		}},
	}}}
	got := otlp.AppendLogsRequest(nil, req)
	checkWire(t, got, expectedLogs(req))
	golden.CheckString(t, "logs_request", hex.Dump(got))
}

func TestSeverity(t *testing.T) {
	tests := []struct {
		sev  otlp.Severity
		want string
	}{
		{otlp.SeverityUnspecified, ""},
		{otlp.SeverityTrace, "TRACE"},
		{otlp.SeverityTrace + 3, "TRACE4"},
		{otlp.SeverityDebug, "DEBUG"},
		{otlp.SeverityInfo, "INFO"},
		{otlp.SeverityInfo + 1, "INFO2"},
		{otlp.SeverityWarn, "WARN"},
		{otlp.SeverityError, "ERROR"},
		{otlp.SeverityFatal, "FATAL"},
		{24, "FATAL4"},
		{25, ""},
		{255, ""},
	}
	for _, tt := range tests {
		if got := tt.sev.String(); got != tt.want {
			t.Errorf("Severity(%d) = %q, want %q", tt.sev, got, tt.want)
		}
	}
}
