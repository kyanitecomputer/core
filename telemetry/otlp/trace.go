// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp

// SpanKind is the role of a span.
type SpanKind uint8

// Span kinds. The zero value is unspecified.
const (
	SpanKindUnspecified SpanKind = iota
	SpanKindInternal
	SpanKindServer
	SpanKindClient
	SpanKindProducer
	SpanKindConsumer
)

// StatusCode is the status of a span.
type StatusCode uint8

// Status codes.
const (
	StatusUnset StatusCode = iota
	StatusOK
	StatusError
)

// SpanEvent is a time-stamped annotation on a span.
type SpanEvent struct {
	Time         uint64
	Name         string
	Attrs        []KeyValue
	DroppedAttrs uint32
}

// SpanLink points to a span in the same or another trace.
type SpanLink struct {
	TraceID      TraceID
	SpanID       SpanID
	TraceState   string
	Attrs        []KeyValue
	DroppedAttrs uint32
	Flags        uint32
}

// Span is a finished span. Zero fields are not encoded.
type Span struct {
	TraceID      TraceID
	SpanID       SpanID
	TraceState   string
	ParentSpanID SpanID
	Name         string
	Kind         SpanKind
	// Start and End are nanoseconds since the Unix epoch.
	Start, End    uint64
	Attrs         []KeyValue
	DroppedAttrs  uint32
	Events        []SpanEvent
	DroppedEvents uint32
	Links         []SpanLink
	DroppedLinks  uint32
	StatusCode    StatusCode
	StatusMsg     string
	// Flags holds the W3C trace flags of the span.
	Flags uint32
}

// ScopeSpans holds the spans of one instrumentation scope.
type ScopeSpans struct {
	Scope     Scope
	SchemaURL string
	Spans     []Span
}

// ResourceSpans holds the scopes of one resource.
type ResourceSpans struct {
	Resource  Resource
	SchemaURL string
	Scopes    []ScopeSpans
}

// TraceRequest is an OTLP ExportTraceServiceRequest.
type TraceRequest struct {
	Resources []ResourceSpans
}

// AppendTraceRequest appends the protobuf encoding of req to dst, the body of
// an OTLP/HTTP POST to /v1/traces with Content-Type application/x-protobuf.
func AppendTraceRequest(dst []byte, req *TraceRequest) []byte {
	w := writer{dst}
	for i := range req.Resources {
		rs := &req.Resources[i]
		m := w.begin(1)
		w.resource(1, &rs.Resource)
		for j := range rs.Scopes {
			ss := &rs.Scopes[j]
			s := w.begin(2)
			w.scope(1, &ss.Scope)
			for k := range ss.Spans {
				w.span(2, &ss.Spans[k])
			}
			w.str(3, ss.SchemaURL)
			w.end(s)
		}
		w.str(3, rs.SchemaURL)
		w.end(m)
	}
	return w.b
}

// AppendSpan appends the encoding of s, without a field tag or length, to
// dst.
func AppendSpan(dst []byte, s *Span) []byte {
	w := writer{dst}
	w.spanBody(s)
	return w.b
}

func (w *writer) span(field int, s *Span) {
	m := w.begin(field)
	w.spanBody(s)
	w.end(m)
}

func (w *writer) spanBody(s *Span) {
	if !s.TraceID.IsZero() {
		w.bytesAlways(1, s.TraceID[:])
	}
	if !s.SpanID.IsZero() {
		w.bytesAlways(2, s.SpanID[:])
	}
	w.str(3, s.TraceState)
	if !s.ParentSpanID.IsZero() {
		w.bytesAlways(4, s.ParentSpanID[:])
	}
	w.str(5, s.Name)
	w.uvarint(6, uint64(s.Kind))
	w.fixed64(7, s.Start)
	w.fixed64(8, s.End)
	w.attrs(9, s.Attrs)
	w.uvarint(10, uint64(s.DroppedAttrs))
	for i := range s.Events {
		e := &s.Events[i]
		m := w.begin(11)
		w.fixed64(1, e.Time)
		w.str(2, e.Name)
		w.attrs(3, e.Attrs)
		w.uvarint(4, uint64(e.DroppedAttrs))
		w.end(m)
	}
	w.uvarint(12, uint64(s.DroppedEvents))
	for i := range s.Links {
		l := &s.Links[i]
		m := w.begin(13)
		if !l.TraceID.IsZero() {
			w.bytesAlways(1, l.TraceID[:])
		}
		if !l.SpanID.IsZero() {
			w.bytesAlways(2, l.SpanID[:])
		}
		w.str(3, l.TraceState)
		w.attrs(4, l.Attrs)
		w.uvarint(5, uint64(l.DroppedAttrs))
		w.fixed32(6, l.Flags)
		w.end(m)
	}
	w.uvarint(14, uint64(s.DroppedLinks))
	if s.StatusCode != StatusUnset || s.StatusMsg != "" {
		m := w.begin(15)
		w.str(2, s.StatusMsg)
		w.uvarint(3, uint64(s.StatusCode))
		w.end(m)
	}
	w.fixed32(16, s.Flags)
}
