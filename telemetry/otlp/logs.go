// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package otlp

// Severity is an OTLP SeverityNumber: 1-4 TRACE, 5-8 DEBUG, 9-12 INFO,
// 13-16 WARN, 17-20 ERROR, 21-24 FATAL. Zero means unspecified.
type Severity uint8

// The first number of each severity range.
const (
	SeverityUnspecified Severity = 0
	SeverityTrace       Severity = 1
	SeverityDebug       Severity = 5
	SeverityInfo        Severity = 9
	SeverityWarn        Severity = 13
	SeverityError       Severity = 17
	SeverityFatal       Severity = 21
	severityMax         Severity = 24
)

var severityNames = [...]string{
	"", "TRACE", "TRACE2", "TRACE3", "TRACE4",
	"DEBUG", "DEBUG2", "DEBUG3", "DEBUG4",
	"INFO", "INFO2", "INFO3", "INFO4",
	"WARN", "WARN2", "WARN3", "WARN4",
	"ERROR", "ERROR2", "ERROR3", "ERROR4",
	"FATAL", "FATAL2", "FATAL3", "FATAL4",
}

// String returns the name the OpenTelemetry specification gives the
// severity, for example "WARN2", or "" for an unspecified or invalid number.
func (s Severity) String() string {
	if s > severityMax {
		return ""
	}
	return severityNames[s]
}

// LogRecord is an OTLP LogRecord. Zero fields are not encoded.
type LogRecord struct {
	// Time is the event time in nanoseconds since the Unix epoch. Zero means
	// unknown, which is legal when the device has no wall clock yet.
	Time uint64
	// ObservedTime is when the record was seen by the collection pipeline.
	ObservedTime uint64
	Severity     Severity
	// SeverityText is the original level name. Severity.String is the usual
	// value.
	SeverityText string
	// Body is the message. An empty Value omits the body.
	Body  Value
	Attrs []KeyValue
	// DroppedAttrs counts attributes dropped before encoding.
	DroppedAttrs uint32
	// Flags holds the W3C trace flags (bit 0 sampled) of the span.
	Flags   uint32
	TraceID TraceID
	SpanID  SpanID
	// EventName identifies the event the record describes.
	EventName string
}

// ScopeLogs holds the records of one instrumentation scope.
type ScopeLogs struct {
	Scope     Scope
	SchemaURL string
	Records   []LogRecord
	// Encoded holds records already encoded with [AppendLogRecord]. They are
	// written after Records. This lets a queue keep records in their wire
	// form and join them into a request later without decoding them.
	Encoded [][]byte
}

// ResourceLogs holds the scopes of one resource.
type ResourceLogs struct {
	Resource  Resource
	SchemaURL string
	Scopes    []ScopeLogs
}

// LogsRequest is an OTLP ExportLogsServiceRequest.
type LogsRequest struct {
	Resources []ResourceLogs
}

// AppendLogsRequest appends the protobuf encoding of req to dst, the body of
// an OTLP/HTTP POST to /v1/logs with Content-Type application/x-protobuf.
func AppendLogsRequest(dst []byte, req *LogsRequest) []byte {
	w := writer{dst}
	for i := range req.Resources {
		rl := &req.Resources[i]
		m := w.begin(1)
		w.resource(1, &rl.Resource)
		for j := range rl.Scopes {
			sl := &rl.Scopes[j]
			s := w.begin(2)
			w.scope(1, &sl.Scope)
			for k := range sl.Records {
				w.logRecord(2, &sl.Records[k])
			}
			for _, p := range sl.Encoded {
				w.bytesAlways(2, p)
			}
			w.str(3, sl.SchemaURL)
			w.end(s)
		}
		w.str(3, rl.SchemaURL)
		w.end(m)
	}
	return w.b
}

// AppendLogRecord appends the encoding of r, without a field tag or length,
// to dst. The result is one element of [ScopeLogs.Encoded].
func AppendLogRecord(dst []byte, r *LogRecord) []byte {
	w := writer{dst}
	w.logRecordBody(r)
	return w.b
}

func (w *writer) logRecord(field int, r *LogRecord) {
	m := w.begin(field)
	w.logRecordBody(r)
	w.end(m)
}

func (w *writer) logRecordBody(r *LogRecord) {
	w.fixed64(1, r.Time)
	w.uvarint(2, uint64(r.Severity))
	w.str(3, r.SeverityText)
	if r.Body.kind != KindEmpty {
		m := w.begin(5)
		w.value(r.Body)
		w.end(m)
	}
	w.attrs(6, r.Attrs)
	w.uvarint(7, uint64(r.DroppedAttrs))
	w.fixed32(8, r.Flags)
	if !r.TraceID.IsZero() {
		w.bytesAlways(9, r.TraceID[:])
	}
	if !r.SpanID.IsZero() {
		w.bytesAlways(10, r.SpanID[:])
	}
	w.fixed64(11, r.ObservedTime)
	w.str(12, r.EventName)
}
