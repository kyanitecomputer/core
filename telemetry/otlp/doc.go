// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package otlp encodes OpenTelemetry protocol (OTLP) messages for logs,
// traces and metrics in protobuf wire format, from small value types.
//
// It exists because the OpenTelemetry SDK, its exporters and protobuf-go add
// megabytes to a firmware image and start goroutines that no supervisor owns.
// This package imports only the standard library, uses no reflection, and
// starts no goroutine. Each Append function writes one export request into a
// caller-supplied slice, in a single pass, and returns the extended slice:
//
//	req := otlp.LogsRequest{Resources: []otlp.ResourceLogs{{
//		Resource: otlp.Resource{Attrs: []otlp.KeyValue{otlp.String("service.name", "cairn")}},
//		Scopes: []otlp.ScopeLogs{{
//			Scope:   otlp.Scope{Name: "cairn"},
//			Records: recs,
//		}},
//	}}}
//	body = otlp.AppendLogsRequest(body[:0], &req)
//
// The body is what an OTLP/HTTP client POSTs to /v1/logs, /v1/traces or
// /v1/metrics with Content-Type application/x-protobuf. Sending it is not
// part of this package.
//
// The encoding is canonical protobuf: fields in field number order (a oneof
// member after the plain fields), zero proto3 values omitted, shortest
// varints, and invalid UTF-8 in strings replaced with U+FFFD, so that a
// receiver does not reject a whole batch for one bad message. Only the OTLP fields in use on a device are encoded;
// exemplars, exponential histograms, summaries and entity references are not.
//
// The otlp/otlpslog package converts log/slog records to [LogRecord] values.
// It is separate so that this package does not import log/slog.
//
// The tests decode the output with the generated types of
// go.opentelemetry.io/proto/otlp and compare it with an independently built
// message. Those packages are used by test files only.
package otlp
