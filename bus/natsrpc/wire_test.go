// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package natsrpc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/nats-io/nats.go"
)

func TestSubjects(t *testing.T) {
	cfg := Config{Prefix: "kyanite.n1.rpc"}
	tests := []struct {
		procedure   string
		wantSubject string
		wantErr     error
	}{
		{procedure: "/schema.v1.AuthService/Login", wantSubject: "kyanite.n1.rpc.schema.v1.AuthService.Login"},
		{procedure: "/Service/Method", wantSubject: "kyanite.n1.rpc.Service.Method"},
		{procedure: "schema.v1.AuthService/Login", wantErr: ErrBadProcedure},
		{procedure: "/schema.v1.AuthService", wantErr: ErrBadProcedure},
		{procedure: "/schema.v1.AuthService/", wantErr: ErrBadProcedure},
		{procedure: "//Login", wantErr: ErrBadProcedure},
		{procedure: "/a.b./Login", wantErr: ErrBadProcedure},
		{procedure: "/a.*/Login", wantErr: ErrBadProcedure},
		{procedure: "/a.b/>", wantErr: ErrBadProcedure},
		{procedure: "/a.b/Log.in", wantErr: ErrBadProcedure},
		{procedure: "/a.b/Log in", wantErr: ErrBadProcedure},
		{procedure: "/a.b/Login/more", wantErr: ErrBadProcedure},
		{procedure: "", wantErr: ErrBadProcedure},
	}
	for _, tt := range tests {
		t.Run(tt.procedure, func(t *testing.T) {
			subject, err := cfg.subject(tt.procedure)
			if !errors.Is(err, tt.wantErr) || subject != tt.wantSubject {
				t.Fatalf("subject = %q, %v; want %q, %v", subject, err, tt.wantSubject, tt.wantErr)
			}
			if err != nil {
				return
			}
			if got, ok := cfg.procedure(subject); !ok || got != tt.procedure {
				t.Fatalf("procedure(%q) = %q, %v; want %q", subject, got, ok, tt.procedure)
			}
		})
	}

	t.Run("service subject", func(t *testing.T) {
		if got := cfg.serviceSubject("schema.v1.AuthService"); got != "kyanite.n1.rpc.schema.v1.AuthService.*" {
			t.Fatalf("serviceSubject = %q", got)
		}
	})

	for _, subject := range []string{"", "kyanite.n1.rpc", "kyanite.n1.rpc.Login", "kyanite.n1.rpc..Login", "kyanite.n1.rpc.a.", "other.a.b", "kyanite.n1.rpcx.a.b"} {
		t.Run("not a procedure: "+subject, func(t *testing.T) {
			if got, ok := cfg.procedure(subject); ok {
				t.Fatalf("procedure(%q) = %q, want none", subject, got)
			}
		})
	}
}

func TestTimeout(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{in: "0", want: 0},
		{in: "1", want: time.Millisecond},
		{in: "1500", want: 1500 * time.Millisecond},
		{in: "9999999999", want: 9999999999 * time.Millisecond},
		{in: "", wantErr: true},
		{in: "10000000000", wantErr: true},
		{in: "-1", wantErr: true},
		{in: "1.5", wantErr: true},
		{in: "10s", wantErr: true},
		{in: " 1", wantErr: true},
		{in: "١٢", wantErr: true}, // non-ASCII digits
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parseTimeout(tt.in)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Fatalf("parseTimeout(%q) = %v, %v; want %v, error %v", tt.in, got, err, tt.want, tt.wantErr)
			}
			if err != nil && err.Code() != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, want invalid_argument", err.Code())
			}
		})
	}

	formats := []struct {
		d    time.Duration
		want string
	}{
		{d: 0, want: "1"}, // at least one millisecond, as a zero would end the call at once
		{d: -time.Second, want: "1"},
		{d: 999 * time.Microsecond, want: "1"},
		{d: 1500 * time.Millisecond, want: "1500"},
		{d: 9999999999 * time.Millisecond, want: "9999999999"},
		{d: 10000000000 * time.Millisecond, want: ""}, // too long to send: no timeout
	}
	for _, tt := range formats {
		if got := formatTimeout(tt.d); got != tt.want {
			t.Errorf("formatTimeout(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

func FuzzParseTimeout(f *testing.F) {
	for _, s := range []string{"0", "1", "9999999999", "10000000000", "", "1s", "١"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d, err := parseTimeout(s)
		if err != nil {
			return
		}
		// Whatever is accepted is what strconv reads, and formats back.
		n, perr := strconv.ParseUint(s, 10, 64)
		if perr != nil || d != time.Duration(n)*time.Millisecond {
			t.Fatalf("parseTimeout(%q) = %v, but strconv reads %d, %v", s, d, n, perr)
		}
	})
}

func FuzzProcedure(f *testing.F) {
	cfg := DefaultConfig()
	for _, s := range []string{"/schema.v1.AuthService/Login", "/a/b", "/a.b/c.d", "x", "//", "/a.*/b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, procedure string) {
		subject, err := cfg.subject(procedure)
		if err != nil {
			return
		}
		// A procedure that has a subject is one that comes back from it, and
		// the subject has no wildcard a publisher could not use.
		if got, ok := cfg.procedure(subject); !ok || got != procedure {
			t.Fatalf("procedure(%q) = %q, %v; want %q", subject, got, ok, procedure)
		}
		if strings.ContainsAny(subject, "*> \t\r\n") {
			t.Fatalf("subject %q holds a wildcard or space", subject)
		}
	})
}

func TestReadRequestHeader(t *testing.T) {
	src := nats.Header{
		"content-type":       {"application/json"},
		"Content-Encoding":   {"identity"},
		"connect-timeout-ms": {"250"},
		"Nats-Request-Info":  {`{"user":"u"}`},
		"Nats-Msg-Id":        {"7"},
		"Connect-Foo":        {"x"},
		"Trailer-Bar":        {"y"},
		"x-custom":           {"a", "b"},
		"X-Other":            {"c"},
		"X-OTHER":            {"d"},
	}
	var dst connect.Header
	m := readRequestHeader(&dst, src)
	if m.contentType != "application/json" || m.encoding != "identity" || m.timeout != "250" || m.requestInfo != `{"user":"u"}` {
		t.Fatalf("meta = %+v", m)
	}
	got := map[string][]string{}
	for k, v := range dst.All() {
		got[k] = slices.Sorted(slices.Values(v))
	}
	want := map[string][]string{"X-Custom": {"a", "b"}, "X-Other": {"c", "d"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("metadata = %v, want %v", got, want)
	}
}

func TestReservedHeaders(t *testing.T) {
	var info connect.CallInfo
	info.ResponseHeader().Set("X-Reply", "r")
	info.ResponseHeader().Set("Content-Type", "text/plain")
	info.ResponseHeader().Set("Nats-Service-Error", "forged")
	info.ResponseHeader().Set("Connect-Whatever", "no")
	info.ResponseHeader().Set("Trailer-Fake", "no")
	info.ResponseTrailer().Set("X-Audit", "a")
	info.ResponseTrailer().Set("Nats-Service-Error-Code", "forged")

	h := nats.Header{}
	writeResponseHeader(h, &info)
	want := nats.Header{"X-Reply": {"r"}, "Trailer-X-Audit": {"a"}, "Trailer-Nats-Service-Error-Code": {"forged"}}
	if fmt.Sprint(h) != fmt.Sprint(want) {
		t.Fatalf("written = %v, want %v", h, want)
	}

	// And back on the client: the trailer prefix is removed, the rest is a header.
	var got connect.CallInfo
	readResponseHeader(&got, nats.Header{"X-Reply": {"r"}, "trailer-x-audit": {"a"}, "Content-Type": {"application/proto"}, "Nats-Foo": {"z"}})
	if got.ResponseHeader().Get("X-Reply") != "r" || got.ResponseHeader().Len() != 1 {
		t.Fatalf("response header = %v", got.ResponseHeader())
	}
	if got.ResponseTrailer().Get("X-Audit") != "a" || got.ResponseTrailer().Len() != 1 {
		t.Fatalf("response trailer = %v", got.ResponseTrailer())
	}
}

func TestErrorWire(t *testing.T) {
	detail := &connect.ErrorDetail{Type: "google.rpc.RetryInfo", Value: []byte{0x0a, 0x02, 0x08, 0x01}}
	tests := []struct {
		name string
		err  *connect.Error
	}{
		{name: "code only", err: connect.NewError(connect.CodeNotFound, "")},
		{name: "message", err: connect.NewError(connect.CodeInvalidArgument, "username: must not be empty")},
		{name: "message with quotes and newlines", err: connect.NewError(connect.CodeAborted, "a \"b\"\nc")},
		{name: "detail", err: connect.NewError(connect.CodeUnavailable, "retry").WithDetail(detail)},
		{name: "cause is not sent", err: connect.NewError(connect.CodeInternal, "internal error").WithCause(errors.New("secret"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, body := errorMessage(tt.err)
			if strings.Contains(string(body), "secret") || strings.Contains(fmt.Sprint(h), "secret") {
				t.Fatalf("the cause went on the wire: %v %s", h, body)
			}
			if h.Get(headerError) == "" {
				t.Fatal("no description: micro would refuse the error")
			}
			got := decodeError(h, body)
			if got.Code() != tt.err.Code() || got.Message() != tt.err.Message() || !got.IsRemote() || got.Unwrap() != nil {
				t.Fatalf("decoded %v remote=%v, want %v", got, got.IsRemote(), tt.err)
			}
			if want := tt.err.Details(); len(got.Details()) != len(want) {
				t.Fatalf("details = %v, want %v", got.Details(), want)
			} else {
				for i, d := range got.Details() {
					if d.Type != want[i].Type || !slices.Equal(d.Value, want[i].Value) {
						t.Fatalf("detail %d = %+v, want %+v", i, d, want[i])
					}
				}
			}
		})
	}

	t.Run("a code this version does not know", func(t *testing.T) {
		got := decodeError(nats.Header{headerErrorCode: {"melted"}}, nil)
		if got.Code() != connect.CodeUnknown {
			t.Fatalf("code = %v, want unknown", got.Code())
		}
	})
	t.Run("a body that is not JSON", func(t *testing.T) {
		got := decodeError(nats.Header{headerErrorCode: {"not_found"}}, []byte("<html>"))
		if got.Code() != connect.CodeNotFound || got.Message() != "" {
			t.Fatalf("decoded %v, want not_found without message", got)
		}
	})
}

func FuzzDecodeError(f *testing.F) {
	f.Add("not_found", []byte(`{"code":"not_found","message":"m","details":[{"type":"t","value":"AAEC"}]}`))
	f.Add("", []byte(nil))
	f.Add("internal", []byte(`{"details":[{"type":1}]}`))
	f.Fuzz(func(t *testing.T, code string, body []byte) {
		got := decodeError(nats.Header{headerErrorCode: {code}}, body)
		if !got.IsRemote() || got.Code() == 0 {
			t.Fatalf("decodeError(%q, %q) = %v, not a remote error with a code", code, body, got)
		}
	})
}

func TestScrub(t *testing.T) {
	remote := connect.NewError(connect.CodePermissionDenied, "from upstream").WithRemote()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name     string
		ctx      context.Context
		err      error
		wantCode connect.Code
		wantMsg  string
	}{
		{name: "deliberate error", ctx: context.Background(), err: connect.NewError(connect.CodeNotFound, "no such user"), wantCode: connect.CodeNotFound, wantMsg: "no such user"},
		{name: "wrapped deliberate error", ctx: context.Background(), err: fmt.Errorf("lookup: %w", connect.NewError(connect.CodeNotFound, "no such user")), wantCode: connect.CodeNotFound, wantMsg: "no such user"},
		{name: "plain error", ctx: context.Background(), err: errors.New("secret"), wantCode: connect.CodeUnknown},
		{name: "remote error", ctx: context.Background(), err: remote, wantCode: connect.CodeInternal},
		{name: "remote error of a cancelled call", ctx: canceled, err: remote, wantCode: connect.CodeCanceled},
		{name: "cancellation", ctx: context.Background(), err: context.Canceled, wantCode: connect.CodeCanceled},
		{name: "deadline", ctx: context.Background(), err: fmt.Errorf("slow: %w", context.DeadlineExceeded), wantCode: connect.CodeDeadlineExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scrub(tt.ctx, tt.err)
			if got.Code() != tt.wantCode || got.Message() != tt.wantMsg || got.IsRemote() {
				t.Fatalf("scrub = %v remote=%v, want %v %q", got, got.IsRemote(), tt.wantCode, tt.wantMsg)
			}
		})
	}
}

func TestCodecFor(t *testing.T) {
	cfg := DefaultConfig()
	tests := []struct {
		contentType string
		want        string // "": none
	}{
		{"", "proto"},
		{"application/proto", "proto"},
		{"application/json", "json"},
		{"Application/JSON; charset=utf-8", "json"},
		{" application/proto ", "proto"},
		{"application/xml", ""},
		{"text/plain", ""},
		{"proto", ""},
	}
	for _, tt := range tests {
		got, ok := codecFor(cfg.Codecs, tt.contentType)
		if (tt.want == "") == ok || (ok && got.Name() != tt.want) {
			t.Errorf("codecFor(%q) = %v, %v; want %q", tt.contentType, got, ok, tt.want)
		}
	}
}
