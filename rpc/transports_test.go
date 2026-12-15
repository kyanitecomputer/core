// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package rpc_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/connect/v2/connectinprocess"
	"connectrpc.com/connect/v2/connectproto"

	"src.kyanite.computer/core/bus"
	"src.kyanite.computer/core/bus/natsrpc"
	"src.kyanite.computer/core/rpc"
	"src.kyanite.computer/core/testkit/natstest"
	"src.kyanite.computer/core/webui"
	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// This file is the conformance suite of the node's RPC server: the same calls
// through every way a client can reach it, with the same expected results. A
// behaviour that is a property of the call, not of a wire, is a row here; what
// only one transport has (HTTP routing, NATS subjects) is tested with it.

// hangGuard bounds a wait that should end at once; it decides no result.
const hangGuard = 10 * time.Second

type loginFn = func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error)

// switchAuth is an AuthService whose Login can be replaced between rows.
type switchAuth struct {
	schemav1connect.UnimplementedAuthServiceHandler
	fn atomic.Pointer[loginFn]
}

func (a *switchAuth) Login(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	return (*a.fn.Load())(ctx, req)
}

// fixture is a server reached through one transport.
type fixture struct {
	name   string
	limits bool // the transport enforces rpc.DefaultMaxRequestBytes
	client schemav1connect.AuthServiceClient
	raw    *connect.Client
	set    func(loginFn) // the Login implementation of the next calls
}

// fixtures serves one rpc.Server on every transport and returns a client for
// each. Interceptors and limits come from cfg.
func fixtures(t *testing.T, cfg rpc.Config) []fixture {
	t.Helper()
	dials := []struct {
		name   string
		limits bool
		dial   func(t *testing.T, server *connect.Server) connect.Transport
	}{
		{"in-process", false, func(_ *testing.T, server *connect.Server) connect.Transport {
			return connectinprocess.New(server)
		}},
		{"http", true, func(t *testing.T, server *connect.Server) connect.Transport {
			srv := httptest.NewServer(webui.NewHandler(server, nil))
			t.Cleanup(srv.Close)
			return connecthttp.NewTransport(srv.Client(), srv.URL+"/api/connect")
		}},
		{"nats", true, natsTransport(connectproto.NewBinaryCodec())},
		{"nats-json", true, natsTransport(connectproto.NewJSONCodec())},
	}
	var out []fixture
	for _, d := range dials {
		a := &switchAuth{}
		set := func(fn loginFn) { a.fn.Store(&fn) }
		set(func(_ context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
			return &v1.LoginResponse{Username: req.GetUsername()}, nil
		})
		server := rpc.NewServer(cfg, rpc.Register[schemav1connect.AuthServiceHandler](schemav1connect.RegisterAuthServiceHandler, a))
		client := connect.NewClient(d.dial(t, server))
		out = append(out, fixture{
			name:   d.name,
			limits: d.limits,
			client: schemav1connect.NewAuthServiceClient(client),
			raw:    client,
			set:    set,
		})
	}
	return out
}

// natsTransport serves a server on an in-process NATS server and returns the
// client transport, using codec for the requests.
func natsTransport(codec connect.Codec) func(t *testing.T, server *connect.Server) connect.Transport {
	return func(t *testing.T, server *connect.Server) connect.Transport {
		srv := natstest.Start(t, natstest.Config{})
		conn, err := bus.Connect(bus.Options{Name: "rpc-server", InProcess: srv})
		if err != nil {
			t.Fatalf("bus.Connect: %v", err)
		}
		t.Cleanup(conn.Close)

		cfg := natsrpc.Config{Codec: codec, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Workers: 8, QueueSize: 64}
		ns, err := natsrpc.New(conn, server, cfg)
		if err != nil {
			t.Fatalf("natsrpc.New: %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- ns.Start(ctx) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Start returned %v after cancel, want nil", err)
			}
		})
		return natsrpc.NewTransport(srv.Connect(t), cfg)
	}
}

// secret stands for internal detail that must never reach a client.
const secret = "db password hunter2"

func TestTransportErrors(t *testing.T) {
	detail, err := connectproto.NewErrorDetail(&v1.LoginRequest{Username: "detail"})
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		name     string
		err      error
		wantCode connect.Code
		wantMsg  string
		detail   bool
	}
	var rows []row
	// Every code a handler may choose arrives with its message.
	for code := connect.CodeCanceled; code <= connect.CodeUnauthenticated; code++ {
		msg := "message for " + code.String()
		rows = append(rows, row{name: "code " + code.String(), err: connect.NewError(code, msg), wantCode: code, wantMsg: msg})
	}
	rows = append(rows, []row{
		{name: "no message", err: connect.NewError(connect.CodeNotFound, ""), wantCode: connect.CodeNotFound},
		{name: "plain error is masked", err: errors.New(secret), wantCode: connect.CodeUnknown},
		{name: "cause is dropped", err: connect.NewError(connect.CodeInternal, "internal error").WithCause(errors.New(secret)), wantCode: connect.CodeInternal, wantMsg: "internal error"},
		{name: "wrapped deliberate error", err: fmt.Errorf("lookup: %w", connect.NewError(connect.CodeNotFound, "no such user")), wantCode: connect.CodeNotFound, wantMsg: "no such user"},
		{name: "remote error is not forwarded", err: connect.NewError(connect.CodePermissionDenied, secret).WithRemote(), wantCode: connect.CodeInternal},
		{name: "context canceled", err: context.Canceled, wantCode: connect.CodeCanceled},
		{name: "context deadline", err: fmt.Errorf("slow: %w", context.DeadlineExceeded), wantCode: connect.CodeDeadlineExceeded},
		{name: "detail", err: connect.NewError(connect.CodeFailedPrecondition, "see detail").WithDetail(detail), wantCode: connect.CodeFailedPrecondition, wantMsg: "see detail", detail: true},
	}...)

	for _, f := range fixtures(t, rpc.Config{}) {
		t.Run(f.name, func(t *testing.T) {
			for _, r := range rows {
				t.Run(r.name, func(t *testing.T) {
					f.set(func(context.Context, *v1.LoginRequest) (*v1.LoginResponse, error) { return nil, r.err })
					_, err := f.client.Login(t.Context(), &v1.LoginRequest{})
					cerr, ok := errors.AsType[*connect.Error](err)
					if !ok || cerr.Code() != r.wantCode || cerr.Message() != r.wantMsg || !cerr.IsRemote() {
						t.Fatalf("error = %v (remote %v), want remote code %v message %q", err, ok && cerr.IsRemote(), r.wantCode, r.wantMsg)
					}
					if strings.Contains(err.Error(), secret) {
						t.Fatalf("error %q leaks the cause", err)
					}
					if cause := cerr.Unwrap(); cause != nil && strings.Contains(cause.Error(), secret) {
						t.Fatalf("client error carries the cause %q", cause)
					}
					details := cerr.Details()
					if r.detail != (len(details) == 1) || (r.detail && (details[0].Type != detail.Type || !slices.Equal(details[0].Value, detail.Value))) {
						t.Fatalf("details = %+v, want %+v", details, detail)
					}
				})
			}
		})
	}
}

func TestTransportMetadata(t *testing.T) {
	for _, f := range fixtures(t, rpc.Config{}) {
		t.Run(f.name, func(t *testing.T) {
			tests := []struct {
				name    string
				fail    bool
				wantErr connect.Code
			}{
				{name: "success"},
				{name: "failure still carries headers and trailers", fail: true, wantErr: connect.CodeAborted},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					var got []string
					var gotOther string
					f.set(func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
						call, _ := connect.CallInfoForServerContext(ctx)
						got = slices.Clone(call.RequestHeader().Values("X-Req"))
						gotOther = call.RequestHeader().Get("X-Other")
						call.ResponseHeader().Set("X-Resp", "header")
						call.ResponseTrailer().Set("X-Trail", "trailer")
						if tt.fail {
							return nil, connect.NewError(connect.CodeAborted, "aborted")
						}
						return &v1.LoginResponse{Username: req.GetUsername()}, nil
					})

					ctx, info := connect.NewClientContext(t.Context())
					info.RequestHeader().Add("X-Req", "a")
					info.RequestHeader().Add("X-Req", "b")
					info.RequestHeader().Set("X-Other", "o")
					_, err := f.client.Login(ctx, &v1.LoginRequest{Username: "m"})
					if tt.fail != (err != nil) || (tt.fail && connect.CodeOf(err) != tt.wantErr) {
						t.Fatalf("Login err = %v, want code %v", err, tt.wantErr)
					}
					if !slices.Equal(got, []string{"a", "b"}) || gotOther != "o" {
						t.Fatalf("handler saw X-Req %v, X-Other %q, want [a b], o", got, gotOther)
					}
					if h := info.ResponseHeader().Get("X-Resp"); h != "header" {
						t.Fatalf("response header X-Resp = %q, want header", h)
					}
					if tr := info.ResponseTrailer().Get("X-Trail"); tr != "trailer" {
						t.Fatalf("response trailer X-Trail = %q, want trailer", tr)
					}
				})
			}
		})
	}
}

func TestTransportDeadlines(t *testing.T) {
	block := func(ctx context.Context, _ *v1.LoginRequest) (*v1.LoginResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	// The handler reports its deadline through the username it returns.
	report := func(ctx context.Context, _ *v1.LoginRequest) (*v1.LoginResponse, error) {
		d, ok := ctx.Deadline()
		if !ok {
			return &v1.LoginResponse{Username: "none"}, nil
		}
		return &v1.LoginResponse{Username: time.Until(d).Round(time.Second).String()}, nil
	}

	t.Run("client deadline shortens the cap", func(t *testing.T) {
		for _, f := range fixtures(t, rpc.Config{CallTimeout: time.Hour}) {
			t.Run(f.name, func(t *testing.T) {
				f.set(report)
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				resp, err := f.client.Login(ctx, &v1.LoginRequest{})
				if err != nil || resp.GetUsername() != "30s" {
					t.Fatalf("handler deadline = %q (%v), want 30s", resp.GetUsername(), err)
				}
			})
		}
	})
	t.Run("cap bounds a call without a client deadline", func(t *testing.T) {
		for _, f := range fixtures(t, rpc.Config{CallTimeout: 20 * time.Second}) {
			t.Run(f.name, func(t *testing.T) {
				f.set(report)
				resp, err := f.client.Login(context.Background(), &v1.LoginRequest{})
				if err != nil || resp.GetUsername() != "20s" {
					t.Fatalf("handler deadline = %q (%v), want 20s", resp.GetUsername(), err)
				}
			})
		}
	})
	t.Run("cap ends a call the client would wait for", func(t *testing.T) {
		for _, f := range fixtures(t, rpc.Config{CallTimeout: 50 * time.Millisecond}) {
			t.Run(f.name, func(t *testing.T) {
				f.set(block)
				ctx, cancel := context.WithTimeout(t.Context(), hangGuard) // only a hang guard
				defer cancel()
				_, err := f.client.Login(ctx, &v1.LoginRequest{})
				if got := connect.CodeOf(err); got != connect.CodeDeadlineExceeded {
					t.Fatalf("err = %v, want deadline_exceeded", err)
				}
				if ctx.Err() != nil {
					t.Fatal("the call lasted as long as the client's own deadline")
				}
			})
		}
	})
	t.Run("client deadline ends a call", func(t *testing.T) {
		for _, f := range fixtures(t, rpc.Config{}) {
			t.Run(f.name, func(t *testing.T) {
				f.set(block)
				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				_, err := f.client.Login(ctx, &v1.LoginRequest{})
				if got := connect.CodeOf(err); got != connect.CodeDeadlineExceeded {
					t.Fatalf("err = %v, want deadline_exceeded", err)
				}
			})
		}
	})
}

// take returns what the interceptors and handler have logged so far.
func (o *order) take() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.log)
}

func TestTransportInterceptors(t *testing.T) {
	denied := connect.NewError(connect.CodeUnauthenticated, "no credentials")
	tests := []struct {
		name     string
		reject   error // returned by the interceptor "deny", when set
		wantLog  []string
		wantCode connect.Code // 0: success
	}{
		{name: "run outermost first", wantLog: []string{"a", "b", "handler"}},
		{name: "rejection stops the call", reject: denied, wantLog: []string{"a", "deny"}, wantCode: connect.CodeUnauthenticated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var o order
			interceptors := []connect.ServerInterceptor{o.interceptor("a", nil)}
			if tt.reject != nil {
				interceptors = append(interceptors, o.interceptor("deny", tt.reject))
			}
			interceptors = append(interceptors, o.interceptor("b", nil))
			for _, f := range fixtures(t, rpc.Config{Interceptors: interceptors}) {
				t.Run(f.name, func(t *testing.T) {
					o.mu.Lock()
					o.log = nil
					o.mu.Unlock()
					f.set(func(_ context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
						o.add("handler")
						return &v1.LoginResponse{Username: req.GetUsername()}, nil
					})
					_, err := f.client.Login(t.Context(), &v1.LoginRequest{})
					if got := connect.CodeOf(err); (tt.wantCode == 0 && err != nil) || (tt.wantCode != 0 && got != tt.wantCode) {
						t.Fatalf("err = %v, want code %v", err, tt.wantCode)
					}
					if tt.wantCode != 0 {
						if cerr, ok := errors.AsType[*connect.Error](err); !ok || cerr.Message() != denied.Message() {
							t.Fatalf("err = %v, want the interceptor's message", err)
						}
					}
					if got := o.take(); !slices.Equal(got, tt.wantLog) {
						t.Fatalf("call order = %v, want %v", got, tt.wantLog)
					}
				})
			}
		})
	}
}

func TestTransportUnknownProcedure(t *testing.T) {
	for _, f := range fixtures(t, rpc.Config{}) {
		t.Run(f.name, func(t *testing.T) {
			spec := connect.Spec{Procedure: "/schema.v1.AuthService/NoSuchMethod", StreamType: connect.StreamTypeUnary}
			err := f.raw.CallUnary(t.Context(), spec, &v1.LoginRequest{}, &v1.LoginResponse{})
			if got := connect.CodeOf(err); got != connect.CodeUnimplemented {
				t.Fatalf("err = %v, want unimplemented", err)
			}
		})
	}
}

func TestTransportConcurrentCalls(t *testing.T) {
	const calls = 32
	for _, f := range fixtures(t, rpc.Config{}) {
		t.Run(f.name, func(t *testing.T) {
			var wg sync.WaitGroup
			errs := make([]error, calls)
			for i := range calls {
				wg.Go(func() {
					want := fmt.Sprintf("user-%d", i)
					resp, err := f.client.Login(t.Context(), &v1.LoginRequest{Username: want})
					if err == nil && resp.GetUsername() != want {
						err = fmt.Errorf("call %d got the response of %q", i, resp.GetUsername())
					}
					errs[i] = err
				})
			}
			wg.Wait()
			if err := errors.Join(errs...); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTransportRequestLimit(t *testing.T) {
	for _, f := range fixtures(t, rpc.Config{}) {
		t.Run(f.name, func(t *testing.T) {
			var runs atomic.Int32
			f.set(func(_ context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
				runs.Add(1)
				return &v1.LoginResponse{Username: req.GetUsername()}, nil
			})
			_, err := f.client.Login(t.Context(), &v1.LoginRequest{Username: strings.Repeat("a", 2*rpc.DefaultMaxRequestBytes)})
			if !f.limits {
				if err != nil {
					t.Fatalf("a transport without a limit failed: %v", err)
				}
				return
			}
			if got := connect.CodeOf(err); got != connect.CodeResourceExhausted || runs.Load() != 0 {
				t.Fatalf("err = %v (handler ran %d times), want resource_exhausted and no run", err, runs.Load())
			}
		})
	}
}
