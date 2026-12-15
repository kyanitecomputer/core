// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package natsrpc_test

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/micro"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"src.kyanite.computer/core/bus/natsrpc"
	"src.kyanite.computer/core/rpc"
	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// errorOf decodes the error a raw reply carries: its code from the micro error
// header and its message from the Connect error JSON of the body.
func errorOf(t *testing.T, reply *nats.Msg) (code, message string) {
	t.Helper()
	code = reply.Header.Get(micro.ErrorCodeHeader)
	if code == "" {
		t.Fatalf("reply is not an error: headers %v, body %q", reply.Header, reply.Data)
	}
	var body struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(reply.Data, &body); err != nil {
		t.Fatalf("error body %q is not JSON: %v", reply.Data, err)
	}
	if body.Code != code {
		t.Fatalf("body code %q differs from header code %q", body.Code, code)
	}
	return code, body.Message
}

func TestDiscovery(t *testing.T) {
	h := start(t, setup{cfg: natsrpc.Config{ServiceName: "kyanite-rpc", Version: "1.2.3"}})

	// Ask as $SRV.INFO does, over the wire, not through the Go API.
	reply := h.raw(t, "$SRV.INFO.kyanite-rpc", nil, nil)
	var info micro.Info
	if err := json.Unmarshal(reply.Data, &info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	if info.Name != "kyanite-rpc" || info.Version != "1.2.3" {
		t.Fatalf("info = %s %s, want kyanite-rpc 1.2.3", info.Name, info.Version)
	}
	// One endpoint per service, on a wildcard for its methods.
	var subjects []string
	for _, e := range info.Endpoints {
		subjects = append(subjects, e.Subject)
	}
	if want := []string{"rpc.schema.v1.AuthService.*"}; !slices.Equal(subjects, want) {
		t.Fatalf("endpoint subjects = %v, want %v", subjects, want)
	}
	methods := strings.Split(info.Endpoints[0].Metadata["methods"], ",")
	if !slices.Contains(methods, "Login") || !slices.Contains(methods, "Logout") {
		t.Fatalf("endpoint methods = %v, want Login and Logout among them", methods)
	}
	if got := info.Endpoints[0].Metadata["codecs"]; got != "proto,json" {
		t.Fatalf("endpoint codecs = %q, want proto,json", got)
	}
}

func TestConfigErrors(t *testing.T) {
	for _, prefix := range []string{"a.", ".a", "a..b", "a.*", "a.>", "a b", "a.>.b"} {
		t.Run(prefix, func(t *testing.T) {
			cfg := natsrpc.DefaultConfig()
			cfg.Prefix = prefix
			// A valid prefix is checked by every other test; here New must fail
			// before it touches the connection, which is nil.
			if _, err := natsrpc.New(nil, rpc.NewServer(rpc.Config{}), cfg); !errors.Is(err, natsrpc.ErrBadPrefix) {
				t.Fatalf("New(%q) err = %v, want ErrBadPrefix", prefix, err)
			}
		})
	}
}

// TestPrefix serves under a node-specific prefix and checks that only that
// prefix reaches the server.
func TestPrefix(t *testing.T) {
	h := start(t, setup{cfg: natsrpc.Config{Prefix: "kyanite.node1.rpc"}})
	reply := h.raw(t, "kyanite.node1.rpc.schema.v1.AuthService.Login", nil, protoBody(t, "node"))
	if reply.Header.Get(micro.ErrorCodeHeader) != "" {
		t.Fatalf("call under the prefix failed: %v", reply.Header)
	}
	if _, err := h.nc.Request(loginSubject, nil, time.Second); !errors.Is(err, nats.ErrNoResponders) {
		t.Fatalf("call under the default prefix err = %v, want no responders", err)
	}
}

// TestWireRequests sends requests as another client would, by hand, and checks
// what the server answers.
func TestWireRequests(t *testing.T) {
	jsonBody := `{"username":"j"}`
	tests := []struct {
		name        string
		subject     string
		header      nats.Header
		body        []byte
		wantCode    string // micro error code; "" for success
		wantMessage string // substring
		wantUser    string
		wantType    string // Content-Type of a success
	}{
		{
			name:     "protobuf by default",
			subject:  loginSubject,
			body:     protoBody(t, "p"),
			wantUser: "p",
			wantType: "application/proto",
		},
		{
			name:     "protobuf by content type",
			subject:  loginSubject,
			header:   nats.Header{"Content-Type": {"application/proto"}},
			body:     protoBody(t, "p"),
			wantUser: "p",
			wantType: "application/proto",
		},
		{
			name:     "json answers in json",
			subject:  loginSubject,
			header:   nats.Header{"Content-Type": {"application/json"}},
			body:     []byte(jsonBody),
			wantUser: "j",
			wantType: "application/json",
		},
		{
			name:     "header names are case insensitive",
			subject:  loginSubject,
			header:   nats.Header{"content-type": {"application/json; charset=utf-8"}},
			body:     []byte(jsonBody),
			wantUser: "j",
			wantType: "application/json",
		},
		{
			name:        "unknown content type",
			subject:     loginSubject,
			header:      nats.Header{"Content-Type": {"application/xml"}},
			body:        []byte("<x/>"),
			wantCode:    "invalid_argument",
			wantMessage: "unsupported content type",
		},
		{
			name:        "compressed request",
			subject:     loginSubject,
			header:      nats.Header{"Content-Encoding": {"gzip"}},
			body:        protoBody(t, "p"),
			wantCode:    "unimplemented",
			wantMessage: "unknown compression",
		},
		{
			name:        "identity encoding is accepted",
			subject:     loginSubject,
			header:      nats.Header{"Content-Encoding": {"identity"}},
			body:        protoBody(t, "p"),
			wantUser:    "p",
			wantType:    "application/proto",
			wantMessage: "",
		},
		{
			name:        "body that is not a message",
			subject:     loginSubject,
			body:        []byte{0xff, 0xff, 0xff},
			wantCode:    "invalid_argument",
			wantMessage: "unmarshal request",
		},
		{
			name:        "unknown method of a known service",
			subject:     "rpc.schema.v1.AuthService.Nope",
			body:        protoBody(t, "p"),
			wantCode:    "unimplemented",
			wantMessage: `"/schema.v1.AuthService/Nope"`,
		},
		{
			name:        "timeout with letters",
			subject:     loginSubject,
			header:      nats.Header{"Connect-Timeout-Ms": {"10s"}},
			body:        protoBody(t, "p"),
			wantCode:    "invalid_argument",
			wantMessage: "non-digit",
		},
		{
			name:        "timeout of eleven digits",
			subject:     loginSubject,
			header:      nats.Header{"Connect-Timeout-Ms": {"10000000000"}},
			body:        protoBody(t, "p"),
			wantCode:    "invalid_argument",
			wantMessage: "parse timeout",
		},
		{
			// Ten digits overflow a 32-bit millisecond count; it must not wrap
			// into a past deadline on 386 and arm.
			name:     "timeout of ten digits does not wrap",
			subject:  loginSubject,
			header:   nats.Header{"Connect-Timeout-Ms": {"9999999999"}},
			body:     protoBody(t, "p"),
			wantUser: "p",
			wantType: "application/proto",
		},
		{
			name:        "timeout of zero ends the call before it runs",
			subject:     loginSubject,
			header:      nats.Header{"Connect-Timeout-Ms": {"0"}},
			body:        protoBody(t, "p"),
			wantCode:    "deadline_exceeded",
			wantMessage: "",
		},
	}
	var runs atomic.Int32
	h := start(t, setup{login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
		runs.Add(1)
		return echo(ctx, req)
	}})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := runs.Load()
			reply := h.raw(t, tt.subject, tt.header, tt.body)

			if tt.wantCode != "" {
				code, msg := errorOf(t, reply)
				if code != tt.wantCode || !strings.Contains(msg, tt.wantMessage) {
					t.Fatalf("error = %s %q, want %s containing %q", code, msg, tt.wantCode, tt.wantMessage)
				}
				if got := reply.Header.Get("Content-Type"); got != "application/json" {
					t.Fatalf("error Content-Type = %q, want application/json", got)
				}
				if runs.Load() != before {
					t.Fatal("a failed request reached the handler")
				}
				return
			}
			if got := reply.Header.Get("Content-Type"); got != tt.wantType {
				t.Fatalf("Content-Type = %q, want %q", got, tt.wantType)
			}
			var resp v1.LoginResponse
			var err error
			if tt.wantType == "application/json" {
				err = protojson.Unmarshal(reply.Data, &resp)
			} else {
				err = proto.Unmarshal(reply.Data, &resp)
			}
			if err != nil || resp.GetUsername() != tt.wantUser {
				t.Fatalf("response = %v (%v), want username %q", &resp, err, tt.wantUser)
			}
		})
	}
}

// TestNoResponders covers calls that no server answers.
func TestNoResponders(t *testing.T) {
	h := start(t, setup{})
	tests := []struct {
		name string
		call func(ctx context.Context) error
	}{
		{"unknown service", func(ctx context.Context) error {
			_, err := schemav1connect.NewUserServiceClient(connect.NewClient(natsrpc.NewTransport(h.nc, h.cfg))).ListUsers(ctx, &v1.ListUsersRequest{})
			return err
		}},
		{"other prefix", func(ctx context.Context) error {
			cfg := h.cfg
			cfg.Prefix = "elsewhere"
			_, err := schemav1connect.NewAuthServiceClient(connect.NewClient(natsrpc.NewTransport(h.nc, cfg))).Login(ctx, &v1.LoginRequest{})
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.call(t.Context())
			cerr, ok := errors.AsType[*connect.Error](err)
			if !ok || cerr.Code() != connect.CodeUnavailable || !cerr.IsRemote() || !errors.Is(err, nats.ErrNoResponders) {
				t.Fatalf("err = %v, want a remote unavailable error caused by no responders", err)
			}
		})
	}
}

func TestStreamingIsUnimplemented(t *testing.T) {
	h := start(t, setup{})
	tests := []struct {
		name string
		typ  connect.StreamType
	}{
		{"client stream", connect.StreamTypeClient},
		{"server stream", connect.StreamTypeServer},
		{"bidi stream", connect.StreamTypeBidi},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := connect.Spec{Procedure: schemav1connect.AuthServiceLoginProcedure, StreamType: tt.typ}
			_, err := connect.NewClient(natsrpc.NewTransport(h.nc, h.cfg)).CallClientStream(t.Context(), spec)
			if got := connect.CodeOf(err); got != connect.CodeUnimplemented {
				t.Fatalf("client err = %v, want unimplemented", err)
			}
		})
	}

	// A streaming procedure registered on the server is refused by the
	// subscription, before it is queued.
	t.Run("server side", func(t *testing.T) {
		var ran bool
		server := rpc.NewServer(rpc.Config{})
		server.Register(connect.Method{
			Spec: connect.Spec{Procedure: "/test.Stream/Watch", StreamType: connect.StreamTypeServer},
			Handler: func(context.Context, connect.Spec, connect.ServerStream) error {
				ran = true
				return nil
			},
		})
		h := start(t, setup{server: server})
		reply := h.raw(t, "rpc.test.Stream.Watch", nil, nil)
		code, msg := errorOf(t, reply)
		if code != "unimplemented" || !strings.Contains(msg, "unary calls only") || ran {
			t.Fatalf("reply = %s %q (handler ran: %v), want unimplemented, unary only", code, msg, ran)
		}
	})
}

func TestRequestLimit(t *testing.T) {
	const limit = 1 << 10
	// A message with a username of n bytes is n+3 bytes: tag, a two byte
	// length and the string, for the sizes used here.
	tests := []struct {
		name     string
		username int
		wantCode connect.Code // 0: success
	}{
		{"small", 10, 0},
		{"at the limit", limit - 3, 0},
		{"over the limit", limit - 2, connect.CodeResourceExhausted},
		{"far over the limit", 8 * limit, connect.CodeResourceExhausted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var runs int
			var mu sync.Mutex
			h := start(t, setup{
				cfg: natsrpc.Config{MaxRequestBytes: limit},
				login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
					mu.Lock()
					runs++
					mu.Unlock()
					return echo(ctx, req)
				},
			})
			resp, err := h.client.Login(t.Context(), &v1.LoginRequest{Username: strings.Repeat("a", tt.username)})
			mu.Lock()
			defer mu.Unlock()
			if tt.wantCode == 0 {
				if err != nil || len(resp.GetUsername()) != tt.username {
					t.Fatalf("Login err = %v", err)
				}
				return
			}
			if got := connect.CodeOf(err); got != tt.wantCode || runs != 0 {
				t.Fatalf("Login err = %v (handler ran %d times), want code %v and no run", err, runs, tt.wantCode)
			}
		})
	}
}

func TestDefaultRequestLimitMatchesHTTP(t *testing.T) {
	var runs int
	var mu sync.Mutex
	h := start(t, setup{login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
		mu.Lock()
		runs++
		mu.Unlock()
		return echo(ctx, req)
	}})
	_, err := h.client.Login(t.Context(), &v1.LoginRequest{Username: strings.Repeat("a", rpc.DefaultMaxRequestBytes)})
	mu.Lock()
	defer mu.Unlock()
	if connect.CodeOf(err) != connect.CodeResourceExhausted || runs != 0 {
		t.Fatalf("err = %v (handler ran %d times), want resource_exhausted", err, runs)
	}
}

// TestResponseLimit has a handler build a reply that no NATS message can hold.
func TestResponseLimit(t *testing.T) {
	h := start(t, setup{login: func(context.Context, *v1.LoginRequest) (*v1.LoginResponse, error) {
		return &v1.LoginResponse{Username: strings.Repeat("a", overMaxPayload)}, nil
	}})
	_, err := h.client.Login(t.Context(), &v1.LoginRequest{})
	if got := connect.CodeOf(err); got != connect.CodeResourceExhausted {
		t.Fatalf("err = %v, want resource_exhausted", err)
	}
}

// overMaxPayload is more than the max_payload of the test server (1 MiB).
const overMaxPayload = 2 << 20

func TestDeadlines(t *testing.T) {
	t.Run("the client deadline reaches the handler", func(t *testing.T) {
		var got time.Time
		h := start(t, setup{
			rpc: rpc.Config{CallTimeout: time.Hour}, // so the server's cap does not decide
			login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
				got, _ = ctx.Deadline()
				return echo(ctx, req)
			},
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		want, _ := ctx.Deadline()
		if _, err := h.client.Login(ctx, &v1.LoginRequest{}); err != nil {
			t.Fatal(err)
		}
		// The header has millisecond resolution and counts from arrival.
		if got.IsZero() || got.After(want.Add(time.Second)) || got.Before(want.Add(-time.Second)) {
			t.Fatalf("handler deadline = %v, want about %v", got, want)
		}
	})

	t.Run("a call without a deadline gets the client's call timeout", func(t *testing.T) {
		var got time.Time
		h := start(t, setup{
			cfg: natsrpc.Config{CallTimeout: 40 * time.Second},
			rpc: rpc.Config{CallTimeout: time.Hour}, // so the server's cap does not decide
			login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
				got, _ = ctx.Deadline()
				return echo(ctx, req)
			},
		})
		start := time.Now()
		if _, err := h.client.Login(context.Background(), &v1.LoginRequest{}); err != nil {
			t.Fatal(err)
		}
		if d := got.Sub(start); d < 39*time.Second || d > 41*time.Second {
			t.Fatalf("handler deadline in %v, want about 40s", d)
		}
	})

	block := func(ctx context.Context, _ *v1.LoginRequest) (*v1.LoginResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	t.Run("the server cap ends a call the client would wait for", func(t *testing.T) {
		h := start(t, setup{rpc: rpc.Config{CallTimeout: 50 * time.Millisecond}, login: block})
		ctx, cancel := context.WithTimeout(t.Context(), hangGuard) // only a hang guard
		defer cancel()
		_, err := h.client.Login(ctx, &v1.LoginRequest{})
		cerr, ok := errors.AsType[*connect.Error](err)
		if !ok || cerr.Code() != connect.CodeDeadlineExceeded || cerr.Message() != "" {
			t.Fatalf("err = %v, want the server's deadline_exceeded without message", err)
		}
		if ctx.Err() != nil {
			t.Fatal("the call lasted as long as the client's own deadline")
		}
	})
	t.Run("a shorter client deadline wins over the cap", func(t *testing.T) {
		h := start(t, setup{login: block})
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		_, err := h.client.Login(ctx, &v1.LoginRequest{})
		if got := connect.CodeOf(err); got != connect.CodeDeadlineExceeded {
			t.Fatalf("err = %v, want deadline_exceeded", err)
		}
	})
	t.Run("a cancelled context never leaves the client", func(t *testing.T) {
		var runs int
		var mu sync.Mutex
		h := start(t, setup{login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
			mu.Lock()
			runs++
			mu.Unlock()
			return echo(ctx, req)
		}})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := h.client.Login(ctx, &v1.LoginRequest{})
		mu.Lock()
		defer mu.Unlock()
		if got := connect.CodeOf(err); got != connect.CodeCanceled || runs != 0 {
			t.Fatalf("err = %v (handler ran %d times), want canceled and no run", err, runs)
		}
	})
}

// TestExpiredInQueue checks that a call whose time ran out while it waited for
// a worker is answered, and not run.
func TestExpiredInQueue(t *testing.T) {
	g := newGate()
	var mu sync.Mutex
	var ran []string
	h := start(t, setup{
		cfg: natsrpc.Config{Workers: 1},
		login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
			mu.Lock()
			ran = append(ran, req.GetUsername())
			mu.Unlock()
			return g.login(ctx, req)
		},
	})
	first := callAsync(h.client, t.Context(), "first")
	g.awaitStarted(t, 1)

	// The second request carries a one millisecond timeout and queues behind the
	// first. It is asked by hand so that its answer, not the client's own
	// deadline, ends the wait.
	type reply struct {
		msg *nats.Msg
		err error
	}
	second := make(chan reply, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), hangGuard)
		defer cancel()
		msg, err := h.nc.RequestMsgWithContext(ctx, &nats.Msg{
			Subject: loginSubject,
			Header:  nats.Header{"Connect-Timeout-Ms": {"1"}},
			Data:    protoBody(t, "second"),
		})
		second <- reply{msg, err}
	}()
	awaitRequests(t, h.server.Service(), 2)
	// The request arrived before awaitRequests saw it, so its millisecond is
	// over once one has passed since.
	seen := time.Now()
	for time.Since(seen) < 2*time.Millisecond {
		runtime.Gosched() // a clock check, not a wait for an event
	}
	close(g.release)

	r := <-second
	if r.err != nil {
		t.Fatalf("second request: %v", r.err)
	}
	code, _ := errorOf(t, r.msg)
	if code != "deadline_exceeded" {
		t.Fatalf("second call code = %s, want deadline_exceeded", code)
	}
	if f := await(t, first); f.err != nil {
		t.Fatalf("first call: %v", f.err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(ran, []string{"first"}) {
		t.Fatalf("handlers ran for %v, want only first", ran)
	}
}

// TestWorkers checks that calls run side by side, which one subscription could
// not do alone, and that calls past the workers wait or are refused.
func TestWorkers(t *testing.T) {
	t.Run("run concurrently", func(t *testing.T) {
		const n = 4
		g := newGate()
		h := start(t, setup{cfg: natsrpc.Config{Workers: n}, login: g.login})
		results := make([]<-chan result, n)
		for i := range results {
			results[i] = callAsync(h.client, t.Context(), strconv.Itoa(i))
		}
		g.awaitStarted(t, n) // all in their handlers at once
		close(g.release)
		for i, ch := range results {
			if r := await(t, ch); r.err != nil || r.resp.GetUsername() != strconv.Itoa(i) {
				t.Fatalf("call %d = %v, %v", i, r.resp, r.err)
			}
		}
	})

	t.Run("more calls than workers all complete", func(t *testing.T) {
		const n = 64
		h := start(t, setup{cfg: natsrpc.Config{Workers: 2, QueueSize: n}})
		results := make([]<-chan result, n)
		for i := range results {
			results[i] = callAsync(h.client, t.Context(), strconv.Itoa(i))
		}
		for i, ch := range results {
			if r := await(t, ch); r.err != nil || r.resp.GetUsername() != strconv.Itoa(i) {
				t.Fatalf("call %d = %v, %v", i, r.resp, r.err)
			}
		}
	})

	t.Run("a full queue refuses", func(t *testing.T) {
		g := newGate()
		h := start(t, setup{cfg: natsrpc.Config{Workers: 1, QueueSize: 1}, login: g.login})
		first := callAsync(h.client, t.Context(), "first")
		g.awaitStarted(t, 1)
		second := callAsync(h.client, t.Context(), "second")
		awaitRequests(t, h.server.Service(), 2)

		_, err := h.client.Login(t.Context(), &v1.LoginRequest{Username: "third"})
		cerr, ok := errors.AsType[*connect.Error](err)
		if !ok || cerr.Code() != connect.CodeUnavailable || cerr.Message() != "server is busy" {
			t.Fatalf("third call err = %v, want unavailable: server is busy", err)
		}
		close(g.release)
		for name, ch := range map[string]<-chan result{"first": first, "second": second} {
			if r := await(t, ch); r.err != nil || r.resp.GetUsername() != name {
				t.Fatalf("%s call = %v, %v", name, r.resp, r.err)
			}
		}
	})
}

// TestPanicIsContained checks that a panic in a handler answers its caller
// without its value, and that the worker goes on.
func TestPanicIsContained(t *testing.T) {
	const secret = "db password hunter2"
	h := start(t, setup{cfg: natsrpc.Config{Workers: 1}, login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
		if req.GetUsername() == "panic" {
			panic(secret)
		}
		return echo(ctx, req)
	}})
	_, err := h.client.Login(t.Context(), &v1.LoginRequest{Username: "panic"})
	cerr, ok := errors.AsType[*connect.Error](err)
	if !ok || cerr.Code() != connect.CodeInternal || cerr.Message() != "" || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v, want internal with no message", err)
	}
	// The only worker survived.
	resp, err := h.client.Login(t.Context(), &v1.LoginRequest{Username: "after"})
	if err != nil || resp.GetUsername() != "after" {
		t.Fatalf("call after the panic = %v, %v", resp, err)
	}
}

func TestShutdown(t *testing.T) {
	t.Run("queued calls are answered unavailable", func(t *testing.T) {
		g := newGate()
		h := start(t, setup{cfg: natsrpc.Config{Workers: 1, QueueSize: 1}, login: g.login})
		first := callAsync(h.client, t.Context(), "first")
		g.awaitStarted(t, 1)
		second := callAsync(h.client, t.Context(), "second")
		awaitRequests(t, h.server.Service(), 2)

		h.stop(t) // cancels the running call too

		r := await(t, second)
		cerr, ok := errors.AsType[*connect.Error](r.err)
		if !ok || cerr.Code() != connect.CodeUnavailable || cerr.Message() != "server is shutting down" {
			t.Fatalf("queued call err = %v, want unavailable: server is shutting down", r.err)
		}
		if r := await(t, first); connect.CodeOf(r.err) != connect.CodeCanceled {
			t.Fatalf("running call err = %v, want canceled", r.err)
		}

		// Nobody serves the subject any more, and Start does not run again.
		_, err := h.client.Login(t.Context(), &v1.LoginRequest{})
		if !errors.Is(err, nats.ErrNoResponders) {
			t.Fatalf("call after shutdown err = %v, want no responders", err)
		}
		if err := h.server.Start(t.Context()); !errors.Is(err, natsrpc.ErrClosed) {
			t.Fatalf("Start after shutdown = %v, want ErrClosed", err)
		}
	})

	t.Run("close is idempotent", func(t *testing.T) {
		h := start(t, setup{noWorker: true})
		for range 2 {
			if err := h.server.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
		}
	})
}

// TestNoWorkerQueues shows that requests wait for Start rather than failing.
func TestNoWorkerQueues(t *testing.T) {
	h := start(t, setup{noWorker: true})
	pending := callAsync(h.client, t.Context(), "early")
	awaitRequests(t, h.server.Service(), 1)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.server.Start(ctx) }()
	if r := await(t, pending); r.err != nil || r.resp.GetUsername() != "early" {
		t.Fatalf("queued call = %v, %v", r.resp, r.err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Start = %v, want nil", err)
	}
}

// TestIdentity checks where the identity nats-server vouches for ends up, and
// that it is not call metadata.
func TestIdentity(t *testing.T) {
	type seen struct {
		info   *natsrpc.ServerInfo
		header []string
	}
	tests := []struct {
		name     string
		header   nats.Header
		wantInfo *natsrpc.RequestInfo
	}{
		{name: "none", header: nil},
		{
			name: "vouched",
			header: nats.Header{"Nats-Request-Info": {
				`{"acc":"OPER","user":"UABC","name":"alice","tags":["role:admin","session:1"],"kind":"Client","id":7}`,
			}},
			wantInfo: &natsrpc.RequestInfo{Account: "OPER", User: "UABC", Name: "alice", Tags: []string{"role:admin", "session:1"}, Kind: "Client", ID: 7},
		},
		{name: "unparsable is no identity", header: nats.Header{"Nats-Request-Info": {"{not json"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := make(chan seen, 1)
			spy := func(next connect.ServerFunc) connect.ServerFunc {
				return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
					info, ok := natsrpc.InfoFromContext(ctx)
					call, _ := connect.CallInfoForServerContext(ctx)
					if !ok {
						t.Error("InfoFromContext reports a NATS call as not one")
					}
					got <- seen{info: info, header: call.RequestHeader().Values("Nats-Request-Info")}
					return next(ctx, spec, stream)
				}
			}
			h := start(t, setup{rpc: rpc.Config{Interceptors: []connect.ServerInterceptor{spy}}})
			h.raw(t, loginSubject, tt.header, protoBody(t, "x"))
			s := <-got
			if s.info.Subject != loginSubject {
				t.Fatalf("Subject = %q, want %q", s.info.Subject, loginSubject)
			}
			if tt.wantInfo == nil && s.info.RequestInfo != nil {
				t.Fatalf("RequestInfo = %+v, want none", s.info.RequestInfo)
			}
			if tt.wantInfo != nil {
				if s.info.RequestInfo == nil || !slices.Equal(s.info.RequestInfo.Tags, tt.wantInfo.Tags) {
					t.Fatalf("RequestInfo = %+v, want %+v", s.info.RequestInfo, tt.wantInfo)
				}
				if got := *s.info.RequestInfo; got.Account != tt.wantInfo.Account || got.User != tt.wantInfo.User || got.Name != tt.wantInfo.Name || got.Kind != tt.wantInfo.Kind || got.ID != tt.wantInfo.ID {
					t.Fatalf("RequestInfo = %+v, want %+v", got, *tt.wantInfo)
				}
			}
			if len(s.header) != 0 {
				t.Fatalf("Nats-Request-Info is in the call's metadata: %v", s.header)
			}
		})
	}

	t.Run("outside NATS", func(t *testing.T) {
		if _, ok := natsrpc.InfoFromContext(t.Context()); ok {
			t.Fatal("InfoFromContext of a plain context reports a NATS call")
		}
	})
}

// TestInterceptorRejectsBeforeDecoding shows an interceptor, the slot for a
// principal check, rules on a call before its message is decoded: a body that
// is not a message still gets the interceptor's verdict.
func TestInterceptorRejectsBeforeDecoding(t *testing.T) {
	deny := func(next connect.ServerFunc) connect.ServerFunc {
		return func(context.Context, connect.Spec, connect.ServerStream) error {
			return connect.NewError(connect.CodePermissionDenied, "no principal")
		}
	}
	h := start(t, setup{rpc: rpc.Config{Interceptors: []connect.ServerInterceptor{deny}}})
	code, msg := errorOf(t, h.raw(t, loginSubject, nil, []byte{0xff, 0xff}))
	if code != "permission_denied" || msg != "no principal" {
		t.Fatalf("reply = %s %q, want permission_denied: no principal", code, msg)
	}
}

// TestJSONClient calls with the JSON codec, as a human debugging would.
func TestJSONClient(t *testing.T) {
	h := start(t, setup{})
	cfg := h.cfg
	cfg.Codec = h.cfg.Codecs[1]
	if cfg.Codec.Name() != "json" {
		t.Fatalf("second codec is %s, want json", cfg.Codec.Name())
	}
	client := schemav1connect.NewAuthServiceClient(connect.NewClient(natsrpc.NewTransport(h.nc, cfg)))
	resp, err := client.Login(t.Context(), &v1.LoginRequest{Username: "json"})
	if err != nil || resp.GetUsername() != "json" {
		t.Fatalf("Login = %v, %v", resp, err)
	}
}

// TestBinaryOnly checks the server refuses a codec it was not given.
func TestBinaryOnly(t *testing.T) {
	cfg := natsrpc.DefaultConfig()
	h := start(t, setup{cfg: natsrpc.Config{Codecs: cfg.Codecs[:1]}})
	code, _ := errorOf(t, h.raw(t, loginSubject, nats.Header{"Content-Type": {"application/json"}}, []byte(`{}`)))
	if code != "invalid_argument" {
		t.Fatalf("code = %s, want invalid_argument", code)
	}
}

// TestCallInfo checks what the client's CallInfo reports after a call.
func TestCallInfo(t *testing.T) {
	h := start(t, setup{login: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
		call, _ := connect.CallInfoForServerContext(ctx)
		if call.Protocol != connect.ProtocolNameConnect || call.Codec != "proto" || call.Spec.Procedure != schemav1connect.AuthServiceLoginProcedure {
			t.Errorf("server CallInfo = %+v", call)
		}
		return echo(ctx, req)
	}})
	ctx, info := connect.NewClientContext(t.Context())
	req := &v1.LoginRequest{Username: "stats"}
	if _, err := h.client.Login(ctx, req); err != nil {
		t.Fatal(err)
	}
	if info.Protocol != connect.ProtocolNameConnect || info.Codec != "proto" || info.Spec.Procedure != schemav1connect.AuthServiceLoginProcedure {
		t.Fatalf("client CallInfo = %+v", info)
	}
	if want := proto.Size(req); info.SendStats.Size != want || info.ReceiveStats.Size != want {
		t.Fatalf("stats = %+v / %+v, want %d bytes each way", info.SendStats, info.ReceiveStats, want)
	}
}
