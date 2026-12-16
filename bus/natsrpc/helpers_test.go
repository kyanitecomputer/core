// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package natsrpc_test

import (
	"context"
	"io"
	"log/slog"
	"runtime"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"

	"src.kyanite.computer/core/bus"
	"src.kyanite.computer/core/bus/natsrpc"
	"src.kyanite.computer/core/rpc"
	"src.kyanite.computer/core/testkit/natstest"
	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// hangGuard bounds a wait that should end at once; it decides no result.
const hangGuard = 10 * time.Second

// loginFn is the Login implementation of a test.
type loginFn func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error)

// auth is an AuthService whose Login runs fn.
type auth struct {
	schemav1connect.UnimplementedAuthServiceHandler
	fn loginFn
}

func (a auth) Login(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	return a.fn(ctx, req)
}

// echo answers with the username it was given.
func echo(_ context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	return &v1.LoginResponse{Username: req.GetUsername()}, nil
}

// harness is a NATS server with an rpc.Server served on it by a natsrpc.Server,
// and a generated client that calls it through natsrpc.Transport.
type harness struct {
	nats   *natstest.Server
	nc     *nats.Conn // the caller's connection
	server *natsrpc.Server
	client schemav1connect.AuthServiceClient
	cfg    natsrpc.Config
	stop   func(t *testing.T) // stops the server's workers and waits for Start
}

type setup struct {
	rpc      rpc.Config
	cfg      natsrpc.Config
	login    loginFn         // nil: echo
	server   *connect.Server // serve this instead of an AuthService
	noWorker bool            // do not Start the server
}

// start brings up the harness. The server is stopped, and its Start is
// checked to have returned nil, when the test ends.
func start(t *testing.T, s setup) *harness {
	t.Helper()
	if s.login == nil {
		s.login = echo
	}
	if s.cfg.Logger == nil {
		s.cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s.cfg.Normalize()

	srv := natstest.Start(t, natstest.Config{})
	conn, err := bus.Connect(bus.Options{Name: "rpc-server", InProcess: srv})
	if err != nil {
		t.Fatalf("bus.Connect: %v", err)
	}
	t.Cleanup(conn.Close)

	rpcServer := s.server
	if rpcServer == nil {
		rpcServer = rpc.NewServer(s.rpc, rpc.Register[schemav1connect.AuthServiceHandler](schemav1connect.RegisterAuthServiceHandler, auth{fn: s.login}))
	}
	server, err := natsrpc.New(conn, rpcServer, s.cfg)
	if err != nil {
		t.Fatalf("natsrpc.New: %v", err)
	}
	nc := srv.Connect(t, nats.CustomInboxPrefix("_INBOX_client"))
	h := &harness{
		nats:   srv,
		nc:     nc,
		server: server,
		client: schemav1connect.NewAuthServiceClient(connect.NewClient(natsrpc.NewTransport(nc, s.cfg))),
		cfg:    s.cfg,
	}
	if !s.noWorker {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- server.Start(ctx) }()
		h.stop = func(t *testing.T) {
			t.Helper()
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Start returned %v after cancel, want nil", err)
			}
			h.stop = func(*testing.T) {}
		}
		t.Cleanup(func() { h.stop(t) })
	}
	return h
}

// loginSubject is the subject of AuthService.Login under the default prefix.
const loginSubject = natsrpc.DefaultPrefix + ".schema.v1.AuthService.Login"

// raw sends a request by hand, as a client that is not this package would,
// and returns the reply.
func (h *harness) raw(t *testing.T, subject string, header nats.Header, body []byte) *nats.Msg {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), hangGuard)
	defer cancel()
	reply, err := h.nc.RequestMsgWithContext(ctx, &nats.Msg{Subject: subject, Header: header, Data: body})
	if err != nil {
		t.Fatalf("request %s: %v", subject, err)
	}
	return reply
}

// protoBody encodes a Login request as a client with the default codec does.
func protoBody(t *testing.T, username string) []byte {
	t.Helper()
	b, err := proto.Marshal(&v1.LoginRequest{Username: username})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// gate parks calls in their handler until released, and reports each arrival.
type gate struct {
	started chan string
	release chan struct{}
}

func newGate() *gate {
	return &gate{started: make(chan string, 64), release: make(chan struct{})}
}

// login is a loginFn that waits at the gate, or for the end of its context.
func (g *gate) login(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	g.started <- req.GetUsername()
	select {
	case <-g.release:
		return &v1.LoginResponse{Username: req.GetUsername()}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// awaitStarted blocks until n calls have arrived at the gate.
func (g *gate) awaitStarted(t *testing.T, n int) {
	t.Helper()
	for range n {
		select {
		case <-g.started:
		case <-time.After(hangGuard):
			t.Fatal("a call did not reach its handler")
		}
	}
}

// awaitRequests blocks until the micro service has seen n requests, which it
// counts once they are queued or refused.
func awaitRequests(t *testing.T, svc *bus.Service, n int) {
	t.Helper()
	deadline := time.Now().Add(hangGuard)
	for {
		total := 0
		for _, e := range svc.Stats().Endpoints {
			total += e.NumRequests
		}
		if total >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("service saw %d requests, want %d", total, n)
		}
		runtime.Gosched()
	}
}

// result is the outcome of a call made on another goroutine.
type result struct {
	resp *v1.LoginResponse
	err  error
}

// callAsync makes a Login call on a goroutine and returns its outcome channel.
func callAsync(ctx context.Context, client schemav1connect.AuthServiceClient, username string) <-chan result {
	ch := make(chan result, 1)
	go func() {
		resp, err := client.Login(ctx, &v1.LoginRequest{Username: username})
		ch <- result{resp, err}
	}()
	return ch
}

// await returns the outcome of a call made with callAsync.
func await(t *testing.T, ch <-chan result) result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(hangGuard):
		t.Fatal("call did not return")
		return result{}
	}
}
