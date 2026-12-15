// SPDX-License-Identifier: Apache-2.0 OR MIT

package rpc_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"

	"src.kyanite.computer/core/rpc"
	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// auth is a configurable AuthService; Login runs fn.
type auth struct {
	schemav1connect.UnimplementedAuthServiceHandler
	fn func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error)
}

func (a auth) Login(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	return a.fn(ctx, req)
}

func echo(_ context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	return &v1.LoginResponse{Username: req.GetUsername()}, nil
}

func client(server *connect.Server) schemav1connect.AuthServiceClient {
	return schemav1connect.NewAuthServiceClient(connect.NewClient(connectinprocess.New(server)))
}

// authServer returns the Registrar that serves h as the AuthService.
func authServer(h schemav1connect.AuthServiceHandler) rpc.Registrar {
	return rpc.Register(schemav1connect.RegisterAuthServiceHandler, h)
}

// users answers ListUsers with a fixed user, so a second service can be told
// from the first.
type users struct {
	schemav1connect.UnimplementedUserServiceHandler
}

func (users) ListUsers(context.Context, *v1.ListUsersRequest) (*v1.ListUsersResponse, error) {
	return &v1.ListUsersResponse{Users: []*v1.User{{Username: "listed"}}}, nil
}

func TestNewServerRegistrars(t *testing.T) {
	var nilAuth schemav1connect.AuthServiceHandler
	tests := []struct {
		name       string
		registrars []rpc.Registrar
		wantLogin  connect.Code // 0: success
		wantList   connect.Code
	}{
		{
			name:       "registered service",
			registrars: []rpc.Registrar{authServer(auth{fn: echo})},
			wantList:   connect.CodeUnimplemented,
		},
		{
			name:       "nil service is unregistered",
			registrars: []rpc.Registrar{authServer(nilAuth)},
			wantLogin:  connect.CodeUnimplemented,
			wantList:   connect.CodeUnimplemented,
		},
		{
			name:       "no registrars",
			registrars: nil,
			wantLogin:  connect.CodeUnimplemented,
			wantList:   connect.CodeUnimplemented,
		},
		{
			name:       "nil registrar is skipped",
			registrars: []rpc.Registrar{nil, authServer(auth{fn: echo})},
			wantList:   connect.CodeUnimplemented,
		},
		{
			name: "several services",
			registrars: []rpc.Registrar{
				authServer(auth{fn: echo}),
				rpc.Register(schemav1connect.RegisterUserServiceHandler, schemav1connect.UserServiceHandler(users{})),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := connect.NewClient(connectinprocess.New(rpc.NewServer(rpc.Config{}, tt.registrars...)))
			_, err := schemav1connect.NewAuthServiceClient(conn).Login(context.Background(), &v1.LoginRequest{Username: "u"})
			if got := connect.CodeOf(err); (tt.wantLogin == 0 && err != nil) || (tt.wantLogin != 0 && got != tt.wantLogin) {
				t.Fatalf("Login err = %v, want code %v", err, tt.wantLogin)
			}
			_, err = schemav1connect.NewUserServiceClient(conn).ListUsers(context.Background(), &v1.ListUsersRequest{})
			if got := connect.CodeOf(err); (tt.wantList == 0 && err != nil) || (tt.wantList != 0 && got != tt.wantList) {
				t.Fatalf("ListUsers err = %v, want code %v", err, tt.wantList)
			}
		})
	}
}

func TestNewServerDuplicatePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("registering a service twice did not panic")
		}
	}()
	rpc.NewServer(rpc.Config{}, authServer(auth{fn: echo}), authServer(auth{fn: echo}))
}

func TestCallTimeoutCap(t *testing.T) {
	// The handler parks until its context ends, then reports why.
	block := func(ctx context.Context, _ *v1.LoginRequest) (*v1.LoginResponse, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	tests := []struct {
		name       string
		cap        time.Duration
		clientCtx  func() (context.Context, context.CancelFunc)
		wantCode   connect.Code
		wantWithin time.Duration
	}{
		{
			name: "cap ends a call with no client deadline",
			cap:  50 * time.Millisecond,
			clientCtx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 10*time.Second) // only a hang guard
			},
			wantCode:   connect.CodeDeadlineExceeded,
			wantWithin: 5 * time.Second,
		},
		{
			name: "cap shortens a longer client deadline",
			cap:  50 * time.Millisecond,
			clientCtx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 10*time.Second)
			},
			wantCode:   connect.CodeDeadlineExceeded,
			wantWithin: 5 * time.Second,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := rpc.NewServer(rpc.Config{CallTimeout: tt.cap}, authServer(auth{fn: block}))
			ctx, cancel := tt.clientCtx()
			defer cancel()
			start := time.Now()
			_, err := client(server).Login(ctx, &v1.LoginRequest{})
			if got := connect.CodeOf(err); got != tt.wantCode {
				t.Fatalf("code = %v (err %v), want %v", got, err, tt.wantCode)
			}
			if took := time.Since(start); took > tt.wantWithin {
				t.Fatalf("call took %v, want about the %v cap", took, tt.cap)
			}
		})
	}
}

func TestCallTimeoutDefault(t *testing.T) {
	var deadline time.Time
	probe := func(ctx context.Context, _ *v1.LoginRequest) (*v1.LoginResponse, error) {
		deadline, _ = ctx.Deadline()
		return &v1.LoginResponse{}, nil
	}
	start := time.Now()
	server := rpc.NewServer(rpc.Config{}, authServer(auth{fn: probe}))
	if _, err := client(server).Login(context.Background(), &v1.LoginRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := deadline.Sub(start); got < rpc.DefaultCallTimeout-time.Second || got > rpc.DefaultCallTimeout+time.Second {
		t.Fatalf("handler deadline in %v, want about %v", got, rpc.DefaultCallTimeout)
	}
}

// order records the sequence in which interceptors and the handler run.
type order struct {
	mu  sync.Mutex
	log []string
}

func (o *order) add(s string) {
	o.mu.Lock()
	o.log = append(o.log, s)
	o.mu.Unlock()
}

func (o *order) interceptor(name string, reject error) connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			o.add(name)
			if reject != nil {
				return reject
			}
			return next(ctx, spec, stream)
		}
	}
}

// TestInterceptors checks the slot a per-procedure principal check will use:
// configured interceptors wrap the handler in order, and one that rejects keeps
// the request from ever being decoded or handled.
func TestInterceptors(t *testing.T) {
	denied := connect.NewError(connect.CodeUnauthenticated, "no credentials")
	tests := []struct {
		name         string
		interceptors func(o *order) []connect.ServerInterceptor
		wantLog      []string
		wantCode     connect.Code // 0: success
	}{
		{
			name:         "none",
			interceptors: func(*order) []connect.ServerInterceptor { return nil },
			wantLog:      []string{"handler"},
		},
		{
			name: "run outermost first",
			interceptors: func(o *order) []connect.ServerInterceptor {
				return []connect.ServerInterceptor{o.interceptor("a", nil), o.interceptor("b", nil)}
			},
			wantLog: []string{"a", "b", "handler"},
		},
		{
			name: "rejection stops the call",
			interceptors: func(o *order) []connect.ServerInterceptor {
				return []connect.ServerInterceptor{o.interceptor("a", nil), o.interceptor("deny", denied), o.interceptor("b", nil)}
			},
			wantLog:  []string{"a", "deny"},
			wantCode: connect.CodeUnauthenticated,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var o order
			handler := auth{fn: func(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
				o.add("handler")
				return echo(ctx, req)
			}}
			server := rpc.NewServer(rpc.Config{Interceptors: tt.interceptors(&o)}, authServer(handler))
			_, err := client(server).Login(context.Background(), &v1.LoginRequest{})
			if got := connect.CodeOf(err); (tt.wantCode == 0 && err != nil) || (tt.wantCode != 0 && got != tt.wantCode) {
				t.Fatalf("err = %v, want code %v", err, tt.wantCode)
			}
			if tt.wantCode != 0 {
				if cerr, ok := errors.AsType[*connect.Error](err); !ok || cerr.Message() != denied.Message() {
					t.Fatalf("err = %v, want the interceptor's message", err)
				}
			}
			if !slices.Equal(o.log, tt.wantLog) {
				t.Fatalf("call order = %v, want %v", o.log, tt.wantLog)
			}
		})
	}
}
