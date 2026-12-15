// SPDX-License-Identifier: Apache-2.0 OR MIT

package webui_test

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"

	"src.kyanite.computer/core/rpc"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

const sessionCookieName = "__Host-facet_session"

// newInProcessClient serves h on a server built by rpc.NewServer and returns a
// generated client that calls it in-process: no listener, no HTTP. The
// interceptors wrap every call, after the call timeout cap.
func newInProcessClient(t *testing.T, h schemav1connect.AuthServiceHandler, interceptors ...connect.ServerInterceptor) schemav1connect.AuthServiceClient {
	t.Helper()
	server := rpc.NewServer(rpc.Config{Interceptors: interceptors}, rpc.Register(schemav1connect.RegisterAuthServiceHandler, h))
	return schemav1connect.NewAuthServiceClient(connect.NewClient(connectinprocess.New(server)))
}

// serverErrors records what the server side returned for each call, so tests
// can assert on the original error (cause included), which a client never sees.
type serverErrors struct {
	mu   sync.Mutex
	errs []error
}

func (s *serverErrors) interceptor() connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			err := next(ctx, spec, stream)
			s.mu.Lock()
			s.errs = append(s.errs, err)
			s.mu.Unlock()
			return err
		}
	}
}

func (s *serverErrors) last(t *testing.T) error {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.errs) == 0 {
		t.Fatal("server handled no call")
	}
	return s.errs[len(s.errs)-1]
}

// newCall returns a call context and its client CallInfo. A non-empty id is
// sent as the session cookie.
func newCall(id string) (context.Context, *connect.CallInfo) {
	ctx, info := connect.NewClientContext(context.Background())
	if id != "" {
		info.RequestHeader().Set("Cookie", (&http.Cookie{Name: sessionCookieName, Value: id}).String())
	}
	return ctx, info
}

// cookieCtx returns a call context that sends the session cookie id.
func cookieCtx(id string) context.Context {
	ctx, _ := newCall(id)
	return ctx
}

// setCookieOf parses the Set-Cookie header of a completed call.
func setCookieOf(t *testing.T, info *connect.CallInfo) *http.Cookie {
	t.Helper()
	raw := info.ResponseHeader().Get("Set-Cookie")
	if raw == "" {
		t.Fatal("response has no Set-Cookie")
	}
	c, err := http.ParseSetCookie(raw)
	if err != nil {
		t.Fatalf("ParseSetCookie(%q): %v", raw, err)
	}
	return c
}
