package webui_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"

	"src.kyanite.computer/core/rpc"
	"src.kyanite.computer/core/webui"
)

// newHTTPClient returns a generated client that calls base over HTTP.
func newHTTPClient(t *testing.T, srv *httptest.Server, base string) schemav1connect.AuthServiceClient {
	t.Helper()
	return schemav1connect.NewAuthServiceClient(connect.NewClient(
		connecthttp.NewTransport(srv.Client(), srv.URL+base),
	))
}

// TestHTTPMounting covers what only HTTP can get wrong: where the procedures
// are routed, and that headers survive the wire in both directions.
func TestHTTPMounting(t *testing.T) {
	assets := fstest.MapFS{"index.html": {Data: []byte("<html>spa</html>")}}
	tests := []struct {
		name    string
		handler func() http.Handler
		path    string
		want    int
	}{
		{
			name:    "Handler routes under /api/connect",
			handler: func() http.Handler { return webui.Handler(webui.NewAuthHandler(adminChecker), nil) },
			path:    "/api/connect/schema.v1.AuthService/Login",
			want:    http.StatusOK,
		},
		{
			name:    "Handler does not route at the root",
			handler: func() http.Handler { return webui.Handler(webui.NewAuthHandler(adminChecker), nil) },
			path:    "/schema.v1.AuthService/Login",
			want:    http.StatusNotFound,
		},
		{
			name:    "Handler with a SPA does not route at the root",
			handler: func() http.Handler { return webui.Handler(webui.NewAuthHandler(adminChecker), assets) },
			path:    "/schema.v1.AuthService/Login",
			want:    http.StatusMethodNotAllowed, // the POST falls through to the SPA handler
		},
		{
			name:    "an unknown procedure is not a page",
			handler: func() http.Handler { return webui.Handler(webui.NewAuthHandler(adminChecker), assets) },
			path:    "/api/connect/schema.v1.NodeService/Gone",
			want:    http.StatusNotFound,
		},
		{
			name:    "Handler without auth mounts nothing",
			handler: func() http.Handler { return webui.Handler(nil, nil) },
			path:    "/api/connect/schema.v1.AuthService/Login",
			want:    http.StatusNotFound,
		},
		{
			name:    "Mux routes at the root",
			handler: func() http.Handler { return webui.Mux(webui.NewAuthHandler(adminChecker)) },
			path:    "/schema.v1.AuthService/Login",
			want:    http.StatusOK,
		},
		{
			name: "NewHandler serves a prebuilt server",
			handler: func() http.Handler {
				return webui.NewHandler(rpc.NewServer(rpc.Config{}, rpc.Register[schemav1connect.AuthServiceHandler](schemav1connect.RegisterAuthServiceHandler, webui.NewAuthHandler(adminChecker))), nil)
			},
			path: "/api/connect/schema.v1.AuthService/Login",
			want: http.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler())
			t.Cleanup(srv.Close)
			resp := post(t, srv, tt.path, `{"username":"admin","password":"admin"}`, nil)
			if resp.status != tt.want {
				t.Fatalf("status = %d, want %d (body %.200s)", resp.status, tt.want, resp.body)
			}
		})
	}
}

// TestHTTPSessionCookie follows a session over real HTTP: the cookie reaches
// the client as a Set-Cookie header and its value comes back as Cookie.
func TestHTTPSessionCookie(t *testing.T) {
	srv := httptest.NewServer(webui.Handler(webui.NewAuthHandler(adminChecker), nil))
	t.Cleanup(srv.Close)
	client := newHTTPClient(t, srv, "/api/connect")

	ctx, info := newCall("")
	if _, err := client.Login(ctx, &v1.LoginRequest{Username: "admin", Password: "admin"}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	raw := info.ResponseHeader().Get("Set-Cookie")
	for _, attr := range []string{sessionCookieName + "=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(raw, attr) {
			t.Fatalf("Set-Cookie %q lacks %s", raw, attr)
		}
	}

	cur, err := client.GetCurrentUser(cookieCtx(setCookieOf(t, info).Value), &v1.GetCurrentUserRequest{})
	if err != nil {
		t.Fatalf("GetCurrentUser: %v", err)
	}
	if cur.GetUsername() != "admin" {
		t.Fatalf("GetCurrentUser username = %q", cur.GetUsername())
	}
}

// secret stands for internal detail that must never reach a client.
const secret = "db password hunter2"

// faultyAuth fails Login with a configured error.
type faultyAuth struct {
	schemav1connect.UnimplementedAuthServiceHandler
	err error
}

func (f faultyAuth) Login(context.Context, *v1.LoginRequest) (*v1.LoginResponse, error) {
	return nil, f.err
}

// TestErrorsDoNotLeakCauses asserts the same contract over both transports:
// only a *connect.Error built deliberately shows its message, and a cause
// attached with WithCause is never sent.
func TestErrorsDoNotLeakCauses(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode connect.Code
		wantMsg  string
	}{
		{
			name:     "plain error is masked",
			err:      errors.New(secret),
			wantCode: connect.CodeUnknown,
		},
		{
			name:     "deliberate error keeps its message",
			err:      connect.NewError(connect.CodePermissionDenied, "not allowed"),
			wantCode: connect.CodePermissionDenied,
			wantMsg:  "not allowed",
		},
		{
			name:     "cause is dropped",
			err:      connect.NewError(connect.CodeInternal, "internal error").WithCause(errors.New(secret)),
			wantCode: connect.CodeInternal,
			wantMsg:  "internal error",
		},
	}
	transports := []struct {
		name string
		new  func(t *testing.T, h schemav1connect.AuthServiceHandler) schemav1connect.AuthServiceClient
	}{
		{"in-process", func(t *testing.T, h schemav1connect.AuthServiceHandler) schemav1connect.AuthServiceClient {
			return newInProcessClient(t, h)
		}},
		{"http", func(t *testing.T, h schemav1connect.AuthServiceHandler) schemav1connect.AuthServiceClient {
			srv := httptest.NewServer(webui.Handler(h, nil))
			t.Cleanup(srv.Close)
			return newHTTPClient(t, srv, "/api/connect")
		}},
	}
	for _, tr := range transports {
		for _, tt := range tests {
			t.Run(tr.name+"/"+tt.name, func(t *testing.T) {
				_, err := tr.new(t, faultyAuth{err: tt.err}).Login(context.Background(), &v1.LoginRequest{})
				cerr, ok := errors.AsType[*connect.Error](err)
				if !ok || cerr.Code() != tt.wantCode || cerr.Message() != tt.wantMsg {
					t.Fatalf("error = %v, want code %v message %q", err, tt.wantCode, tt.wantMsg)
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error %q leaks the cause", err)
				}
				if cerr.Unwrap() != nil && strings.Contains(cerr.Unwrap().Error(), secret) {
					t.Fatalf("client error carries the cause %q", cerr.Unwrap())
				}
			})
		}
	}
}

type httpResult struct {
	status int
	header http.Header
	body   string
}

// post sends a Connect unary JSON request and returns the raw response.
func post(t *testing.T, srv *httptest.Server, path, body string, header map[string]string) httpResult {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return httpResult{status: resp.StatusCode, header: resp.Header, body: string(b)}
}
