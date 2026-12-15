package webui_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"

	"src.kyanite.computer/core/webui"
)

func adminChecker(u, p string) (v1.UserRole, bool) {
	if u == "admin" && p == "admin" {
		return v1.UserRole_USER_ROLE_ADMIN, true
	}
	return v1.UserRole_USER_ROLE_UNSPECIFIED, false
}

// newAuthClient serves a fresh AuthHandler at the same-origin /api/connect base
// the SPA uses and returns a generated client for it. The client has no cookie
// jar; tests drive the cookie manually to prove Set-Cookie / Cookie round-trips.
func newAuthClient(t *testing.T) schemav1connect.AuthServiceClient {
	t.Helper()
	srv := httptest.NewServer(webui.Handler(webui.NewAuthHandler(adminChecker), nil))
	t.Cleanup(srv.Close)
	return schemav1connect.NewAuthServiceClient(connect.NewClient(
		connecthttp.NewTransport(srv.Client(), srv.URL+"/api/connect"),
	))
}

// withCookie returns a context whose call sends c as the Cookie header.
func withCookie(ctx context.Context, c *http.Cookie) context.Context {
	ctx, info := connect.NewClientContext(ctx)
	info.RequestHeader().Set("Cookie", c.String())
	return ctx
}

// setCookieOf returns the parsed Set-Cookie of a completed call.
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

func TestAuthHandlerSessionLifecycle(t *testing.T) {
	client := newAuthClient(t)

	ctx, info := connect.NewClientContext(context.Background())
	login, err := client.Login(ctx, &v1.LoginRequest{Username: "admin", Password: "admin"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if login.GetAccessToken() == "" {
		t.Fatal("empty access token")
	}
	if login.GetUsername() != "admin" || login.GetRole() != v1.UserRole_USER_ROLE_ADMIN {
		t.Fatalf("Login user = %q/%v", login.GetUsername(), login.GetRole())
	}
	cookie := setCookieOf(t, info)
	if cookie.Name != "__Host-facet_session" || cookie.Value == "" ||
		cookie.Path != "/" || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie = %+v", cookie)
	}

	// GetCurrentUser with the cookie restores the session.
	cur, err := client.GetCurrentUser(withCookie(context.Background(), cookie), &v1.GetCurrentUserRequest{})
	if err != nil {
		t.Fatalf("GetCurrentUser: %v", err)
	}
	if cur.GetUsername() != "admin" || cur.GetRole() != v1.UserRole_USER_ROLE_ADMIN {
		t.Fatalf("restored user = %q/%v", cur.GetUsername(), cur.GetRole())
	}
	if cur.GetAccessToken() == "" || cur.GetAccessToken() == login.GetAccessToken() {
		t.Fatal("GetCurrentUser did not re-mint a fresh access token")
	}

	// Logout expires the cookie and revokes the session server-side.
	ctx, info = connect.NewClientContext(context.Background())
	info.RequestHeader().Set("Cookie", cookie.String())
	if _, err := client.Logout(ctx, &v1.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if expired := setCookieOf(t, info); expired.Name != cookie.Name || expired.Value != "" || expired.MaxAge != -1 {
		t.Fatalf("Logout cookie = %+v, want %s expired", expired, cookie.Name)
	}
	_, err = client.GetCurrentUser(withCookie(context.Background(), cookie), &v1.GetCurrentUserRequest{})
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("GetCurrentUser after Logout code = %v (err %v), want Unauthenticated", got, err)
	}
}

func TestAuthHandlerUnauthenticated(t *testing.T) {
	tests := []struct {
		name string
		call func(ctx context.Context, c schemav1connect.AuthServiceClient) error
		ctx  func(ctx context.Context) context.Context
	}{
		{
			name: "login bad password",
			call: func(ctx context.Context, c schemav1connect.AuthServiceClient) error {
				_, err := c.Login(ctx, &v1.LoginRequest{Username: "admin", Password: "nope"})
				return err
			},
		},
		{
			name: "login unknown user",
			call: func(ctx context.Context, c schemav1connect.AuthServiceClient) error {
				_, err := c.Login(ctx, &v1.LoginRequest{Username: "ghost", Password: "admin"})
				return err
			},
		},
		{
			name: "get current user without cookie",
			call: func(ctx context.Context, c schemav1connect.AuthServiceClient) error {
				_, err := c.GetCurrentUser(ctx, &v1.GetCurrentUserRequest{})
				return err
			},
		},
		{
			name: "get current user with unknown session",
			ctx: func(ctx context.Context) context.Context {
				return withCookie(ctx, &http.Cookie{Name: "__Host-facet_session", Value: "deadbeef"})
			},
			call: func(ctx context.Context, c schemav1connect.AuthServiceClient) error {
				_, err := c.GetCurrentUser(ctx, &v1.GetCurrentUserRequest{})
				return err
			},
		},
		{
			name: "get current user with empty session cookie",
			ctx: func(ctx context.Context) context.Context {
				return withCookie(ctx, &http.Cookie{Name: "__Host-facet_session"})
			},
			call: func(ctx context.Context, c schemav1connect.AuthServiceClient) error {
				_, err := c.GetCurrentUser(ctx, &v1.GetCurrentUserRequest{})
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.ctx != nil {
				ctx = tt.ctx(ctx)
			}
			err := tt.call(ctx, newAuthClient(t))
			if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
				t.Fatalf("code = %v (err %v), want Unauthenticated", got, err)
			}
		})
	}
}

func TestAuthHandlerUnimplemented(t *testing.T) {
	_, err := newAuthClient(t).ChangePassword(context.Background(), &v1.ChangePasswordRequest{})
	if got := connect.CodeOf(err); got != connect.CodeUnimplemented {
		t.Fatalf("ChangePassword code = %v (err %v), want Unimplemented", got, err)
	}
}
