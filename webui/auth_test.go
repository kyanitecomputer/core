package webui_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"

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

// login signs in as admin and returns the session cookie id.
func login(t *testing.T, client schemav1connect.AuthServiceClient) string {
	t.Helper()
	ctx, info := connect.NewClientContext(context.Background())
	if _, err := client.Login(ctx, &v1.LoginRequest{Username: "admin", Password: "admin"}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	return setCookieOf(t, info).Value
}

func TestLogin(t *testing.T) {
	tests := []struct {
		name     string
		username string
		password string
		wantCode connect.Code // 0: success
		wantMsg  string
	}{
		{name: "valid credentials", username: "admin", password: "admin"},
		{name: "wrong password", username: "admin", password: "nope", wantCode: connect.CodeUnauthenticated, wantMsg: "invalid credentials"},
		{name: "unknown user", username: "ghost", password: "admin", wantCode: connect.CodeUnauthenticated, wantMsg: "invalid credentials"},
		{name: "empty credentials", wantCode: connect.CodeUnauthenticated, wantMsg: "invalid credentials"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newInProcessClient(t, webui.NewAuthHandler(adminChecker))
			ctx, info := connect.NewClientContext(context.Background())
			resp, err := client.Login(ctx, &v1.LoginRequest{Username: tt.username, Password: tt.password})

			if tt.wantCode != 0 {
				cerr, ok := errors.AsType[*connect.Error](err)
				if !ok || cerr.Code() != tt.wantCode || cerr.Message() != tt.wantMsg {
					t.Fatalf("Login error = %v, want code %v message %q", err, tt.wantCode, tt.wantMsg)
				}
				if info.ResponseHeader().Has("Set-Cookie") {
					t.Fatal("failed Login set a cookie")
				}
				return
			}
			if err != nil {
				t.Fatalf("Login: %v", err)
			}
			if resp.GetAccessToken() == "" || resp.GetExpiresAt() == nil {
				t.Fatalf("Login response lacks a token or expiry: %v", resp)
			}
			if resp.GetUsername() != tt.username || resp.GetRole() != v1.UserRole_USER_ROLE_ADMIN {
				t.Fatalf("Login user = %q/%v", resp.GetUsername(), resp.GetRole())
			}
			c := setCookieOf(t, info)
			if c.Name != sessionCookieName || c.Value == "" || c.Path != "/" ||
				!c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 0 {
				t.Fatalf("session cookie = %+v", c)
			}
		})
	}
}

func TestGetCurrentUser(t *testing.T) {
	tests := []struct {
		name string
		// ctx builds the call context; id is a live session's cookie id.
		ctx      func(t *testing.T, client schemav1connect.AuthServiceClient, id string) context.Context
		wantCode connect.Code // 0: success
	}{
		{
			name: "valid session",
			ctx: func(_ *testing.T, _ schemav1connect.AuthServiceClient, id string) context.Context {
				return cookieCtx(id)
			},
		},
		{
			name: "no cookie",
			ctx: func(*testing.T, schemav1connect.AuthServiceClient, string) context.Context {
				return context.Background()
			},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name: "unknown session",
			ctx: func(*testing.T, schemav1connect.AuthServiceClient, string) context.Context {
				return cookieCtx("deadbeef")
			},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name: "empty session value",
			ctx: func(*testing.T, schemav1connect.AuthServiceClient, string) context.Context {
				return cookieCtx("")
			},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name: "other cookie name",
			ctx: func(_ *testing.T, _ schemav1connect.AuthServiceClient, id string) context.Context {
				ctx, info := connect.NewClientContext(context.Background())
				info.RequestHeader().Set("Cookie", (&http.Cookie{Name: "other", Value: id}).String())
				return ctx
			},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name: "session revoked by logout",
			ctx: func(t *testing.T, client schemav1connect.AuthServiceClient, id string) context.Context {
				if _, err := client.Logout(cookieCtx(id), &v1.LogoutRequest{}); err != nil {
					t.Fatalf("Logout: %v", err)
				}
				return cookieCtx(id)
			},
			wantCode: connect.CodeUnauthenticated,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newInProcessClient(t, webui.NewAuthHandler(adminChecker))
			id := login(t, client)
			cur, err := client.GetCurrentUser(tt.ctx(t, client, id), &v1.GetCurrentUserRequest{})

			if tt.wantCode != 0 {
				if got := connect.CodeOf(err); got != tt.wantCode {
					t.Fatalf("code = %v (err %v), want %v", got, err, tt.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetCurrentUser: %v", err)
			}
			if cur.GetUsername() != "admin" || cur.GetRole() != v1.UserRole_USER_ROLE_ADMIN || cur.GetAccessToken() == "" {
				t.Fatalf("GetCurrentUser = %v", cur)
			}
		})
	}
}

func TestLogout(t *testing.T) {
	tests := []struct {
		name string
		id   func(live string) string // cookie id sent; "" sends no cookie
	}{
		{name: "live session", id: func(live string) string { return live }},
		{name: "unknown session", id: func(string) string { return "deadbeef" }},
		{name: "no cookie", id: func(string) string { return "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newInProcessClient(t, webui.NewAuthHandler(adminChecker))
			live := login(t, client)

			ctx, info := newCall(tt.id(live))
			if _, err := client.Logout(ctx, &v1.LogoutRequest{}); err != nil {
				t.Fatalf("Logout: %v", err)
			}
			if c := setCookieOf(t, info); c.Name != sessionCookieName || c.Value != "" || c.MaxAge != -1 {
				t.Fatalf("Logout cookie = %+v, want %s expired", c, sessionCookieName)
			}

			// Only a logout of the live session revokes it.
			_, err := client.GetCurrentUser(cookieCtx(live), &v1.GetCurrentUserRequest{})
			revoked := tt.id(live) == live
			if revoked != (connect.CodeOf(err) == connect.CodeUnauthenticated) {
				t.Fatalf("GetCurrentUser after Logout err = %v, session revoked = %v", err, revoked)
			}
		})
	}
}

func TestAuthHandlerUnimplemented(t *testing.T) {
	client := newInProcessClient(t, webui.NewAuthHandler(adminChecker))
	ctx := context.Background()
	tests := []struct {
		name string
		call func() error
	}{
		{"ChangePassword", func() error { _, err := client.ChangePassword(ctx, &v1.ChangePasswordRequest{}); return err }},
		{"WebAuthnLoginBegin", func() error { _, err := client.WebAuthnLoginBegin(ctx, &v1.WebAuthnLoginBeginRequest{}); return err }},
		{"ListOIDCProviders", func() error { _, err := client.ListOIDCProviders(ctx, &v1.ListOIDCProvidersRequest{}); return err }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := connect.CodeOf(tt.call()); got != connect.CodeUnimplemented {
				t.Fatalf("code = %v, want Unimplemented", got)
			}
		})
	}
}

// failingReader stands in for a broken entropy source.
type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// TestAuthHandlerInternalErrors checks that an entropy failure reaches the
// client as a generic Internal error, while the server side keeps the cause.
func TestAuthHandlerInternalErrors(t *testing.T) {
	errEntropy := errors.New("entropy source on fire")
	tests := []struct {
		name string
		call func(client schemav1connect.AuthServiceClient, id string) error
	}{
		{"Login", func(c schemav1connect.AuthServiceClient, _ string) error {
			_, err := c.Login(context.Background(), &v1.LoginRequest{Username: "admin", Password: "admin"})
			return err
		}},
		{"GetCurrentUser", func(c schemav1connect.AuthServiceClient, id string) error {
			_, err := c.GetCurrentUser(cookieCtx(id), &v1.GetCurrentUserRequest{})
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := webui.NewAuthHandler(adminChecker)
			var recorded serverErrors
			client := newInProcessClient(t, h, recorded.interceptor())
			id := login(t, client)

			webui.SetEntropy(h, failingReader{errEntropy})
			err := tt.call(client, id)

			cerr, ok := errors.AsType[*connect.Error](err)
			if !ok || cerr.Code() != connect.CodeInternal || cerr.Message() != "could not generate token" {
				t.Fatalf("client error = %v, want Internal \"could not generate token\"", err)
			}
			if strings.Contains(err.Error(), errEntropy.Error()) {
				t.Fatalf("client error %q leaks the cause", err)
			}
			if got := recorded.last(t); !errors.Is(got, errEntropy) {
				t.Fatalf("server error %v does not wrap the cause", got)
			}
		})
	}
}
