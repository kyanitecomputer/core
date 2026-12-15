package webui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// sessionCookie is the HttpOnly refresh-cookie name. The __Host- prefix binds it
// to the exact origin over HTTPS with Path=/ and no Domain (per the facet
// contract §3.3).
const sessionCookie = "__Host-facet_session"

// accessTokenTTL is how long an issued access token is valid.
const accessTokenTTL = time.Hour

// CredentialChecker validates a username/password and returns the user's role.
// It is supplied by the target (e.g. from the config store); the auth handler
// owns only session/cookie mechanics, not the credential source.
type CredentialChecker func(username, password string) (role v1.UserRole, ok bool)

// AuthHandler is a minimal same-origin implementation of schema.v1.AuthService:
// password Login returns a short-lived access token in the body and sets an
// HttpOnly refresh cookie; GetCurrentUser re-mints the access token from the
// cookie (boot/reload survival); Logout clears it. Unimplemented RPCs
// (WebAuthn, OIDC, ChangePassword, …) return CodeUnimplemented via the embedded
// base.
//
// This is a pre-callout placeholder: the access token is an opaque random
// string that is not yet validated by the NATS auth-callout. Binding the token
// to the callout-minted NATS user (facet-auth-plan §3) is layered on later; the
// handler exists so the SPA login/session flow works same-origin today.
type AuthHandler struct {
	schemav1connect.UnimplementedAuthServiceHandler

	check   CredentialChecker
	entropy io.Reader // session and token randomness; crypto/rand in production

	mu       sync.Mutex
	sessions map[string]session // cookie id → session
}

type session struct {
	username string
	role     v1.UserRole
}

// NewAuthHandler builds an AuthHandler validating credentials with check.
func NewAuthHandler(check CredentialChecker) *AuthHandler {
	return &AuthHandler{check: check, entropy: rand.Reader, sessions: make(map[string]session)}
}

func (a *AuthHandler) randomID() (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(a.entropy, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// callInfo returns the server-side call metadata (request headers, response
// headers) for ctx. Every call dispatched through connect.Server carries it.
func callInfo(ctx context.Context) (*connect.CallInfo, error) {
	info, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeInternal, "missing call info")
	}
	return info, nil
}

// errRandom is the client-visible form of an entropy-source failure: a generic
// message, with the cause kept for server-side errors.Is/As and never sent.
func errRandom(err error) *connect.Error {
	return connect.NewError(connect.CodeInternal, "could not generate token").WithCause(err)
}

// Login validates credentials, creates a server-side session, sets the HttpOnly
// refresh cookie, and returns a fresh access token.
func (a *AuthHandler) Login(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	info, err := callInfo(ctx)
	if err != nil {
		return nil, err
	}
	role, ok := a.check(req.GetUsername(), req.GetPassword())
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, "invalid credentials")
	}
	id, err := a.randomID()
	if err != nil {
		return nil, errRandom(err)
	}
	a.mu.Lock()
	a.sessions[id] = session{username: req.GetUsername(), role: role}
	a.mu.Unlock()

	tok, err := a.randomID()
	if err != nil {
		return nil, errRandom(err)
	}
	setCookie(info.ResponseHeader(), (&http.Cookie{
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}).String())
	return &v1.LoginResponse{
		AccessToken: tok,
		ExpiresAt:   timestamppb.New(time.Now().Add(accessTokenTTL)),
		Username:    req.GetUsername(),
		Role:        role,
	}, nil
}

// GetCurrentUser re-mints an access token for the session named by the refresh
// cookie. Any failure maps to Unauthenticated so the SPA cleanly lands on login.
func (a *AuthHandler) GetCurrentUser(ctx context.Context, _ *v1.GetCurrentUserRequest) (*v1.GetCurrentUserResponse, error) {
	info, err := callInfo(ctx)
	if err != nil {
		return nil, err
	}
	s, ok := a.lookup(info.RequestHeader())
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, "no session")
	}
	tok, err := a.randomID()
	if err != nil {
		return nil, errRandom(err)
	}
	return &v1.GetCurrentUserResponse{
		Username:    s.username,
		Role:        s.role,
		AccessToken: tok,
		ExpiresAt:   timestamppb.New(time.Now().Add(accessTokenTTL)),
	}, nil
}

// Logout revokes the session server-side and expires the cookie.
func (a *AuthHandler) Logout(ctx context.Context, _ *v1.LogoutRequest) (*v1.LogoutResponse, error) {
	info, err := callInfo(ctx)
	if err != nil {
		return nil, err
	}
	if id, ok := cookieID(info.RequestHeader()); ok {
		a.mu.Lock()
		delete(a.sessions, id)
		a.mu.Unlock()
	}
	setCookie(info.ResponseHeader(), (&http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	}).String())
	return &v1.LogoutResponse{}, nil
}

func (a *AuthHandler) lookup(h *connect.Header) (session, bool) {
	id, ok := cookieID(h)
	if !ok {
		return session{}, false
	}
	a.mu.Lock()
	s, ok := a.sessions[id]
	a.mu.Unlock()
	return s, ok
}

// cookieID extracts the refresh-cookie value from request headers.
func cookieID(h *connect.Header) (string, bool) {
	r := &http.Request{Header: http.Header{"Cookie": h.Values("Cookie")}}
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return "", false
	}
	return c.Value, true
}

func setCookie(h *connect.Header, v string) { h.Add("Set-Cookie", v) }
