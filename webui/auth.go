package webui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"src.kyanite.computer/core/identity"
	"src.kyanite.computer/core/session"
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

// Accounts are the accounts whose owners log in: an identity.Store. Its errors
// decide what a client is told.
type Accounts interface {
	Authenticate(name, password, source string) (identity.Account, error)
	ChangePassword(from, to string, by identity.Actor) error
}

// AuthHandler is a minimal same-origin implementation of schema.v1.AuthService:
// password Login returns a short-lived access token in the body and sets an
// HttpOnly refresh cookie; GetCurrentUser re-mints the access token from the
// cookie (boot/reload survival); Logout clears it. Unimplemented RPCs
// (WebAuthn, OIDC, …) return CodeUnimplemented via the embedded
// base.
//
// The cookie is the token of a session of the kind [session.Web], with the
// limits and timeouts of its table. A login ends the session of the cookie
// that came with it.
//
// This is a pre-callout placeholder: the access token is an opaque random
// string that is not yet validated by the NATS auth-callout. Binding the token
// to the callout-minted NATS user (facet-auth-plan §3) is layered on later; the
// handler exists so the SPA login/session flow works same-origin today.
type AuthHandler struct {
	schemav1connect.UnimplementedAuthServiceHandler

	login func(name, password, source string) (identity.Account, error)
	// change is nil where passwords cannot be changed.
	change   func(from, to string, by identity.Actor) error
	sessions *session.Table
	entropy  io.Reader // access token randomness; crypto/rand in production
}

// NewAuthHandler builds an AuthHandler validating credentials with check, with
// a session table of its own, whose sessions last 12 h whether used or not. It
// does not change passwords.
func NewAuthHandler(check CredentialChecker) *AuthHandler {
	accounts := &checkedAccounts{check: check}
	table, err := session.New(session.Config{Accounts: accounts})
	if err != nil {
		panic(err) // the defaults are valid
	}
	return &AuthHandler{login: accounts.login, sessions: table, entropy: rand.Reader}
}

// NewSessionAuthHandler builds an AuthHandler for accounts that keeps its
// sessions in table, which is one of the same accounts and which other surfaces
// may share.
func NewSessionAuthHandler(accounts Accounts, table *session.Table) *AuthHandler {
	return &AuthHandler{
		login: accounts.Authenticate, change: accounts.ChangePassword, sessions: table, entropy: rand.Reader,
	}
}

// accessToken returns a new access token.
func (a *AuthHandler) accessToken() (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(a.entropy, b[:]); err != nil {
		return "", connect.NewError(connect.CodeInternal, "could not generate token").WithCause(err)
	}
	return hex.EncodeToString(b[:]), nil
}

// expiry returns when an access token made now for s expires, which is no
// later than s does.
func expiry(s session.Session) *timestamppb.Timestamp {
	return timestamppb.New(time.Now().Add(min(accessTokenTTL, s.Left)))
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

// loginError is the client-visible form of a failed login. It does not tell
// which usernames exist.
func loginError(err error) *connect.Error {
	switch {
	case errors.Is(err, identity.ErrInvalidLogin), errors.Is(err, identity.ErrSuperseded):
		return connect.NewError(connect.CodeUnauthenticated, "invalid credentials")
	case errors.Is(err, identity.ErrThrottled):
		return connect.NewError(connect.CodeResourceExhausted, "too many failed logins, retry later")
	case errors.Is(err, identity.ErrBusy):
		return connect.NewError(connect.CodeUnavailable, "too many logins at once, retry later")
	}
	return connect.NewError(connect.CodeInternal, "could not check the credentials").WithCause(err)
}

// Login validates credentials, creates a server-side session in place of the one
// of the request's cookie, sets the HttpOnly refresh cookie, and returns a fresh
// access token. A failed login leaves the old session open.
func (a *AuthHandler) Login(ctx context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	info, err := callInfo(ctx)
	if err != nil {
		return nil, err
	}
	source := sourceOf(info)
	acc, err := a.login(req.GetUsername(), req.GetPassword(), source)
	if err != nil {
		return nil, loginError(err)
	}
	tok, err := a.accessToken()
	if err != nil {
		return nil, err
	}
	old, _ := cookieID(info.RequestHeader())
	s, id, err := a.sessions.Open(session.Login{Account: acc, Kind: session.Web, Source: source, Replaces: old})
	if err != nil {
		return nil, loginError(err)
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
		AccessToken:        tok,
		ExpiresAt:          expiry(s),
		Username:           acc.Name,
		Role:               userRole(acc.Role),
		MustChangePassword: acc.MustChange,
	}, nil
}

// GetCurrentUser re-mints an access token for the session named by the refresh
// cookie. Any failure maps to Unauthenticated so the SPA cleanly lands on login.
func (a *AuthHandler) GetCurrentUser(ctx context.Context, _ *v1.GetCurrentUserRequest) (*v1.GetCurrentUserResponse, error) {
	info, err := callInfo(ctx)
	if err != nil {
		return nil, err
	}
	s, acc, err := a.authenticate(info)
	if err != nil {
		return nil, err
	}
	tok, err := a.accessToken()
	if err != nil {
		return nil, err
	}
	return &v1.GetCurrentUserResponse{
		Username:           acc.Name,
		Role:               userRole(acc.Role),
		AccessToken:        tok,
		ExpiresAt:          expiry(s),
		MustChangePassword: acc.MustChange,
	}, nil
}

// ChangePassword gives the account of the session another password. The session
// stays, and the others of the account end. A wrong current password is
// PermissionDenied: Unauthenticated would tell the client that its session is
// over.
func (a *AuthHandler) ChangePassword(ctx context.Context, req *v1.ChangePasswordRequest) (*v1.ChangePasswordResponse, error) {
	if a.change == nil {
		return a.UnimplementedAuthServiceHandler.ChangePassword(ctx, req)
	}
	info, err := callInfo(ctx)
	if err != nil {
		return nil, err
	}
	s, acc, err := a.authenticate(info)
	if err != nil {
		return nil, err
	}
	err = a.change(req.GetCurrentPassword(), req.GetNewPassword(), identity.Actor{
		Name: acc.Name, Gen: acc.Gen, Source: sourceOf(info), Session: s.ID,
	})
	if err != nil {
		return nil, changeError(err)
	}
	return &v1.ChangePasswordResponse{}, nil
}

// changeError is the client-visible form of a failed change of a password.
func changeError(err error) *connect.Error {
	switch {
	case errors.Is(err, identity.ErrInvalidLogin):
		return connect.NewError(connect.CodePermissionDenied, "the current password is wrong")
	case errors.Is(err, identity.ErrInvalid):
		return connect.NewError(connect.CodeInvalidArgument, strings.TrimPrefix(err.Error(), identity.ErrInvalid.Error()+": "))
	case errors.Is(err, identity.ErrThrottled):
		return connect.NewError(connect.CodeResourceExhausted, "too many wrong passwords or changes, retry later")
	case errors.Is(err, identity.ErrBusy):
		return connect.NewError(connect.CodeUnavailable, "too many logins at once, retry later")
	case errors.Is(err, identity.ErrSuperseded):
		return connect.NewError(connect.CodeAborted, "the account changed meanwhile")
	}
	return connect.NewError(connect.CodeInternal, "could not change the password").WithCause(err)
}

// RequireSession returns the interceptor that keeps every service of a server
// from clients without a session, and from accounts that have to change their
// password first. What the AuthService offers to them it leaves alone. A call is
// a use of its session.
func (a *AuthHandler) RequireSession() connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			switch spec.Procedure {
			case schemav1connect.AuthServiceLoginProcedure,
				schemav1connect.AuthServiceLogoutProcedure,
				schemav1connect.AuthServiceGetCurrentUserProcedure,
				schemav1connect.AuthServiceChangePasswordProcedure,
				schemav1connect.AuthServiceListOIDCProvidersProcedure:
				return next(ctx, spec, stream)
			}
			info, err := callInfo(ctx)
			if err != nil {
				return err
			}
			_, acc, err := a.authenticate(info)
			if err != nil {
				return err
			}
			if acc.MustChange {
				return connect.NewError(connect.CodePermissionDenied, "the password must be changed first")
			}
			return next(ctx, spec, stream)
		}
	}
}

// authenticate returns the session of the cookie of a call, and its account.
func (a *AuthHandler) authenticate(info *connect.CallInfo) (session.Session, identity.Account, error) {
	id, _ := cookieID(info.RequestHeader())
	s, acc, ok := a.sessions.Authenticate(id, session.Web)
	if !ok {
		return session.Session{}, identity.Account{}, connect.NewError(connect.CodeUnauthenticated, "no session")
	}
	return s, acc, nil
}

// sourceOf returns the address that a call came from.
func sourceOf(info *connect.CallInfo) string {
	if host, _, err := net.SplitHostPort(info.PeerAddr); err == nil {
		return host
	}
	return info.PeerAddr
}

// Logout revokes the session server-side and expires the cookie.
func (a *AuthHandler) Logout(ctx context.Context, _ *v1.LogoutRequest) (*v1.LogoutResponse, error) {
	info, err := callInfo(ctx)
	if err != nil {
		return nil, err
	}
	if id, ok := cookieID(info.RequestHeader()); ok {
		a.sessions.EndToken(id, session.Web)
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
