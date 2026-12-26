// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package webui_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"

	"src.kyanite.computer/core/identity"
	"src.kyanite.computer/core/rpc"
	"src.kyanite.computer/core/session"
	"src.kyanite.computer/core/webui"
	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

const (
	oldPassword = "correct horse battery"
	newPassword = "another long passphrase"
)

// userService answers every call it gets.
type userService struct {
	schemav1connect.UnimplementedUserServiceHandler
}

func (userService) ListUsers(context.Context, *v1.ListUsersRequest) (*v1.ListUsersResponse, error) {
	return &v1.ListUsersResponse{}, nil
}

// clients returns clients of a server with the accounts of store, whose
// services other than the AuthService need a session.
func clients(t *testing.T, store *identity.Store) (schemav1connect.AuthServiceClient, schemav1connect.UserServiceClient) {
	t.Helper()
	table, err := session.New(session.Config{Accounts: store})
	if err != nil {
		t.Fatal(err)
	}
	h := webui.NewSessionAuthHandler(store, table)
	server := rpc.NewServer(rpc.Config{Interceptors: []connect.ServerInterceptor{peer("10.0.0.1:4711"), h.RequireSession()}},
		rpc.Register[schemav1connect.AuthServiceHandler](schemav1connect.RegisterAuthServiceHandler, h),
		rpc.Register[schemav1connect.UserServiceHandler](schemav1connect.RegisterUserServiceHandler, userService{}))
	conn := connect.NewClient(connectinprocess.New(server))
	return schemav1connect.NewAuthServiceClient(conn), schemav1connect.NewUserServiceClient(conn)
}

func loginRoot(t *testing.T, client schemav1connect.AuthServiceClient) string {
	t.Helper()
	ctx, info := newCall("")
	if _, err := client.Login(ctx, &v1.LoginRequest{Username: "root", Password: oldPassword}); err != nil {
		t.Fatal(err)
	}
	return setCookieOf(t, info).Value
}

// TestMustChangeFirst goes from the login with a password that somebody else
// set to the first call of another service.
func TestMustChangeFirst(t *testing.T) {
	auth, users := clients(t, newStore(t))
	id, other := loginRoot(t, auth), loginRoot(t, auth)
	mustChange := func() bool {
		t.Helper()
		cur, err := auth.GetCurrentUser(cookieCtx(id), &v1.GetCurrentUserRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return cur.GetMustChangePassword()
	}
	list := func(id string) connect.Code {
		_, err := users.ListUsers(cookieCtx(id), &v1.ListUsersRequest{})
		if err == nil {
			return 0
		}
		return connect.CodeOf(err)
	}
	change := func(id, from, to string) connect.Code {
		_, err := auth.ChangePassword(cookieCtx(id), &v1.ChangePasswordRequest{CurrentPassword: from, NewPassword: to})
		if err == nil {
			return 0
		}
		return connect.CodeOf(err)
	}

	if !mustChange() {
		t.Error("GetCurrentUser does not tell that the password must be changed")
	}
	if got := list(id); got != connect.CodePermissionDenied {
		t.Errorf("another service before the change: %v", got)
	}
	if got := list(""); got != connect.CodeUnauthenticated {
		t.Errorf("another service without a session: %v", got)
	}
	for _, tt := range []struct {
		name, id, from, to string
		want               connect.Code
	}{
		{"no session", "", oldPassword, newPassword, connect.CodeUnauthenticated},
		{"wrong password", id, "wrong", newPassword, connect.CodePermissionDenied},
		{"too short", id, oldPassword, "short", connect.CodeInvalidArgument},
		{"the same", id, oldPassword, oldPassword, connect.CodeInvalidArgument},
	} {
		if got := change(tt.id, tt.from, tt.to); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
	if !mustChange() || !open(auth, other) {
		t.Fatal("a refused change changed something")
	}

	if got := change(id, oldPassword, newPassword); got != 0 {
		t.Fatalf("ChangePassword: %v", got)
	}
	if mustChange() {
		t.Error("the password must still be changed")
	}
	if got := list(id); got != 0 {
		t.Errorf("another service after the change: %v", got)
	}
	if open(auth, other) {
		t.Error("the other session of the account is open")
	}
}

// TestChangePasswordIsThrottled: with a session alone nobody can try many
// passwords.
func TestChangePasswordIsThrottled(t *testing.T) {
	auth, _ := clients(t, newStore(t))
	id := loginRoot(t, auth)
	for n := 0; ; n++ {
		_, err := auth.ChangePassword(cookieCtx(id), &v1.ChangePasswordRequest{CurrentPassword: "wrong", NewPassword: newPassword})
		if connect.CodeOf(err) == connect.CodeResourceExhausted {
			break
		}
		if n > 20 || connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("guess %d: %v", n, err)
		}
	}
	if !open(auth, id) {
		t.Error("wrong passwords ended the session")
	}
}

type failingChange struct {
	*identity.Store
	err error
}

func (f *failingChange) ChangePassword(string, string, identity.Actor) error { return f.err }

func TestChangePasswordErrors(t *testing.T) {
	store := newStore(t)
	table, err := session.New(session.Config{Accounts: store})
	if err != nil {
		t.Fatal(err)
	}
	f := &failingChange{Store: store}
	client := newInProcessClient(t, webui.NewSessionAuthHandler(f, table))
	id := loginRoot(t, client)
	for _, tt := range []struct {
		err  error
		want connect.Code
	}{
		{&identity.ThrottledError{RetryAfter: time.Second}, connect.CodeResourceExhausted},
		{identity.ErrBusy, connect.CodeUnavailable},
		{identity.ErrSuperseded, connect.CodeAborted},
		{errors.New("flash on fire"), connect.CodeInternal},
	} {
		f.err = tt.err
		if _, err := client.ChangePassword(cookieCtx(id), &v1.ChangePasswordRequest{}); connect.CodeOf(err) != tt.want {
			t.Errorf("%v: %v, want code %v", tt.err, err, tt.want)
		}
	}
}
