// SPDX-License-Identifier: Apache-2.0 OR MIT

package webui_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect/v2"

	"src.kyanite.computer/core/identity"
	"src.kyanite.computer/core/passhash"
	"src.kyanite.computer/core/session"
	"src.kyanite.computer/core/webui"
	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// loginAs signs in with the cookie old and returns the new one.
func loginAs(t *testing.T, client schemav1connect.AuthServiceClient, user, old string) string {
	t.Helper()
	ctx, info := newCall(old)
	if _, err := client.Login(ctx, &v1.LoginRequest{Username: user, Password: "pw"}); err != nil {
		t.Fatalf("Login(%s): %v", user, err)
	}
	return setCookieOf(t, info).Value
}

func open(client schemav1connect.AuthServiceClient, id string) bool {
	_, err := client.GetCurrentUser(cookieCtx(id), &v1.GetCurrentUserRequest{})
	return err == nil
}

// anyone lets every user name in with the password "pw".
func anyone(_, p string) (v1.UserRole, bool) { return v1.UserRole_USER_ROLE_OPERATOR, p == "pw" }

func TestLoginEndsTheOldSession(t *testing.T) {
	client := newInProcessClient(t, webui.NewAuthHandler(anyone))
	first := loginAs(t, client, "a", "")
	other := loginAs(t, client, "a", "")
	if _, err := client.Login(cookieCtx(first), &v1.LoginRequest{Username: "a", Password: "no"}); err == nil || !open(client, first) {
		t.Errorf("err %v, or a failed login ended the session", err)
	}
	second := loginAs(t, client, "b", first)
	if open(client, first) || !open(client, second) || !open(client, other) {
		t.Error("want the session of the cookie ended, and only that one")
	}
}

func TestSessionLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := newInProcessClient(t, webui.NewAuthHandler(anyone))
		first := loginAs(t, client, "a", "")
		for range session.DefaultMaxPerAccount {
			time.Sleep(time.Second)
			loginAs(t, client, "a", "")
		}
		if open(client, first) {
			t.Error("the first session is open after 8 more logins")
		}
		time.Sleep(time.Second)
		last := loginAs(t, client, "a", "")
		// More names than there is room for: the latest ones stay.
		for i := range 2 * session.DefaultMaxSessions {
			time.Sleep(time.Second)
			id := loginAs(t, client, fmt.Sprint(i), "")
			if !open(client, id) {
				t.Fatalf("login %d opened no session", i)
			}
			open(client, last)
		}
		if open(client, last) {
			t.Error("the session of a forgotten account is open")
		}
	})
}

func TestSessionTimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := newInProcessClient(t, webui.NewAuthHandler(anyone))
		idle, used := loginAs(t, client, "a", ""), loginAs(t, client, "a", "")
		end := time.Now().Add(session.DefaultLifetime)
		for time.Until(end) > 20*time.Minute {
			time.Sleep(20 * time.Minute)
			resp, err := client.GetCurrentUser(cookieCtx(used), &v1.GetCurrentUserRequest{})
			if err != nil {
				t.Fatalf("%v before the end: %v", time.Until(end), err)
			}
			want := time.Now().Add(time.Hour)
			if want.After(end) {
				want = end
			}
			if got := resp.GetExpiresAt().AsTime(); !got.Equal(want) {
				t.Errorf("%v before the end the access token expires at %v, want %v", time.Until(end), got, want)
			}
		}
		if !open(client, idle) {
			t.Error("the page was reloaded after 11 h of work, and the session is over")
		}
		time.Sleep(20 * time.Minute)
		if open(client, used) || open(client, idle) {
			t.Error("a session is open after 12 h")
		}
	})
}

func TestCheckerChangesTheRole(t *testing.T) {
	role := v1.UserRole_USER_ROLE_ADMIN
	client := newInProcessClient(t, webui.NewAuthHandler(func(string, string) (v1.UserRole, bool) { return role, true }))
	for i := range v1.UserRole(4) {
		role = i
		id := loginAs(t, client, "a", "")
		cur, err := client.GetCurrentUser(cookieCtx(id), &v1.GetCurrentUserRequest{})
		if err != nil || cur.GetRole() != role {
			t.Errorf("GetCurrentUser = %v, %v, want role %v", cur, err, role)
		}
		role = (i + 1) % 4
		loginAs(t, client, "a", "")
		if open(client, id) {
			t.Errorf("the session outlasted the change of role to %v", role)
		}
	}
}

// newStore returns a store with the Administrator "root", who has to change
// the password.
func newStore(t *testing.T) *identity.Store {
	t.Helper()
	hasher, err := passhash.New(passhash.Config{Time: 1, MemoryKiB: 8})
	if err != nil {
		t.Fatal(err)
	}
	cfg := identity.DefaultConfig()
	cfg.Storage, cfg.Hasher = &identity.Memory{}, hasher
	store, err := identity.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, err := store.Create(identity.NewAccount{Name: "root", Password: "correct horse battery", Role: identity.Administrator, MustChange: &yes}, identity.Actor{}); err != nil {
		t.Fatal(err)
	}
	return store
}

// TestSharedTableKeepsItsTimeout reloads the page after 45 minutes: the
// timeout is that of the accounts of the table.
func TestSharedTableKeepsItsTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newStore(t)
		table, err := session.New(session.Config{Accounts: store})
		if err != nil {
			t.Fatal(err)
		}
		own := newInProcessClient(t, webui.NewAuthHandler(anyone))
		shared := newInProcessClient(t, webui.NewSessionAuthHandler(store, table))
		a := loginAs(t, own, "root", "")
		ctx, info := newCall("")
		if _, err := shared.Login(ctx, &v1.LoginRequest{Username: "root", Password: "correct horse battery"}); err != nil {
			t.Fatal(err)
		}
		b := setCookieOf(t, info).Value
		time.Sleep(45 * time.Minute)
		if !open(own, a) || open(shared, b) {
			t.Errorf("open after 45 min: %t in the table of the handler, %t in the shared one", open(own, a), open(shared, b))
		}
	})
}

func TestSessionAuthHandler(t *testing.T) {
	store := newStore(t)
	table, err := session.New(session.Config{Accounts: store})
	if err != nil {
		t.Fatal(err)
	}
	var fail error
	var from string
	client := newInProcessClient(t, webui.NewSessionAuthHandler(accounts{store, func(source string) error {
		from = source
		return fail
	}}, table), peer("[fe80::1]:4711"))

	req := &v1.LoginRequest{Username: "root", Password: "correct horse battery"}
	ctx, info := newCall("")
	resp, err := client.Login(ctx, req)
	if err != nil || !resp.GetMustChangePassword() || resp.GetRole() != v1.UserRole_USER_ROLE_ADMIN {
		t.Fatalf("Login = %v, %v", resp, err)
	}
	id := setCookieOf(t, info).Value
	list := table.List()
	if len(list) != 1 || list[0].Kind != session.Web || list[0].Source != "fe80::1" || from != "fe80::1" {
		t.Errorf("sessions = %+v, login from %q", list, from)
	}
	if _, _, ok := table.Authenticate(id, session.Redfish); ok {
		t.Error("the cookie is a Redfish token")
	}
	if !open(client, id) {
		t.Error("the session is not open")
	}
	pw := "another long passphrase"
	if _, _, err := store.Update("root", identity.Edit{Password: &pw}, identity.Actor{}); err != nil {
		t.Fatal(err)
	}
	if open(client, id) {
		t.Error("the session outlasted a new password")
	}

	for _, tt := range []struct {
		err  error
		want connect.Code
	}{
		{identity.ErrInvalidLogin, connect.CodeUnauthenticated},
		{identity.ErrSuperseded, connect.CodeUnauthenticated},
		{&identity.ThrottledError{RetryAfter: time.Second}, connect.CodeResourceExhausted},
		{identity.ErrBusy, connect.CodeUnavailable},
		{errors.New("flash on fire"), connect.CodeInternal},
	} {
		fail = tt.err
		if _, err := client.Login(context.Background(), req); connect.CodeOf(err) != tt.want {
			t.Errorf("%v: Login error %v, want code %v", tt.err, err, tt.want)
		}
	}
}

// accounts are those of a store, unless login fails.
type accounts struct {
	*identity.Store
	login func(source string) error
}

func (a accounts) Authenticate(name, password, source string) (identity.Account, error) {
	if err := a.login(source); err != nil {
		return identity.Account{}, err
	}
	return a.Store.Authenticate(name, password, source)
}

// peer sets the address of the client, which an in-process call has none of.
func peer(addr string) connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			if info, ok := connect.CallInfoForServerContext(ctx); ok {
				info.PeerAddr = addr
			}
			return next(ctx, spec, stream)
		}
	}
}
