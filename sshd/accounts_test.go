// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"src.kyanite.computer/core/cfgstore"
	"src.kyanite.computer/core/identity"
	"src.kyanite.computer/core/passhash"
)

const password = "correct horse battery"

// emptyAccounts returns a store without accounts, with hashes that take
// microseconds.
func emptyAccounts(t testing.TB) *identity.Store {
	t.Helper()
	h, err := passhash.New(passhash.Config{Time: 1, MemoryKiB: 8})
	if err != nil {
		t.Fatal(err)
	}
	cfg := identity.DefaultConfig()
	cfg.Storage, cfg.Hasher = &identity.Memory{}, h
	s, err := identity.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func create(t testing.TB, s *identity.Store, name string, role identity.Role) {
	t.Helper()
	if _, err := s.Create(identity.NewAccount{Name: name, Password: password, Role: role}, identity.Actor{}); err != nil {
		t.Fatal(err)
	}
}

// newAccounts returns a store with the Administrator "admin".
func newAccounts(t testing.TB) *identity.Store {
	t.Helper()
	s := emptyAccounts(t)
	create(t, s, "admin", identity.Administrator)
	return s
}

// keyed is a store whose accounts all have one SSH key.
type keyed struct {
	*identity.Store
	blob []byte
}

func (k keyed) Get(name string) (identity.Account, bool) {
	a, ok := k.Store.Get(name)
	a.Keys = []identity.SSHKey{{Blob: k.blob}}
	return a, ok
}

func dial(t *testing.T, srv *Server, user string, auth gossh.AuthMethod) (gossh.Conn, error) {
	t.Helper()
	c, s := loopback(t)
	srv.conns <- struct{}{}
	srv.logins <- struct{}{}
	go srv.handleConn(s)
	conn, _, reqs, err := gossh.NewClientConn(c, "bmc", &gossh.ClientConfig{
		User: user, Auth: []gossh.AuthMethod{auth}, HostKeyCallback: gossh.InsecureIgnoreHostKey(),
	})
	if err == nil {
		go gossh.DiscardRequests(reqs) // Answers the keepalives.
	}
	return conn, err
}

func TestWhoMayLogIn(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	signer, other := signerOf(t, key), signerOf(t, otherKey)

	s := newAccounts(t)
	create(t, s, "operator", identity.Operator)
	create(t, s, "reader", identity.ReadOnly)
	create(t, s, "disabled", identity.Administrator)
	create(t, s, "owes", identity.Administrator)
	yes, no := true, false
	for name, e := range map[string]identity.Edit{"disabled": {Enabled: &no}, "owes": {MustChange: &yes}} {
		if _, _, err := s.Update(name, e, identity.Actor{}); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(memStore{}, keyed{s, signer.PublicKey().Marshal()}, nil)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, user string
		auth       gossh.AuthMethod
		ok         bool
	}{
		{"password", "admin", gossh.Password(password), true},
		{"key", "admin", gossh.PublicKeys(signer), true},
		{"former default password", "admin", gossh.Password("admin"), false},
		{"empty password", "admin", gossh.Password(""), false},
		{"other key", "admin", gossh.PublicKeys(other), false},
		{"unknown user", "root", gossh.Password(password), false},
		{"unknown user with key", "root", gossh.PublicKeys(signer), false},
		{"operator", "operator", gossh.Password(password), false},
		{"operator with key", "operator", gossh.PublicKeys(signer), false},
		{"read only", "reader", gossh.Password(password), false},
		{"disabled", "disabled", gossh.Password(password), false},
		{"disabled with key", "disabled", gossh.PublicKeys(signer), false},
		{"must change the password", "owes", gossh.Password(password), false},
		{"must change the password, with key", "owes", gossh.PublicKeys(signer), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := dial(t, srv, tt.user, tt.auth)
			if (err == nil) != tt.ok {
				t.Fatalf("login = %v, want success = %v", err, tt.ok)
			}
			if conn != nil {
				_ = conn.Close()
			}
		})
	}
}

func TestAccountChangeEndsConnection(t *testing.T) {
	newPassword, disabled, must := "another long passphrase", false, true
	tests := []struct {
		name   string
		change func(s *identity.Store) error
	}{
		{"deleted", func(s *identity.Store) error { return s.Delete("second", identity.Actor{}) }},
		{"disabled", func(s *identity.Store) error {
			_, _, err := s.Update("second", identity.Edit{Enabled: &disabled}, identity.Actor{})
			return err
		}},
		{"other password", func(s *identity.Store) error {
			_, _, err := s.Update("second", identity.Edit{Password: &newPassword}, identity.Actor{})
			return err
		}},
		{"must change the password", func(s *identity.Store) error {
			_, _, err := s.Update("second", identity.Edit{MustChange: &must}, identity.Actor{})
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newAccounts(t)
			create(t, s, "second", identity.Administrator)
			cfg := DefaultConfig()
			cfg.KeepAlive = 100 * time.Millisecond
			srv, err := NewWithConfig(memStore{}, s, nil, cfg)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dial(t, srv, "second", gossh.Password(password))
			if err != nil {
				t.Fatal(err)
			}
			stays, err := dial(t, srv, "admin", gossh.Password(password))
			if err != nil {
				t.Fatal(err)
			}
			if err := tt.change(s); err != nil {
				t.Fatal(err)
			}
			ended := make(chan struct{})
			go func() { _ = conn.Wait(); close(ended) }()
			select {
			case <-ended:
			case <-time.After(20 * time.Second): // Before the deadline of loopback.
				t.Fatal("the connection goes on")
			}
			if _, _, err := stays.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				t.Errorf("the connection of another account ended: %v", err)
			}
			_ = stays.Close()
		})
	}
}

func TestNoAdministratorNoListener(t *testing.T) {
	s := emptyAccounts(t)
	create(t, s, "operator", identity.Operator)
	srv, err := New(memStore{}, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if srv.waitAdmin(ctx) {
		t.Fatal("the server listens without an administrator")
	}
	if err := srv.ListenAndServe(ctx, 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ListenAndServe = %v", err)
	}
	create(t, s, "admin", identity.Administrator)
	if !srv.waitAdmin(t.Context()) {
		t.Fatal("the server does not listen with an administrator")
	}
}

func TestLegacyCredentialsAreDeleted(t *testing.T) {
	store := memStore{"ssh.password": []byte("secret"), "ssh.authorized_keys": []byte("AAAA"), "other": []byte("kept")}
	srv, err := New(store, newAccounts(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range legacyKeys {
		if _, err := store.Get(key); !errors.Is(err, cfgstore.ErrNotFound) {
			t.Errorf("%s is still stored", key)
		}
	}
	if string(store["other"]) != "kept" {
		t.Error("another value was deleted")
	}
	if _, err := dial(t, srv, "admin", gossh.Password("secret")); err == nil {
		t.Error("the former password still works")
	}
}

func TestNoAccounts(t *testing.T) {
	if _, err := New(memStore{}, nil, nil); !errors.Is(err, ErrNoAccounts) {
		t.Fatalf("New = %v, want %v", err, ErrNoAccounts)
	}
}
