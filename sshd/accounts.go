// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"src.kyanite.computer/core/cfgstore"
	"src.kyanite.computer/core/identity"
)

// Accounts are the accounts that log in. [identity.Store] satisfies it.
type Accounts interface {
	Authenticate(name, password, source string) (identity.Account, error)
	Get(name string) (identity.Account, bool)
	Recheck(a identity.Account, since time.Time) (identity.Account, bool)
	Subscribe(fn func(identity.Change)) (cancel func())
	HasEnabledAdmin() bool
}

var _ Accounts = (*identity.Store)(nil)

// Errors of a login. The client is not told which it was.
var (
	ErrNoAccounts   = errors.New("sshd: no accounts")
	errRole         = errors.New("sshd: only an Administrator may use the console")
	errMustChange   = errors.New("sshd: the password must be changed first")
	errUnauthorized = errors.New("sshd: unauthorized key")
)

// adminPoll is how often [Server.ListenAndServe] looks for an administrator.
const adminPoll = time.Second

// legacyKeys are where earlier versions kept a password in clear text and keys
// that belonged to no account.
var legacyKeys = []string{"ssh.password", "ssh.authorized_keys"}

// removeLegacy deletes the credentials of earlier versions.
func removeLegacy(store KeyStore) error {
	for _, key := range legacyKeys {
		if _, err := store.Get(key); errors.Is(err, cfgstore.ErrNotFound) {
			continue
		}
		// A value that cannot be read must go as well.
		if err := store.Delete(key); err != nil {
			return fmt.Errorf("sshd: delete %s: %w", key, err)
		}
	}
	return nil
}

// grant is what a login leaves in the ExtraData of its permissions.
type grant struct {
	account identity.Account
	since   time.Time
}

type grantKey struct{}

// permit returns the permissions of a login with a. The console can do
// everything, so it takes an Administrator, and it has no way to make the
// owner of a password change it.
func permit(a identity.Account, since time.Time) (*gossh.Permissions, error) {
	switch {
	case a.Role != identity.Administrator:
		return nil, errRole
	case a.MustChange:
		return nil, errMustChange
	}
	return &gossh.Permissions{ExtraData: map[any]any{grantKey{}: grant{a, since}}}, nil
}

func (s *Server) checkPassword(c gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
	since := time.Now()
	a, err := s.accounts.Authenticate(c.User(), string(password), source(c.RemoteAddr()))
	if err != nil {
		return nil, err
	}
	return permit(a, since)
}

func (s *Server) checkKey(c gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
	if bits := rsaBits(key); bits != 0 && bits < RSAMinBits {
		return nil, fmt.Errorf("sshd: RSA key shorter than %d bits", RSAMinBits)
	}
	since := time.Now()
	a, ok := s.accounts.Get(c.User())
	if !ok {
		return nil, errUnauthorized
	}
	blob := key.Marshal()
	for _, k := range a.Keys {
		if !bytes.Equal(k.Blob, blob) {
			continue
		}
		// Also refuses a disabled or locked account.
		if a, ok = s.accounts.Recheck(a, since); !ok {
			return nil, errUnauthorized
		}
		return permit(a, since)
	}
	return nil, errUnauthorized
}

// stands reports whether the login of conn still holds: its account was not
// deleted, disabled or locked, has the same password and role, and does not have
// to change the password.
func (s *Server) stands(conn *gossh.ServerConn) bool {
	g, ok := conn.Permissions.ExtraData[grantKey{}].(grant)
	if !ok {
		return false
	}
	_, ok = s.accounts.Recheck(g.account, g.since)
	return ok
}

// changes returns a channel that gets a value after a change of the account
// name, until stop is called.
func (s *Server) changes(name string) (changed <-chan struct{}, stop func()) {
	c := make(chan struct{}, 1)
	return c, s.accounts.Subscribe(func(ch identity.Change) {
		if ch.Name != name {
			return
		}
		select {
		case c <- struct{}{}:
		default:
		}
	})
}

// waitAdmin blocks until an enabled Administrator exists, and reports whether
// one does.
func (s *Server) waitAdmin(ctx context.Context) bool {
	for !s.accounts.HasEnabledAdmin() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(adminPoll):
		}
	}
	return true
}

// source returns the address of a client without its port, by which the
// accounts count failed logins.
func source(a net.Addr) string {
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

// rsaBits returns the modulus size of an RSA key, and 0 for any other key.
func rsaBits(key gossh.PublicKey) int {
	if ck, ok := key.(gossh.CryptoPublicKey); ok {
		if pub, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok {
			return pub.N.BitLen()
		}
	}
	return 0
}
