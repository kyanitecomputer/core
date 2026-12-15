// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package proptest

import (
	"errors"
	"fmt"
	"testing"

	"hegel.dev/go/hegel"

	"src.kyanite.computer/core/auth"
)

// registryMachine runs auth.LocalRegistry against a map model. Keys come from
// a small pool, so registering, revoking and reusing the same key collide often.
type registryMachine struct {
	reg     *auth.LocalRegistry
	live    map[string]string // key -> principal name
	revoked map[string]bool
	next    int
}

var keys = hegel.SampledFrom([]string{"", "k0", "k1", "k2", "k3"})

func (m *registryMachine) RuleRegister(tc hegel.TestCase) {
	key := hegel.Draw(tc, keys)
	m.next++
	name := fmt.Sprintf("p%d", m.next)
	err := m.reg.Register(key, auth.Principal{Name: name})

	var want error
	switch {
	case key == "":
		want = auth.ErrEmptyKey
	case m.revoked[key]:
		want = auth.ErrKeyRevoked
	case m.live[key] != "":
		want = auth.ErrKeyRegistered
	}
	if !errors.Is(err, want) {
		tc.Errorf("Register(%q) = %v, want %v", key, err, want)
	}
	if want == nil {
		m.live[key] = name
	}
}

func (m *registryMachine) RuleRevoke(tc hegel.TestCase) {
	key := hegel.Draw(tc, keys)
	pr, ok := m.reg.Revoke(key)
	name, wantOK := m.live[key]
	if ok != wantOK || pr.Name != name {
		tc.Errorf("Revoke(%q) = %q, %v, want %q, %v", key, pr.Name, ok, name, wantOK)
	}
	delete(m.live, key)
	if key != "" {
		m.revoked[key] = true
	}
}

func (m *registryMachine) RuleLookup(tc hegel.TestCase) {
	key := hegel.Draw(tc, keys)
	pr, ok := m.reg.Lookup(key)
	name, wantOK := m.live[key]
	if ok != wantOK || pr.Name != name {
		tc.Errorf("Lookup(%q) = %q, %v, want %q, %v", key, pr.Name, ok, name, wantOK)
	}
}

func (m *registryMachine) InvariantMatchesModel(tc hegel.TestCase) {
	if got := m.reg.Len(); got != len(m.live) {
		tc.Errorf("Len() = %d, want %d", got, len(m.live))
	}
	for key := range m.revoked {
		if !m.reg.Revoked(key) {
			tc.Errorf("Revoked(%q) = false after revoke", key)
		}
		if _, ok := m.reg.Lookup(key); ok {
			tc.Errorf("revoked key %q still resolves", key)
		}
	}
}

func TestLocalRegistryModel(t *testing.T) {
	hegel.Test(t, func(ht *hegel.T) {
		hegel.RunStateful(ht, &registryMachine{
			reg:     auth.NewLocalRegistry(),
			live:    map[string]string{},
			revoked: map[string]bool{},
		})
	})
}
