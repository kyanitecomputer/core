// SPDX-License-Identifier: Apache-2.0 OR MIT

package auth

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
)

func TestRegistryRegisterLookup(t *testing.T) {
	r := NewLocalRegistry()
	pr := Principal{Name: "thermal", Capabilities: []Capability{"telemetry.publish"}}
	if err := r.Register("Uaaa", pr); err != nil {
		t.Fatalf("Register: %v", err)
	}
	got, ok := r.Lookup("Uaaa")
	if !ok || got.Name != "thermal" {
		t.Fatalf("Lookup = %+v, %v", got, ok)
	}
	if r.Len() != 1 {
		t.Fatalf("Len = %d, want 1", r.Len())
	}
}

func TestRegistryRejectsEmptyAndDuplicate(t *testing.T) {
	r := NewLocalRegistry()
	if err := r.Register("", Principal{}); !errors.Is(err, ErrEmptyKey) {
		t.Fatalf("empty key err = %v, want ErrEmptyKey", err)
	}
	if err := r.Register("Ubbb", Principal{Name: "a"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := r.Register("Ubbb", Principal{Name: "b"}); !errors.Is(err, ErrKeyRegistered) {
		t.Fatalf("dup err = %v, want ErrKeyRegistered", err)
	}
}

func TestRegistryRevokeHygiene(t *testing.T) {
	r := NewLocalRegistry()
	if err := r.Register("Uccc", Principal{Name: "svc"}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	pr, ok := r.Revoke("Uccc")
	if !ok || pr.Name != "svc" {
		t.Fatalf("Revoke = %+v, %v; want svc, true", pr, ok)
	}
	if _, ok := r.Lookup("Uccc"); ok {
		t.Fatal("revoked key still resolves")
	}
	if !r.Revoked("Uccc") {
		t.Fatal("key not tombstoned after revoke")
	}
	// A revoked per-boot key value must never be reusable.
	if err := r.Register("Uccc", Principal{Name: "svc2"}); !errors.Is(err, ErrKeyRevoked) {
		t.Fatalf("reuse err = %v, want ErrKeyRevoked", err)
	}
	if r.Len() != 0 {
		t.Fatalf("Len = %d, want 0", r.Len())
	}
}

func TestRegistryRevokeUnknown(t *testing.T) {
	r := NewLocalRegistry()
	if _, ok := r.Revoke("Uzzz"); ok {
		t.Fatal("Revoke of unknown key reported ok")
	}
	// Revoking an unknown key still tombstones its value.
	if !r.Revoked("Uzzz") {
		t.Fatal("unknown key not tombstoned")
	}
}

func TestRegistryConcurrentUse(t *testing.T) {
	r := NewLocalRegistry()
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 100 {
				key := strconv.Itoa(g) + "-" + strconv.Itoa(i)
				if err := r.Register(key, Principal{Name: key}); err != nil {
					t.Error(err)
				}
				if pr, ok := r.Lookup(key); !ok || pr.Name != key {
					t.Errorf("Lookup(%q) = %+v, %v", key, pr, ok)
				}
				r.Revoke(key)
				if !r.Revoked(key) {
					t.Errorf("%q is not revoked", key)
				}
			}
		})
	}
	wg.Wait()
	if n := r.Len(); n != 0 {
		t.Errorf("Len = %d, want 0", n)
	}
}

// refusing is an in-process server that takes no connection.
type refusing struct{}

func (refusing) InProcessConn() (net.Conn, error) { return nil, net.ErrClosed }

func TestConnectLocalFailureLeavesNoRegistration(t *testing.T) {
	policy, err := NewPolicy().Build()
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPlane(PlaneConfig{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ConnectLocal(refusing{}, "thermal"); err == nil {
		t.Fatal("ConnectLocal succeeded without a server")
	}
	if n := p.registry.Len(); n != 0 {
		t.Errorf("%d keys are still registered", n)
	}
}
