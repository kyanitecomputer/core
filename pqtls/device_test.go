// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package pqtls_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"src.kyanite.computer/core/pqtls"
)

// memStore is a Store with switches for the failures a flash store has.
type memStore struct {
	m       map[string][]byte
	getFail map[string]error
	setFail error
}

func newMemStore() *memStore { return &memStore{m: map[string][]byte{}} }

func (s *memStore) Get(key string) ([]byte, error) {
	if err := s.getFail[key]; err != nil {
		return nil, err
	}
	return slices.Clone(s.m[key]), nil
}

func (s *memStore) Set(key string, val []byte) error {
	if s.setFail != nil {
		return s.setFail
	}
	s.m[key] = slices.Clone(val)
	return nil
}

var (
	combined = pqtls.DefaultDeviceCerts()
	split    = []pqtls.DeviceCert{
		{Type: pqtls.MLDSA65, Slot: pqtls.Slot{Cert: "pq.crt", Key: "pq.key"}},
		{Type: pqtls.ECDSAP384, Slot: pqtls.Slot{Cert: "ec.crt", Key: "ec.key"}},
	}
	fixedNotBefore = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
)

func leafOf(t *testing.T, c tls.Certificate) *x509.Certificate {
	t.Helper()
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// caSigned returns a P-384 leaf signed by another key, as an operator would
// install.
func caSigned(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	ca, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caCert, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &ca.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	parent, _ := x509.ParseCertificate(caCert)
	leaf, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "host"}, DNSNames: []string{"host"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &leaf.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leaf)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestProvision(t *testing.T) {
	for _, tc := range []struct {
		name  string
		certs []pqtls.DeviceCert
	}{{"one value per certificate", combined}, {"cert and key apart", split}} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemStore()
			cfg := pqtls.DeviceConfig{
				Store: store, Hosts: []string{"bmc.test", "192.0.2.7"}, Certs: tc.certs,
				NotBefore: fixedNotBefore, Validity: 25 * 365 * 24 * time.Hour,
			}
			certs, res, err := pqtls.Provision(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if res.Generated != 2 || !res.Persisted || res.SaveErr != nil || res.Corrupt || len(certs) != 2 {
				t.Fatalf("first boot: %d certificates, %+v", len(certs), res)
			}
			if _, ok := leafOf(t, certs[0]).PublicKey.(*mldsa.PublicKey); !ok {
				t.Error("the first certificate is not ML-DSA")
			}
			if got := leafOf(t, certs[1]).SignatureAlgorithm; got != x509.ECDSAWithSHA384 {
				t.Errorf("the second certificate is %v, want ECDSA with SHA-384", got)
			}
			for _, c := range certs {
				x := leafOf(t, c)
				if x.Subject.CommonName != "bmc.test" || len(x.IPAddresses) != 1 {
					t.Errorf("subject %q, IPs %v", x.Subject.CommonName, x.IPAddresses)
				}
				// A clock that is years off must not make the certificate look expired.
				if !x.NotBefore.Equal(fixedNotBefore) || x.NotAfter.Sub(x.NotBefore) < cfg.Validity {
					t.Errorf("validity %v to %v", x.NotBefore, x.NotAfter)
				}
			}

			again, res, err := pqtls.Provision(cfg)
			if err != nil || res.Generated != 0 || !res.Persisted || len(again) != 2 {
				t.Fatalf("second boot: %+v, %v", res, err)
			}
			for i := range certs {
				if !slices.Equal(certs[i].Certificate[0], again[i].Certificate[0]) {
					t.Errorf("certificate %d changed between boots", i)
				}
			}
			if _, err := pqtls.New(pqtls.DefaultConfig(), again...); err != nil {
				t.Errorf("New rejects them: %v", err)
			}
		})
	}
}

func TestProvisionWithoutStore(t *testing.T) {
	certs, res, err := pqtls.Provision(pqtls.DeviceConfig{})
	if err != nil || len(certs) != 2 || res.Generated != 2 || res.Persisted {
		t.Errorf("Provision = %d certificates, %+v, %v", len(certs), res, err)
	}
}

func TestProvisionStoreFailures(t *testing.T) {
	errBus := errors.New("bus error")
	tests := []struct {
		name  string
		setup func(*memStore)
		want  pqtls.Result
	}{
		{"saving fails", func(s *memStore) { s.setFail = errors.New("flash is full") },
			pqtls.Result{Generated: 2}},
		// A store that cannot be read may hold a certificate a new one would replace.
		{"loading fails, nothing is saved over what may be there", func(s *memStore) {
			s.getFail = map[string]error{"pqtls.cert.p384": errBus}
		}, pqtls.Result{Generated: 2}},
		{"store reports corruption", func(s *memStore) {
			s.getFail = map[string]error{"pqtls.cert.p384": pqtls.ErrCorrupt}
		}, pqtls.Result{Generated: 2, Persisted: true, Corrupt: true}},
		{"garbage in a slot", func(s *memStore) { s.m["pqtls.cert.p384"] = []byte("not a certificate") },
			pqtls.Result{Generated: 2, Persisted: true, Corrupt: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemStore()
			tc.setup(store)
			certs, res, err := pqtls.Provision(pqtls.DeviceConfig{Store: store})
			if err != nil || len(certs) != 2 {
				t.Fatalf("Provision = %d certificates, %v", len(certs), err)
			}
			if res.Generated != tc.want.Generated || res.Persisted != tc.want.Persisted || res.Corrupt != tc.want.Corrupt {
				t.Errorf("result = %+v, want %+v", res, tc.want)
			}
			if (res.SaveErr != nil) == res.Persisted {
				t.Errorf("SaveErr = %v with Persisted = %v", res.SaveErr, res.Persisted)
			}
		})
	}
}

func TestProvisionHalfWrittenPair(t *testing.T) {
	store := newMemStore()
	cfg := pqtls.DeviceConfig{Store: store, Certs: split}
	if _, _, err := pqtls.Provision(cfg); err != nil {
		t.Fatal(err)
	}
	delete(store.m, "ec.key")
	_, res, err := pqtls.Provision(cfg)
	if err != nil || res.Generated != 1 || res.Corrupt || !res.Persisted || len(store.m["ec.key"]) == 0 {
		t.Errorf("after losing a key: %+v, %v", res, err)
	}
}

func TestProvisionEntropy(t *testing.T) {
	bad := errors.New("health test failed")
	if _, _, err := pqtls.Provision(pqtls.DeviceConfig{Entropy: func() error { return bad }}); !errors.Is(err, bad) {
		t.Errorf("Provision = %v, want the entropy error", err)
	}
	store := newMemStore()
	if _, _, err := pqtls.Provision(pqtls.DeviceConfig{Store: store}); err != nil {
		t.Fatal(err)
	}
	// Stored keys need no entropy.
	_, res, err := pqtls.Provision(pqtls.DeviceConfig{Store: store, Entropy: func() error { return bad }})
	if err != nil || res.Generated != 0 {
		t.Errorf("stored keys with bad entropy: %+v, %v", res, err)
	}
}

func TestInstall(t *testing.T) {
	caCert, caKey := caSigned(t)
	selfCert, selfKey, err := pqtls.GenerateSelfSigned(pqtls.DefaultCertConfig("host"))
	if err != nil {
		t.Fatal(err)
	}
	mlCfg := pqtls.DefaultCertConfig("host")
	mlCfg.Key = pqtls.MLDSA65
	mlCert, mlKey, err := pqtls.GenerateSelfSigned(mlCfg)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name         string
		cert, key    []byte
		certs        []pqtls.DeviceCert
		slot         string // the key that must hold the certificate
		wantServed   int
		wantGenerate int
	}{
		{"CA-signed P-384 is served alone", caCert, caKey, split, "ec.crt", 1, 0},
		{"self-signed P-384 gets an ML-DSA one made", selfCert, selfKey, split, "ec.crt", 2, 1},
		{"ML-DSA takes its own slot", mlCert, mlKey, split, "pq.crt", 2, 1},
		{"a type with no slot takes the classical one", mlCert, mlKey, split[1:], "ec.crt", 1, 0},
		{"combined value", caCert, caKey, combined, "pqtls.cert.p384", 1, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemStore()
			cfg := pqtls.DeviceConfig{Store: store, Certs: tc.certs}
			if _, _, err := pqtls.Provision(cfg); err != nil {
				t.Fatal(err)
			}
			if err := pqtls.Install(cfg, tc.cert, tc.key); err != nil {
				t.Fatalf("Install: %v", err)
			}
			if !strings.Contains(string(store.m[tc.slot]), string(tc.cert)) {
				t.Errorf("the certificate is not under %q", tc.slot)
			}
			certs, res, err := pqtls.Provision(cfg)
			if err != nil || len(certs) != tc.wantServed || res.Generated != tc.wantGenerate {
				t.Errorf("after Install: %d certificates, %+v, %v; want %d, %d made", len(certs), res, err, tc.wantServed, tc.wantGenerate)
			}
		})
	}
}

func TestInstallRejects(t *testing.T) {
	tests := []struct {
		name  string
		store pqtls.Store
		cert  []byte
	}{
		{"garbage", newMemStore(), []byte("not a certificate")},
		{"no store", nil, nil},
		{"store fails", &memStore{m: map[string][]byte{}, setFail: errors.New("flash is full")}, nil},
	}
	certPEM, keyPEM, err := pqtls.GenerateSelfSigned(pqtls.DefaultCertConfig("host"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := tc.cert, []byte("not a key")
			if cert == nil {
				cert, key = certPEM, keyPEM
			}
			if err := pqtls.Install(pqtls.DeviceConfig{Store: tc.store}, cert, key); err == nil {
				t.Fatal("Install succeeded")
			}
		})
	}
}

func TestDeviceConfigNormalize(t *testing.T) {
	a := pqtls.DefaultDeviceConfig()
	b := a
	b.Normalize()
	if a.Hosts[0] != "kyanite" || len(a.Certs) != 2 || a.Validity != pqtls.DefaultValidity || a.Now == nil || a.Entropy == nil {
		t.Errorf("DefaultDeviceConfig = %+v", a)
	}
	if !slices.Equal(a.Hosts, b.Hosts) || !slices.Equal(a.Certs, b.Certs) || a.Validity != b.Validity {
		t.Error("Normalize is not idempotent")
	}
}

// FuzzProvisionStored feeds arbitrary stored values to Provision, which must
// replace what it cannot parse and never return fewer certificates.
func FuzzProvisionStored(f *testing.F) {
	certPEM, keyPEM, err := pqtls.GenerateSelfSigned(pqtls.DefaultCertConfig("host"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(certPEM, keyPEM)
	f.Add(slices.Concat(certPEM, keyPEM), []byte(nil))
	f.Add([]byte("-----BEGIN CERTIFICATE-----"), []byte("x"))
	f.Fuzz(func(t *testing.T, cert, key []byte) {
		store := newMemStore()
		store.m["ec.crt"], store.m["ec.key"] = cert, key
		store.m["pq.crt"] = cert
		certs, _, err := pqtls.Provision(pqtls.DeviceConfig{Store: store, Certs: split})
		if err != nil {
			t.Fatal(err)
		}
		if len(certs) == 0 || len(certs) > 2 {
			t.Fatalf("%d certificates", len(certs))
		}
	})
}
