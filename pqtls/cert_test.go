// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package pqtls_test

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"src.kyanite.computer/core/pqtls"
)

func TestGenerateSelfSigned(t *testing.T) {
	issued := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		key     pqtls.KeyType
		wantPub x509.PublicKeyAlgorithm
		wantSig x509.SignatureAlgorithm
	}{
		{pqtls.ECDSAP384, x509.ECDSA, x509.ECDSAWithSHA384},
		{pqtls.MLDSA44, x509.MLDSA, x509.MLDSA44},
		{pqtls.MLDSA65, x509.MLDSA, x509.MLDSA65},
		{pqtls.MLDSA87, x509.MLDSA, x509.MLDSA87},
	}
	for _, tc := range tests {
		t.Run(tc.key.String(), func(t *testing.T) {
			t.Parallel()
			cfg := pqtls.CertConfig{
				Hosts: []string{"ast2700-dcscm", "192.168.0.2"},
				Key:   tc.key,
				Now:   func() time.Time { return issued },
			}
			certPEM, keyPEM, err := pqtls.GenerateSelfSigned(cfg)
			if err != nil {
				t.Fatalf("GenerateSelfSigned: %v", err)
			}
			pair, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatalf("X509KeyPair: %v", err)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}
			if leaf.PublicKeyAlgorithm != tc.wantPub || leaf.SignatureAlgorithm != tc.wantSig {
				t.Fatalf("key %v, signature %v; want %v, %v", leaf.PublicKeyAlgorithm, leaf.SignatureAlgorithm, tc.wantPub, tc.wantSig)
			}
			if err := leaf.CheckSignatureFrom(leaf); err != nil {
				t.Fatalf("self-signature: %v", err)
			}
			if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "ast2700-dcscm" {
				t.Fatalf("DNS SANs = %v", leaf.DNSNames)
			}
			if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "192.168.0.2" {
				t.Fatalf("IP SANs = %v", leaf.IPAddresses)
			}
			if want := issued.Add(pqtls.DefaultValidity); !leaf.NotAfter.Equal(want) {
				t.Fatalf("NotAfter = %v, want %v", leaf.NotAfter, want)
			}
		})
	}
}

func TestGenerateSelfSignedUnknownKey(t *testing.T) {
	cfg := pqtls.DefaultCertConfig("host")
	cfg.Key = pqtls.KeyType(99)
	if _, _, err := pqtls.GenerateSelfSigned(cfg); err == nil {
		t.Fatal("GenerateSelfSigned accepted an unknown key type")
	}
}
