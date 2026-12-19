// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package pqtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"time"
)

// KeyType is the key of a generated device certificate.
type KeyType int

// The key types. ECDSAP384 is the classical leg (P-256 is not used for new
// keys); the ML-DSA sets trade handshake size and time for strength.
// ECDSAP256 and RSA are never generated: they name the keys of certificates
// an operator installs, so that a build can allow them in [Config.Keys].
const (
	ECDSAP384 KeyType = iota
	MLDSA44
	MLDSA65
	MLDSA87
	ECDSAP256
	RSA
)

// String returns the algorithm name.
func (k KeyType) String() string {
	switch k {
	case ECDSAP384:
		return "ECDSA-P384"
	case MLDSA44:
		return "ML-DSA-44"
	case MLDSA65:
		return "ML-DSA-65"
	case MLDSA87:
		return "ML-DSA-87"
	case ECDSAP256:
		return "ECDSA-P256"
	case RSA:
		return "RSA"
	default:
		return fmt.Sprintf("KeyType(%d)", int(k))
	}
}

// PostQuantum reports whether k is an ML-DSA key.
func (k KeyType) PostQuantum() bool { return k >= MLDSA44 && k <= MLDSA87 }

func (k KeyType) known() bool { return k >= ECDSAP384 && k <= RSA }

func (k KeyType) generate() (crypto.Signer, error) {
	switch k {
	case ECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case MLDSA44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("pqtls: cannot generate a %v key", k)
	}
}

// CertConfig describes a generated self-signed device certificate.
type CertConfig struct {
	// Hosts are the DNS names and IP addresses the certificate is valid for;
	// the first one is the common name.
	Hosts []string

	// Key is the key algorithm. The zero value is ECDSAP384.
	Key KeyType

	// Validity is the certificate lifetime. Zero means [DefaultValidity].
	Validity time.Duration

	// Now supplies the issue time. Nil means time.Now.
	Now func() time.Time
}

// DefaultValidity is the lifetime of a generated certificate.
const DefaultValidity = 10 * 365 * 24 * time.Hour

// DefaultCertConfig returns a configuration for hosts with an ECDSA P-384 key.
func DefaultCertConfig(hosts ...string) CertConfig {
	var c CertConfig
	c.Hosts = hosts
	c.Normalize()
	return c
}

// Normalize fills unset fields with defaults. It is idempotent.
func (c *CertConfig) Normalize() {
	if c.Validity == 0 {
		c.Validity = DefaultValidity
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// GenerateSelfSigned creates a self-signed certificate and returns it with its
// PKCS#8 private key, both PEM encoded. Browsers warn on it until the operator
// trusts it or uploads a certificate from their own CA; the certificate is
// also a CA so that it can serve as that trust anchor.
func GenerateSelfSigned(cfg CertConfig) (certPEM, keyPEM []byte, err error) {
	cfg.Normalize()
	priv, err := cfg.Key.generate()
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}

	cn := "kyanite"
	if len(cfg.Hosts) > 0 {
		cn = cfg.Hosts[0]
	}
	now := cfg.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Kyanite"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(cfg.Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, h := range cfg.Hosts {
		if addr, perr := netip.ParseAddr(h); perr == nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(addr.AsSlice()))
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, priv.Public(), priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}
