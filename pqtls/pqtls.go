// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package pqtls builds the TLS server configuration shared by the Kyanite
// device runtimes (cairn, vein): TLS 1.3 only, hybrid post-quantum key
// exchange, and ML-DSA certificates for the clients that can verify them with
// a P-384 ECDSA certificate for the rest.
//
// The defaults are strict. A client that offers no hybrid group is refused,
// so a scan of the device sees only post-quantum key exchange. [Config.AllowClassical]
// is the documented escape hatch for legacy clients; a client that offers both
// still gets a hybrid group, because crypto/tls always prefers one.
//
// Everything here is standard library: crypto/tls, crypto/mldsa and
// crypto/x509 from Go 1.27. The package is host-testable and runs unchanged
// under TamaGo.
package pqtls

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
)

// Config selects the key exchange groups and session policy of the server
// configuration. The zero value is not useful; start from [DefaultConfig] or
// call [Config.Normalize].
type Config struct {
	// Groups are the hybrid post-quantum key exchange groups the server
	// accepts. crypto/tls ignores their order and always prefers
	// X25519MLKEM768, so this is a set. Empty means [DefaultGroups].
	Groups []tls.CurveID

	// AllowClassical additionally accepts ClassicalGroups, for clients with
	// no post-quantum key exchange. Off by default so that a scan sees only
	// hybrid groups.
	AllowClassical bool

	// ClassicalGroups is what AllowClassical adds. Empty means
	// [DefaultClassicalGroups].
	ClassicalGroups []tls.CurveID

	// DisableSessionTickets turns off TLS session resumption. Tickets stay
	// on by default because a resumed handshake skips the certificate
	// signature, the expensive part on a slow core, and the key exchange
	// still runs on every resumption.
	DisableSessionTickets bool
}

// DefaultGroups returns the hybrid groups accepted by default.
// X25519MLKEM768 is what Chrome, Firefox and Safari offer; SecP384r1MLKEM1024
// is the P-384 / ML-KEM-1024 pair for clients that follow CNSA 2.0 (OpenSSL
// 3.5, NSS with policy, other Kyanite peers).
func DefaultGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}
}

// DefaultClassicalGroups returns the groups [Config.AllowClassical] adds.
// P-256 is left out to match the P-384 policy for new keys.
func DefaultClassicalGroups() []tls.CurveID {
	return []tls.CurveID{tls.X25519, tls.CurveP384}
}

// DefaultConfig returns the strict configuration.
func DefaultConfig() Config {
	var c Config
	c.Normalize()
	return c
}

// Normalize fills unset fields with defaults. It is idempotent.
func (c *Config) Normalize() {
	if len(c.Groups) == 0 {
		c.Groups = DefaultGroups()
	}
	if len(c.ClassicalGroups) == 0 {
		c.ClassicalGroups = DefaultClassicalGroups()
	}
}

// ErrInvalidConfig is returned, wrapped, for a Config that [Config.Server]
// rejects.
var ErrInvalidConfig = errors.New("pqtls: invalid config")

func (c Config) validate() error {
	for _, g := range c.Groups {
		if !isPQGroup(g) {
			return fmt.Errorf("%w: group %v is not post-quantum", ErrInvalidConfig, g)
		}
	}
	for _, g := range c.ClassicalGroups {
		if isPQGroup(g) {
			return fmt.Errorf("%w: classical group %v is post-quantum", ErrInvalidConfig, g)
		}
		if !slices.Contains([]tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}, g) {
			return fmt.Errorf("%w: unknown classical group %v", ErrInvalidConfig, g)
		}
	}
	return nil
}

func isPQGroup(g tls.CurveID) bool {
	switch g {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	default:
		return false
	}
}

// curves returns the CurvePreferences for a normalized, valid config.
func (c Config) curves() []tls.CurveID {
	out := slices.Clone(c.Groups)
	if c.AllowClassical {
		out = append(out, c.ClassicalGroups...)
	}
	return out
}

// Server returns the TLS configuration for a server presenting certs.
//
// The certificates are tried ML-DSA first, then the others in the order
// given, and the first one the client's ClientHello supports is served. A
// client that does not offer an ML-DSA signature scheme therefore gets the
// P-384 certificate. Passing no certificate is an error.
//
// CurvePreferences is always set explicitly. crypto/tls enables its default
// groups, classical ones included, only when it is empty, and the GODEBUG
// settings tlsmlkem and tlssecpmlkem would otherwise change what a scan sees.
func (c Config) Server(certs ...tls.Certificate) (*tls.Config, error) {
	c.Normalize()
	if err := c.validate(); err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: no certificate", ErrInvalidConfig)
	}
	sel := &selector{certs: slices.Clone(certs)}
	slices.SortStableFunc(sel.certs, func(a, b tls.Certificate) int {
		return rank(a) - rank(b)
	})
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       c.curves(),
		SessionTicketsDisabled: c.DisableSessionTickets,
		GetCertificate:         sel.get,
	}, nil
}

// rank orders ML-DSA certificates before all others.
func rank(c tls.Certificate) int {
	if signer, ok := c.PrivateKey.(crypto.Signer); ok {
		if _, ok := signer.Public().(*mldsa.PublicKey); ok {
			return 0
		}
	}
	return 1
}

// selector picks the certificate for a ClientHello. crypto/tls does the same
// walk when given several Certificates, but returns the first one when none
// matches, which hides why a handshake failed, and the walk cannot be
// exercised without a real client.
type selector struct {
	certs []tls.Certificate
}

func (s *selector) get(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	for i := range s.certs {
		if chi.SupportsCertificate(&s.certs[i]) == nil {
			return &s.certs[i], nil
		}
	}
	// A browser reaching the device by a name outside the certificate's SANs
	// must get a certificate and its own warning page, not a failed handshake.
	anyName := *chi
	anyName.ServerName = ""
	for i := range s.certs {
		if anyName.SupportsCertificate(&s.certs[i]) == nil {
			return &s.certs[i], nil
		}
	}
	return nil, errors.New("pqtls: no certificate matches the client's signature algorithms")
}
