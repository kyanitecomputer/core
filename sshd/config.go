// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"errors"
	"fmt"
	"slices"

	gossh "golang.org/x/crypto/ssh"
)

// Host key algorithms a [Config] can enable.
const (
	// HostKeyECDSAP384 is the classical leg (P-384; Ed25519 is not used for
	// new long-lived keys). Every OpenSSH release can verify it.
	HostKeyECDSAP384 = gossh.KeyAlgoECDSA384

	// HostKeyMLDSA44Ed25519 is the ML-DSA-44 and Ed25519 composite of
	// draft-ietf-sshm-composite-sigs, which OpenSSH 10.6 offers by default.
	// A signature is only valid if both halves are.
	HostKeyMLDSA44Ed25519 = gossh.KeyAlgoMLDSA44Ed25519

	// HostKeyEd25519 is the pre-existing host key type, kept for devices whose
	// operators have it in known_hosts. Off by default.
	HostKeyEd25519 = gossh.KeyAlgoED25519
)

// RSAMinBits is the smallest RSA user key accepted when an operator adds an
// RSA algorithm to [Config.PublicKeyAlgorithms].
const RSAMinBits = 3072

// Config selects the algorithms the server offers. The zero value is not
// useful; start from [DefaultConfig] or call [Config.Normalize].
type Config struct {
	// KeyExchanges are the post-quantum hybrid key exchanges, in preference
	// order. Empty means [DefaultKeyExchanges]. The client's order decides
	// in the end.
	KeyExchanges []string

	// AllowClassical additionally accepts ClassicalKeyExchanges, for clients
	// with no post-quantum key exchange (OpenSSH before 9.0 has none). Off
	// by default so that a scan sees only hybrid key exchange, and sshd
	// clients from OpenSSH 10.1 on warn about the rest.
	AllowClassical bool

	// ClassicalKeyExchanges is what AllowClassical adds. Empty means
	// [DefaultClassicalKeyExchanges].
	ClassicalKeyExchanges []string

	// Ciphers are the transport ciphers. Empty means [DefaultCiphers].
	Ciphers []string

	// MACs are the MACs used by non-AEAD ciphers. Empty means [DefaultMACs].
	MACs []string

	// HostKeys are the host key algorithms to generate, persist and offer.
	// Empty means [DefaultHostKeys].
	HostKeys []string

	// PublicKeyAlgorithms are the user key algorithms accepted for public key
	// authentication. Empty means [DefaultPublicKeyAlgorithms].
	PublicKeyAlgorithms []string
}

// pqKeyExchanges is what [Config.KeyExchanges] may contain.
var pqKeyExchanges = []string{gossh.KeyExchangeMLKEM768X25519}

// DefaultKeyExchanges returns the hybrid key exchanges offered by default.
// x/crypto implements only mlkem768x25519-sha256. It has neither OpenSSH's
// sntrup761x25519-sha512 nor the P-384 ML-KEM-1024 exchange of
// draft-ietf-sshm-mlkem-hybrid-kex.
func DefaultKeyExchanges() []string {
	return []string{gossh.KeyExchangeMLKEM768X25519}
}

// DefaultClassicalKeyExchanges returns the key exchanges AllowClassical adds.
func DefaultClassicalKeyExchanges() []string {
	return []string{gossh.KeyExchangeCurve25519, gossh.KeyExchangeECDHP384}
}

// DefaultCiphers returns the AEAD ciphers offered by default. The CTR
// ciphers and the MAC negotiation they need are left out.
func DefaultCiphers() []string {
	return []string{gossh.CipherAES256GCM, gossh.CipherChaCha20Poly1305, gossh.CipherAES128GCM}
}

// DefaultMACs returns the MACs offered for non-AEAD ciphers, encrypt-then-MAC
// only.
func DefaultMACs() []string {
	return []string{gossh.HMACSHA512ETM, gossh.HMACSHA256ETM}
}

// DefaultHostKeys returns the host key algorithms offered by default: P-384
// and the ML-DSA-44 Ed25519 composite. Clients today pick P-384 because
// OpenSSH lists the composite last; newer ones will pick the composite.
func DefaultHostKeys() []string {
	return []string{HostKeyECDSAP384, HostKeyMLDSA44Ed25519}
}

// DefaultPublicKeyAlgorithms returns the user key algorithms accepted by
// default: ML-DSA, the composite, Ed25519, ECDSA and the FIDO2 key types. RSA
// and DSA are left out.
func DefaultPublicKeyAlgorithms() []string {
	return []string{
		gossh.KeyAlgoMLDSA44Ed25519,
		gossh.KeyAlgoMLDSA44, gossh.KeyAlgoMLDSA65, gossh.KeyAlgoMLDSA87,
		gossh.KeyAlgoED25519, gossh.KeyAlgoSKED25519,
		gossh.KeyAlgoECDSA384, gossh.KeyAlgoECDSA521, gossh.KeyAlgoECDSA256, gossh.KeyAlgoSKECDSA256,
	}
}

// DefaultConfig returns the strict configuration.
func DefaultConfig() Config {
	var c Config
	c.Normalize()
	return c
}

// Normalize fills unset fields with defaults. It is idempotent.
func (c *Config) Normalize() {
	if len(c.KeyExchanges) == 0 {
		c.KeyExchanges = DefaultKeyExchanges()
	}
	if len(c.ClassicalKeyExchanges) == 0 {
		c.ClassicalKeyExchanges = DefaultClassicalKeyExchanges()
	}
	if len(c.Ciphers) == 0 {
		c.Ciphers = DefaultCiphers()
	}
	if len(c.MACs) == 0 {
		c.MACs = DefaultMACs()
	}
	if len(c.HostKeys) == 0 {
		c.HostKeys = DefaultHostKeys()
	}
	if len(c.PublicKeyAlgorithms) == 0 {
		c.PublicKeyAlgorithms = DefaultPublicKeyAlgorithms()
	}
}

// ErrInvalidConfig is returned, wrapped, for a Config that [NewWithConfig]
// rejects.
var ErrInvalidConfig = errors.New("sshd: invalid config")

// validate checks a normalized config. x/crypto silently drops algorithms it
// does not implement, which would turn a typo into a server nobody can reach.
func (c Config) validate() error {
	supported := gossh.SupportedAlgorithms()
	for _, kex := range c.KeyExchanges {
		if !slices.Contains(pqKeyExchanges, kex) {
			return fmt.Errorf("%w: key exchange %q is not post-quantum", ErrInvalidConfig, kex)
		}
	}
	for _, kex := range c.ClassicalKeyExchanges {
		if slices.Contains(pqKeyExchanges, kex) || !slices.Contains(supported.KeyExchanges, kex) {
			return fmt.Errorf("%w: unsupported classical key exchange %q", ErrInvalidConfig, kex)
		}
	}
	for _, cipher := range c.Ciphers {
		if !slices.Contains(supported.Ciphers, cipher) {
			return fmt.Errorf("%w: unsupported cipher %q", ErrInvalidConfig, cipher)
		}
	}
	for _, mac := range c.MACs {
		if !slices.Contains(supported.MACs, mac) {
			return fmt.Errorf("%w: unsupported MAC %q", ErrInvalidConfig, mac)
		}
	}
	for _, alg := range c.HostKeys {
		if _, ok := hostKeyKinds[alg]; !ok {
			return fmt.Errorf("%w: unsupported host key algorithm %q", ErrInvalidConfig, alg)
		}
	}
	for _, alg := range c.PublicKeyAlgorithms {
		if !slices.Contains(supported.PublicKeyAuths, alg) {
			return fmt.Errorf("%w: unsupported public key algorithm %q", ErrInvalidConfig, alg)
		}
	}
	return nil
}

// kexList returns the key exchanges for a normalized, valid config.
func (c Config) kexList() []string {
	out := slices.Clone(c.KeyExchanges)
	if c.AllowClassical {
		out = append(out, c.ClassicalKeyExchanges...)
	}
	return out
}
