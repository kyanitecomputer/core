// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"errors"
	"fmt"
	"slices"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"src.kyanite.computer/core/cryptopolicy"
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

	// HostKeyMLDSA65 is ML-DSA-65 alone, for clients that verify it without
	// the Ed25519 half.
	HostKeyMLDSA65 = gossh.KeyAlgoMLDSA65
)

// RSAMinBits is the smallest RSA user key accepted when an operator adds an
// RSA algorithm to [Config.PublicKeyAlgorithms].
const RSAMinBits = 3072

// Key exchange methods beyond the ones x/crypto names.
const (
	// KeyExchangeMLKEM1024P384 is mlkem1024nistp384-sha384 of RFC 10042, the
	// CNSA 2.0 pair. x/crypto does not implement it yet; [DefaultKeyExchanges]
	// lists it once SupportedAlgorithms does.
	KeyExchangeMLKEM1024P384 = "mlkem1024nistp384-sha384"
)

// Defaults of the limits in [Config].
const (
	DefaultLoginTimeout = 30 * time.Second
	DefaultKeepAlive    = 30 * time.Second
	DefaultKeepAliveMax = 3
	DefaultMaxConns     = 8
	DefaultMaxLogins    = 4
)

// Config selects what a build allows. The zero value is not useful; start from
// [DefaultConfig] or call [Config.Normalize].
//
// Each list of algorithms is in tiers from the strongest (see [cryptopolicy]). A [Server]
// starts at level 0, the first tier of every list, and [Server.SetLevel]
// opens the weaker tiers, never more than the build lists. A list with fewer
// tiers than the level stays at its weakest.
type Config struct {
	// KeyExchanges are the key exchanges. The first tier must hold
	// post-quantum hybrids only, so that a scan of the device sees nothing
	// else; later tiers may hold classical ones, for clients with no hybrid
	// key exchange (OpenSSH before 9.0 has none; OpenSSH clients from 10.1 on
	// warn about the rest). The client's order decides within a tier.
	// Empty means [DefaultKeyExchanges].
	KeyExchanges cryptopolicy.Tiers[string]

	// Ciphers are the transport ciphers. Empty means [DefaultCiphers].
	Ciphers cryptopolicy.Tiers[string]

	// MACs are the MACs used by non-AEAD ciphers. Empty means [DefaultMACs].
	MACs cryptopolicy.Tiers[string]

	// HostKeys are the host key algorithms to generate, persist and offer.
	// Every one listed is generated at the first start, whatever the level.
	// Empty means [DefaultHostKeys].
	HostKeys cryptopolicy.Tiers[string]

	// PublicKeyAlgorithms are the user key algorithms accepted for public key
	// authentication. They are not part of the downgrade levels. Empty means
	// [DefaultPublicKeyAlgorithms].
	PublicKeyAlgorithms []string

	// LoginTimeout is how long a client may take from the connection to the end
	// of its login. Zero means [DefaultLoginTimeout].
	LoginTimeout time.Duration

	// KeepAlive is the time between questions to a logged in client whether it
	// is still there. A connection ends when a question has no answer after
	// KeepAliveMax times that. A client that is idle but answers stays. Zero
	// means [DefaultKeepAlive] and [DefaultKeepAliveMax].
	KeepAlive    time.Duration
	KeepAliveMax int

	// MaxConns bounds the connections, and MaxLogins those of them that are not
	// logged in yet. One more is closed at once. The network stack of a device
	// has few sockets, which all its servers share. Zero means
	// [DefaultMaxConns] and [DefaultMaxLogins].
	MaxConns, MaxLogins int
}

// pqKeyExchanges is what the first tier of [Config.KeyExchanges] may contain.
var pqKeyExchanges = []string{gossh.KeyExchangeMLKEM768X25519, KeyExchangeMLKEM1024P384}

// DefaultKeyExchanges returns the allowed key exchanges. The first tier is the
// hybrid mlkem768x25519-sha256 and, when x/crypto implements it, the P-384
// ML-KEM-1024 exchange of RFC 10042. The second is X25519 and ECDH P-384.
// x/crypto has neither OpenSSH's sntrup761x25519-sha512 nor, as of v0.62, the
// P-384 exchange.
func DefaultKeyExchanges() cryptopolicy.Tiers[string] {
	pq := []string{gossh.KeyExchangeMLKEM768X25519}
	if slices.Contains(gossh.SupportedAlgorithms().KeyExchanges, KeyExchangeMLKEM1024P384) {
		pq = append(pq, KeyExchangeMLKEM1024P384)
	}
	return cryptopolicy.Tiers[string]{
		pq,
		{gossh.KeyExchangeCurve25519, gossh.KeyExchangeECDHP384},
	}
}

// DefaultCiphers returns the AEAD ciphers allowed by default. The CTR
// ciphers and the MAC negotiation they need are left out.
func DefaultCiphers() cryptopolicy.Tiers[string] {
	return cryptopolicy.Tiers[string]{{gossh.CipherAES256GCM, gossh.CipherChaCha20Poly1305, gossh.CipherAES128GCM}}
}

// DefaultMACs returns the MACs allowed for non-AEAD ciphers, encrypt-then-MAC
// only.
func DefaultMACs() cryptopolicy.Tiers[string] {
	return cryptopolicy.Tiers[string]{{gossh.HMACSHA512ETM, gossh.HMACSHA256ETM}}
}

// DefaultHostKeys returns the host key algorithms allowed by default: P-384,
// the ML-DSA-44 Ed25519 composite and ML-DSA-65, in one tier because a client
// that knows only one of them must still reach the device. Clients today pick
// P-384 because OpenSSH lists the others last; newer ones will pick the
// composite.
func DefaultHostKeys() cryptopolicy.Tiers[string] {
	return cryptopolicy.Tiers[string]{{HostKeyECDSAP384, HostKeyMLDSA44Ed25519, HostKeyMLDSA65}}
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

// DefaultConfig returns the default configuration.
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
	if c.LoginTimeout == 0 {
		c.LoginTimeout = DefaultLoginTimeout
	}
	if c.KeepAlive == 0 {
		c.KeepAlive = DefaultKeepAlive
	}
	if c.KeepAliveMax == 0 {
		c.KeepAliveMax = DefaultKeepAliveMax
	}
	if c.MaxConns == 0 {
		c.MaxConns = DefaultMaxConns
	}
	if c.MaxLogins == 0 {
		c.MaxLogins = DefaultMaxLogins
	}
}

// ErrInvalidConfig is returned, wrapped, for a Config that [NewWithConfig]
// rejects.
var ErrInvalidConfig = errors.New("sshd: invalid config")

// validate checks a normalized config. x/crypto silently drops algorithms it
// does not implement, which would turn a typo into a server nobody can reach.
func (c Config) validate() error {
	if c.LoginTimeout < 0 || c.KeepAlive < 0 || c.KeepAliveMax < 0 || c.MaxConns < 0 || c.MaxLogins < 0 {
		return fmt.Errorf("%w: a limit is negative", ErrInvalidConfig)
	}
	supported := gossh.SupportedAlgorithms()
	for name, t := range map[string]cryptopolicy.Tiers[string]{
		"key exchanges": c.KeyExchanges, "ciphers": c.Ciphers, "MACs": c.MACs, "host keys": c.HostKeys,
	} {
		if err := t.Validate(); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalidConfig, name, err)
		}
	}
	for _, kex := range c.KeyExchanges[0] {
		if !slices.Contains(pqKeyExchanges, kex) {
			return fmt.Errorf("%w: key exchange %q in the first tier is not post-quantum", ErrInvalidConfig, kex)
		}
	}
	for _, kex := range c.KeyExchanges.Allowed() {
		if !slices.Contains(supported.KeyExchanges, kex) {
			return fmt.Errorf("%w: unsupported key exchange %q", ErrInvalidConfig, kex)
		}
	}
	for _, cipher := range c.Ciphers.Allowed() {
		if !slices.Contains(supported.Ciphers, cipher) {
			return fmt.Errorf("%w: unsupported cipher %q", ErrInvalidConfig, cipher)
		}
	}
	for _, mac := range c.MACs.Allowed() {
		if !slices.Contains(supported.MACs, mac) {
			return fmt.Errorf("%w: unsupported MAC %q", ErrInvalidConfig, mac)
		}
	}
	for _, alg := range c.HostKeys.Allowed() {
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
