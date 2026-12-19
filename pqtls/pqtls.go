// Package pqtls builds the TLS server configuration shared by the Kyanite
// device runtimes (cairn, vein): TLS 1.3 only, hybrid post-quantum key
// exchange, and ML-DSA certificates for the clients that can verify them with
// a P-384 ECDSA certificate for the rest.
//
// # Policy
//
// A build lists the key exchange groups and certificate key types it allows
// in [Config], as tiers from strongest to weakest (see [cryptopolicy]). At
// runtime a [Server] starts at level 0, the first tier only: a client that
// offers no hybrid group is refused, so a scan of the device sees only
// post-quantum key exchange. An operator may call [Server.SetLevel] to open the
// weaker tiers, for a legacy client, but not past what the build lists. The
// level applies to the handshakes that start afterwards. A client that offers
// both a hybrid and a classical group still gets a hybrid one, because
// crypto/tls always prefers it.
//
// TLS 1.3 has a fixed set of cipher suites in crypto/tls that a Config can
// not narrow, so the policy has none to offer.
//
// Everything here is standard library: crypto/tls, crypto/mldsa and
// crypto/x509 from Go 1.27. The package is host-testable and runs unchanged
// under TamaGo.
package pqtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"sync"

	"src.kyanite.computer/core/cryptopolicy"
)

// Config selects what a build allows. The zero value is not useful; start from
// [DefaultConfig] or call [Config.Normalize].
type Config struct {
	// Groups are the key exchange groups, in tiers from the strongest. The
	// first tier must hold hybrid post-quantum groups only; later tiers
	// may hold classical ones. crypto/tls ignores the order within a tier
	// and always prefers X25519MLKEM768. Empty means [DefaultGroups].
	Groups cryptopolicy.Tiers[tls.CurveID]

	// Keys are the key types of the certificates the server may present, in
	// tiers from the strongest. A certificate of another type is never
	// served. Empty means [DefaultKeys].
	Keys cryptopolicy.Tiers[KeyType]

	// DisableSessionTickets turns off TLS session resumption. Tickets stay
	// on by default because a resumed handshake skips the certificate
	// signature, the expensive part on a slow core, and the key exchange
	// still runs on every resumption.
	DisableSessionTickets bool
}

// DefaultGroups returns the allowed groups. The first tier is X25519MLKEM768,
// which Chrome, Firefox and Safari offer, and SecP384r1MLKEM1024, the P-384 /
// ML-KEM-1024 pair for clients that follow CNSA 2.0 (OpenSSL 3.5, NSS with
// policy, other Kyanite peers). The second is X25519 and P-384 for clients
// with no post-quantum key exchange; P-256 is left out to match the P-384
// policy for new keys.
func DefaultGroups() cryptopolicy.Tiers[tls.CurveID] {
	return cryptopolicy.Tiers[tls.CurveID]{
		{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024},
		{tls.X25519, tls.CurveP384},
	}
}

// DefaultKeys returns the allowed certificate key types: ML-DSA-65 for
// clients that verify it and P-384 for the others, in one tier because
// browsers that do not verify ML-DSA still need the P-384 certificate.
func DefaultKeys() cryptopolicy.Tiers[KeyType] {
	return cryptopolicy.Tiers[KeyType]{{MLDSA65, ECDSAP384}}
}

// DefaultConfig returns the default configuration.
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
	if len(c.Keys) == 0 {
		c.Keys = DefaultKeys()
	}
}

// ErrInvalidConfig is returned, wrapped, for a Config that [Config.Server]
// rejects.
var ErrInvalidConfig = errors.New("pqtls: invalid config")

func (c Config) validate() error {
	if err := c.Groups.Validate(); err != nil {
		return fmt.Errorf("%w: groups: %w", ErrInvalidConfig, err)
	}
	if err := c.Keys.Validate(); err != nil {
		return fmt.Errorf("%w: keys: %w", ErrInvalidConfig, err)
	}
	for _, g := range c.Groups[0] {
		if !isPQGroup(g) {
			return fmt.Errorf("%w: group %v in the first tier is not post-quantum", ErrInvalidConfig, g)
		}
	}
	for _, g := range c.Groups.Allowed() {
		if !isPQGroup(g) && !slices.Contains([]tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}, g) {
			return fmt.Errorf("%w: unknown group %v", ErrInvalidConfig, g)
		}
	}
	for _, k := range c.Keys.Allowed() {
		if !k.known() {
			return fmt.Errorf("%w: unknown key type %v", ErrInvalidConfig, k)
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

// Server is a TLS server configuration with a runtime policy level. It is safe
// for concurrent use.
type Server struct {
	cfg   Config
	certs []tls.Certificate
	dial  *cryptopolicy.Dial
	base  *tls.Config

	once    []sync.Once
	byLevel []*tls.Config
}

// New returns the server for certs, which are tried ML-DSA first, then the
// others in the order given; the first one the client's ClientHello supports
// and the level allows is served. A client that does not offer an ML-DSA
// signature scheme therefore gets the P-384 certificate. It is an error to
// pass no certificate, or none of a type the first tier of cfg.Keys allows.
func New(cfg Config, certs ...tls.Certificate) (*Server, error) {
	cfg.Normalize()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%w: no certificate", ErrInvalidConfig)
	}
	certs = slices.Clone(certs)
	slices.SortStableFunc(certs, func(a, b tls.Certificate) int { return rank(a) - rank(b) })
	s := &Server{cfg: cfg, certs: certs}
	s.dial = cryptopolicy.NewDial(cfg.Groups.Len(), cfg.Keys.Len())
	s.once = make([]sync.Once, s.dial.Levels())
	s.byLevel = make([]*tls.Config, s.dial.Levels())
	if len(s.certsAt(0)) == 0 {
		return nil, fmt.Errorf("%w: no certificate of an allowed key type", ErrInvalidConfig)
	}
	s.base = s.build(0)
	s.base.GetConfigForClient = s.forClient
	return s, nil
}

// Server is [New] for a caller that never changes the level, and returns the
// configuration alone.
func (c Config) Server(certs ...tls.Certificate) (*tls.Config, error) {
	s, err := New(c, certs...)
	if err != nil {
		return nil, err
	}
	return s.Config(), nil
}

// Config returns the configuration to serve with. It follows the level of
// the server, and must be used as returned: do not copy and edit it.
func (s *Server) Config() *tls.Config { return s.base }

// Levels returns the number of policy levels the build allows, 0 to
// Levels()-1.
func (s *Server) Levels() int { return s.dial.Levels() }

// Level returns the current policy level.
func (s *Server) Level() cryptopolicy.Level { return s.dial.Level() }

// SetLevel makes l the policy of the handshakes that start afterwards; a
// connection in progress or established is not affected. A level the build
// does not allow is refused with [cryptopolicy.ErrOutsideAllowed].
func (s *Server) SetLevel(l cryptopolicy.Level) error { return s.dial.Set(l) }

// forClient swaps in the configuration of a downgraded level. Level 0 is the
// base configuration itself, so the strict path is plain crypto/tls.
func (s *Server) forClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	l := int(s.dial.Level())
	if l == 0 {
		return nil, nil
	}
	// Built on first use rather than in New because net/http adds "h2" to
	// the NextProtos of the base configuration after New returns.
	s.once[l].Do(func() { s.byLevel[l] = s.build(cryptopolicy.Level(l)) })
	return s.byLevel[l], nil
}

// build returns the configuration for level l. CurvePreferences is always
// set explicitly: crypto/tls enables its default groups, classical ones
// included, only when it is empty, and the GODEBUG settings tlsmlkem and
// tlssecpmlkem would otherwise change what a scan sees.
func (s *Server) build(l cryptopolicy.Level) *tls.Config {
	var c *tls.Config
	if s.base != nil {
		c = s.base.Clone()
		c.GetConfigForClient = nil
	} else {
		c = &tls.Config{
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: s.cfg.DisableSessionTickets,
		}
	}
	c.CurvePreferences = s.cfg.Groups.Enabled(l)
	c.GetCertificate = (&selector{certs: s.certsAt(l)}).get
	return c
}

// certsAt returns the certificates whose key type is enabled at level l.
func (s *Server) certsAt(l cryptopolicy.Level) []tls.Certificate {
	kinds := s.cfg.Keys.Enabled(l)
	return slices.DeleteFunc(slices.Clone(s.certs), func(c tls.Certificate) bool {
		k, ok := KeyOf(c)
		return !ok || !slices.Contains(kinds, k)
	})
}

// KeyOf returns the key type of the leaf key of c, and false for a key type
// this package does not know.
func KeyOf(c tls.Certificate) (KeyType, bool) {
	signer, ok := c.PrivateKey.(crypto.Signer)
	if !ok {
		return 0, false
	}
	switch pub := signer.Public().(type) {
	case *mldsa.PublicKey:
		switch pub.Parameters() {
		case mldsa.MLDSA44():
			return MLDSA44, true
		case mldsa.MLDSA65():
			return MLDSA65, true
		case mldsa.MLDSA87():
			return MLDSA87, true
		}
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P384():
			return ECDSAP384, true
		case elliptic.P256():
			return ECDSAP256, true
		}
	case *rsa.PublicKey:
		return RSA, true
	}
	return 0, false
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
