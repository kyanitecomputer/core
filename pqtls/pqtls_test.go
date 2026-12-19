// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package pqtls_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"src.kyanite.computer/core/cryptopolicy"
	"src.kyanite.computer/core/pqtls"
)

const testHost = "bmc.test"

// material is a pair of generated certificates and a pool that trusts both.
type material struct {
	p384, mldsa tls.Certificate
	pool        *x509.CertPool
}

var testMaterial = sync.OnceValue(func() material {
	m := material{pool: x509.NewCertPool()}
	m.p384 = generate(m.pool, pqtls.ECDSAP384)
	m.mldsa = generate(m.pool, pqtls.MLDSA65)
	return m
})

// generate returns a self-signed certificate for testHost and trusts it in pool.
func generate(pool *x509.CertPool, key pqtls.KeyType) tls.Certificate {
	cfg := pqtls.DefaultCertConfig(testHost)
	cfg.Key = key
	certPEM, keyPEM, err := pqtls.GenerateSelfSigned(cfg)
	if err != nil {
		panic(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		panic(err)
	}
	if !pool.AppendCertsFromPEM(certPEM) {
		panic("append certificate")
	}
	return cert
}

// result is what one in-memory handshake produced.
type result struct {
	client, server tls.ConnectionState
	clientErr      error
	serverErr      error
}

// handshake runs a full TLS handshake between client and server over an
// in-memory connection, then moves one byte so the client has read the
// session ticket.
func handshake(t *testing.T, serverCfg, clientCfg *tls.Config) result {
	t.Helper()
	cc, sc := net.Pipe()
	deadline := time.Now().Add(time.Minute)
	_ = cc.SetDeadline(deadline)
	_ = sc.SetDeadline(deadline)

	var r result
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer sc.Close()
		srv := tls.Server(sc, serverCfg)
		if r.serverErr = srv.Handshake(); r.serverErr != nil {
			return
		}
		r.server = srv.ConnectionState()
		_, r.serverErr = srv.Write([]byte{1})
	}()

	cli := tls.Client(cc, clientCfg)
	r.clientErr = cli.Handshake()
	if r.clientErr == nil {
		r.client = cli.ConnectionState()
		_, r.clientErr = cli.Read(make([]byte, 1))
	}
	cc.Close()
	<-done
	return r
}

func serverConfig(t *testing.T, cfg pqtls.Config, certs ...tls.Certificate) *tls.Config {
	t.Helper()
	return newServer(t, cfg, 0, certs...).Config()
}

// newServer returns a server of cfg set to the given level.
func newServer(t *testing.T, cfg pqtls.Config, level cryptopolicy.Level, certs ...tls.Certificate) *pqtls.Server {
	t.Helper()
	srv, err := pqtls.New(cfg, certs...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.SetLevel(level); err != nil {
		t.Fatalf("SetLevel(%d): %v", level, err)
	}
	return srv
}

func clientConfig(curves ...tls.CurveID) *tls.Config {
	return &tls.Config{
		RootCAs:          testMaterial().pool,
		ServerName:       testHost,
		CurvePreferences: curves,
	}
}

func TestHandshakeGroups(t *testing.T) {
	m := testMaterial()
	const strict, lenient cryptopolicy.Level = 0, 1

	tests := []struct {
		name    string
		server  cryptopolicy.Level
		client  []tls.CurveID
		want    tls.CurveID
		refused string
	}{
		{name: "strict/client default groups", server: strict, want: tls.X25519MLKEM768},
		{name: "strict/X25519MLKEM768", server: strict, client: []tls.CurveID{tls.X25519MLKEM768}, want: tls.X25519MLKEM768},
		{name: "strict/SecP384r1MLKEM1024", server: strict, client: []tls.CurveID{tls.SecP384r1MLKEM1024}, want: tls.SecP384r1MLKEM1024},
		{
			name: "strict/hybrid and classical offered", server: strict,
			client: []tls.CurveID{tls.X25519, tls.CurveP384, tls.SecP384r1MLKEM1024}, want: tls.SecP384r1MLKEM1024,
		},
		{name: "strict/X25519 only", server: strict, client: []tls.CurveID{tls.X25519}, refused: "no key exchanges supported"},
		{name: "strict/P-384 only", server: strict, client: []tls.CurveID{tls.CurveP384}, refused: "no key exchanges supported"},
		{
			name: "strict/hybrid group outside the set", server: strict,
			client: []tls.CurveID{tls.SecP256r1MLKEM768}, refused: "no key exchanges supported",
		},
		{name: "downgraded/X25519 only", server: lenient, client: []tls.CurveID{tls.X25519}, want: tls.X25519},
		{name: "downgraded/P-384 only", server: lenient, client: []tls.CurveID{tls.CurveP384}, want: tls.CurveP384},
		{
			name: "downgraded/P-256 only", server: lenient,
			client: []tls.CurveID{tls.CurveP256}, refused: "no key exchanges supported",
		},
		{name: "downgraded/PQ client still gets hybrid", server: lenient, want: tls.X25519MLKEM768},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, pqtls.DefaultConfig(), tc.server, m.p384)
			r := handshake(t, srv.Config(), clientConfig(tc.client...))
			if tc.refused != "" {
				if r.clientErr == nil || r.serverErr == nil {
					t.Fatalf("handshake succeeded (client %v, server %v), want it refused", r.clientErr, r.serverErr)
				}
				if !strings.Contains(r.serverErr.Error(), tc.refused) {
					t.Fatalf("server error = %v, want it to contain %q", r.serverErr, tc.refused)
				}
				return
			}
			if r.clientErr != nil || r.serverErr != nil {
				t.Fatalf("handshake failed: client %v, server %v", r.clientErr, r.serverErr)
			}
			if r.client.Version != tls.VersionTLS13 {
				t.Fatalf("version = %#x, want TLS 1.3", r.client.Version)
			}
			if r.client.CurveID != tc.want || r.server.CurveID != tc.want {
				t.Fatalf("group: client %v, server %v, want %v", r.client.CurveID, r.server.CurveID, tc.want)
			}
		})
	}
}

func TestHandshakeRefusesTLS12(t *testing.T) {
	m := testMaterial()
	client := clientConfig()
	client.MaxVersion = tls.VersionTLS12
	r := handshake(t, serverConfig(t, pqtls.DefaultConfig(), m.p384), client)
	if r.clientErr == nil || r.serverErr == nil {
		t.Fatalf("TLS 1.2 handshake succeeded (client %v, server %v)", r.clientErr, r.serverErr)
	}
}

func TestHandshakeCertificateType(t *testing.T) {
	m := testMaterial()
	tests := []struct {
		name  string
		certs []tls.Certificate
		want  x509.PublicKeyAlgorithm
	}{
		{"both, ML-DSA first", []tls.Certificate{m.mldsa, m.p384}, x509.MLDSA},
		{"both, ML-DSA last still wins", []tls.Certificate{m.p384, m.mldsa}, x509.MLDSA},
		{"P-384 only", []tls.Certificate{m.p384}, x509.ECDSA},
		{"ML-DSA only", []tls.Certificate{m.mldsa}, x509.MLDSA},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := handshake(t, serverConfig(t, pqtls.DefaultConfig(), tc.certs...), clientConfig())
			if r.clientErr != nil || r.serverErr != nil {
				t.Fatalf("handshake failed: client %v, server %v", r.clientErr, r.serverErr)
			}
			got := r.client.PeerCertificates[0].PublicKeyAlgorithm
			if got != tc.want {
				t.Fatalf("certificate key = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSessionResumption(t *testing.T) {
	m := testMaterial()
	tests := []struct {
		name     string
		disable  bool
		wantUsed bool
	}{
		{"tickets on", false, true},
		{"tickets off", true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := pqtls.DefaultConfig()
			cfg.DisableSessionTickets = tc.disable
			server := serverConfig(t, cfg, m.mldsa, m.p384)
			client := clientConfig()
			client.ClientSessionCache = tls.NewLRUClientSessionCache(1)

			if r := handshake(t, server, client); r.clientErr != nil || r.serverErr != nil {
				t.Fatalf("first handshake: client %v, server %v", r.clientErr, r.serverErr)
			}
			r := handshake(t, server, client)
			if r.clientErr != nil || r.serverErr != nil {
				t.Fatalf("second handshake: client %v, server %v", r.clientErr, r.serverErr)
			}
			if r.client.DidResume != tc.wantUsed {
				t.Fatalf("DidResume = %v, want %v", r.client.DidResume, tc.wantUsed)
			}
			if r.client.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("group = %v, want a hybrid group on every handshake, resumed or not", r.client.CurveID)
			}
		})
	}
}

// TestCertificateSelection exercises the choice for ClientHellos that crypto/tls
// itself would never send, such as a client without ML-DSA.
func TestCertificateSelection(t *testing.T) {
	m := testMaterial()
	sc := serverConfig(t, pqtls.DefaultConfig(), m.p384, m.mldsa)

	ecdsaOnly := []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA256}
	tests := []struct {
		name    string
		hello   tls.ClientHelloInfo
		want    *tls.Certificate
		wantErr bool
	}{
		{
			name:  "ML-DSA-65 offered",
			hello: tls.ClientHelloInfo{SignatureSchemes: append([]tls.SignatureScheme{tls.MLDSA65}, ecdsaOnly...)},
			want:  &m.mldsa,
		},
		{name: "no ML-DSA offered", hello: tls.ClientHelloInfo{SignatureSchemes: ecdsaOnly}, want: &m.p384},
		{
			name:  "only another ML-DSA set offered",
			hello: tls.ClientHelloInfo{SignatureSchemes: append([]tls.SignatureScheme{tls.MLDSA44}, ecdsaOnly...)},
			want:  &m.p384,
		},
		{
			name: "name outside the SANs",
			hello: tls.ClientHelloInfo{
				ServerName:       "other.test",
				SignatureSchemes: append([]tls.SignatureScheme{tls.MLDSA65}, ecdsaOnly...),
			},
			want: &m.mldsa,
		},
		{
			name: "name outside the SANs, no ML-DSA",
			hello: tls.ClientHelloInfo{
				ServerName:       "other.test",
				SignatureSchemes: ecdsaOnly,
			},
			want: &m.p384,
		},
		{name: "nothing in common", hello: tls.ClientHelloInfo{SignatureSchemes: []tls.SignatureScheme{tls.Ed25519}}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.hello.SupportedVersions = []uint16{tls.VersionTLS13}
			got, err := sc.GetCertificate(&tc.hello)
			if tc.wantErr {
				if err == nil {
					t.Fatal("GetCertificate succeeded, want an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("GetCertificate: %v", err)
			}
			if string(got.Certificate[0]) != string(tc.want.Certificate[0]) {
				t.Fatal("wrong certificate selected")
			}
		})
	}
}

func TestConfigValidation(t *testing.T) {
	m := testMaterial()
	tests := []struct {
		name  string
		edit  func(*pqtls.Config)
		certs []tls.Certificate
	}{
		{"classical group in the first tier", func(c *pqtls.Config) {
			c.Groups = cryptopolicy.Tiers[tls.CurveID]{{tls.X25519}}
		}, []tls.Certificate{m.p384}},
		{"mixed first tier", func(c *pqtls.Config) {
			c.Groups = cryptopolicy.Tiers[tls.CurveID]{{tls.X25519MLKEM768, tls.X25519}}
		}, []tls.Certificate{m.p384}},
		{"unknown group", func(c *pqtls.Config) {
			c.Groups = cryptopolicy.Tiers[tls.CurveID]{{tls.X25519MLKEM768}, {tls.CurveID(1)}}
		}, []tls.Certificate{m.p384}},
		{"group in two tiers", func(c *pqtls.Config) {
			c.Groups = cryptopolicy.Tiers[tls.CurveID]{{tls.X25519MLKEM768}, {tls.X25519, tls.X25519MLKEM768}}
		}, []tls.Certificate{m.p384}},
		{"empty tier", func(c *pqtls.Config) {
			c.Groups = cryptopolicy.Tiers[tls.CurveID]{{tls.X25519MLKEM768}, {}}
		}, []tls.Certificate{m.p384}},
		{"unknown key type", func(c *pqtls.Config) {
			c.Keys = cryptopolicy.Tiers[pqtls.KeyType]{{pqtls.KeyType(99)}}
		}, []tls.Certificate{m.p384}},
		{"no certificate", func(*pqtls.Config) {}, nil},
		{"no certificate of an allowed key type", func(c *pqtls.Config) {
			c.Keys = cryptopolicy.Tiers[pqtls.KeyType]{{pqtls.MLDSA87}}
		}, []tls.Certificate{m.p384, m.mldsa}},
		{"only a certificate of a weaker tier", func(c *pqtls.Config) {
			c.Keys = cryptopolicy.Tiers[pqtls.KeyType]{{pqtls.MLDSA65}, {pqtls.ECDSAP384}}
		}, []tls.Certificate{m.p384}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pqtls.DefaultConfig()
			tc.edit(&cfg)
			if _, err := cfg.Server(tc.certs...); !errors.Is(err, pqtls.ErrInvalidConfig) {
				t.Fatalf("Server error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestNormalizeIsIdempotent(t *testing.T) {
	var a pqtls.Config
	a.Normalize()
	b := a
	b.Normalize()
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("Normalize changed a normalized config: %+v vs %+v", a, b)
	}
	if got := pqtls.DefaultConfig(); len(got.Groups) != 2 || len(got.Keys) != 1 || got.DisableSessionTickets {
		t.Fatalf("DefaultConfig = %+v, want two group tiers, one key tier, tickets on", got)
	}
}

func TestSetLevel(t *testing.T) {
	m := testMaterial()
	strictOnly := pqtls.DefaultConfig()
	strictOnly.Groups = cryptopolicy.Tiers[tls.CurveID]{{tls.X25519MLKEM768}}
	tests := []struct {
		name   string
		cfg    pqtls.Config
		levels int
		set    cryptopolicy.Level
		ok     bool
	}{
		{"default, same level", pqtls.DefaultConfig(), 2, 0, true},
		{"default, downgrade", pqtls.DefaultConfig(), 2, 1, true},
		{"default, past the allowed set", pqtls.DefaultConfig(), 2, 2, false},
		{"default, negative", pqtls.DefaultConfig(), 2, -1, false},
		{"strict build, no downgrade", strictOnly, 1, 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, tc.cfg, 0, m.p384)
			if srv.Levels() != tc.levels {
				t.Fatalf("Levels() = %d, want %d", srv.Levels(), tc.levels)
			}
			err := srv.SetLevel(tc.set)
			if tc.ok != (err == nil) {
				t.Fatalf("SetLevel(%d) = %v, want ok=%v", tc.set, err, tc.ok)
			}
			if !tc.ok && !errors.Is(err, cryptopolicy.ErrOutsideAllowed) {
				t.Fatalf("SetLevel error = %v, want ErrOutsideAllowed", err)
			}
			want := cryptopolicy.Level(0)
			if tc.ok {
				want = tc.set
			}
			if srv.Level() != want {
				t.Fatalf("Level() = %d, want %d", srv.Level(), want)
			}
		})
	}
}

// TestLevelAppliesToNewHandshakes moves one server down and up again with a
// client that has no post-quantum group.
func TestLevelAppliesToNewHandshakes(t *testing.T) {
	srv := newServer(t, pqtls.DefaultConfig(), 0, testMaterial().p384)
	for _, step := range []struct {
		level cryptopolicy.Level
		ok    bool
	}{{0, false}, {1, true}, {0, false}, {1, true}} {
		if err := srv.SetLevel(step.level); err != nil {
			t.Fatal(err)
		}
		r := handshake(t, srv.Config(), clientConfig(tls.X25519))
		if (r.clientErr == nil && r.serverErr == nil) != step.ok {
			t.Fatalf("level %d: client %v, server %v, want ok=%v", step.level, r.clientErr, r.serverErr, step.ok)
		}
	}
}

// TestDowngradedConfigKeepsProtocols checks that the downgraded configuration
// carries the ALPN list net/http adds to the base one after New.
func TestDowngradedConfigKeepsProtocols(t *testing.T) {
	srv := newServer(t, pqtls.DefaultConfig(), 1, testMaterial().p384)
	srv.Config().NextProtos = []string{"h2"}
	client := clientConfig(tls.X25519)
	client.NextProtos = []string{"h2"}
	r := handshake(t, srv.Config(), client)
	if r.clientErr != nil || r.serverErr != nil {
		t.Fatalf("handshake failed: client %v, server %v", r.clientErr, r.serverErr)
	}
	if got := r.client.NegotiatedProtocol; got != "h2" {
		t.Fatalf("protocol = %q, want h2", got)
	}
}

func TestLevelConcurrent(t *testing.T) {
	m := testMaterial()
	srv := newServer(t, pqtls.DefaultConfig(), 0, m.mldsa, m.p384)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for j := range 4 {
				_ = srv.SetLevel(cryptopolicy.Level((i + j) % 2))
				r := handshake(t, srv.Config(), clientConfig(tls.X25519MLKEM768))
				if r.clientErr != nil || r.serverErr != nil {
					t.Errorf("handshake failed: client %v, server %v", r.clientErr, r.serverErr)
				}
			}
		})
	}
	wg.Wait()
}

// TestKeyPolicy narrows the certificates by key type and level, with a client
// that verifies ML-DSA and one that does not.
func TestKeyPolicy(t *testing.T) {
	m := testMaterial()
	cfg := pqtls.DefaultConfig()
	cfg.Keys = cryptopolicy.Tiers[pqtls.KeyType]{{pqtls.MLDSA65}, {pqtls.ECDSAP384}}
	withMLDSA := []tls.SignatureScheme{tls.MLDSA65, tls.ECDSAWithP384AndSHA384}
	without := []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384}
	tests := []struct {
		name    string
		level   cryptopolicy.Level
		schemes []tls.SignatureScheme
		want    *tls.Certificate
	}{
		{"level 0, ML-DSA client", 0, withMLDSA, &m.mldsa},
		{"level 0, client without ML-DSA", 0, without, nil},
		{"level 1, ML-DSA client", 1, withMLDSA, &m.mldsa},
		{"level 1, client without ML-DSA", 1, without, &m.p384},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc := newServer(t, cfg, tc.level, m.p384, m.mldsa).Config()
			hello := &tls.ClientHelloInfo{SignatureSchemes: tc.schemes, SupportedVersions: []uint16{tls.VersionTLS13}}
			get := sc.GetCertificate
			if next, err := sc.GetConfigForClient(hello); err != nil {
				t.Fatal(err)
			} else if next != nil {
				get = next.GetCertificate
			}
			got, err := get(hello)
			if tc.want == nil {
				if err == nil {
					t.Fatal("GetCertificate succeeded, want a refusal")
				}
				return
			}
			if err != nil || string(got.Certificate[0]) != string(tc.want.Certificate[0]) {
				t.Fatalf("GetCertificate = %v, %v; want the other certificate", got != nil, err)
			}
		})
	}
}

func TestKeyOf(t *testing.T) {
	m := testMaterial()
	tests := []struct {
		name string
		cert tls.Certificate
		want pqtls.KeyType
		ok   bool
	}{
		{"P-384", m.p384, pqtls.ECDSAP384, true},
		{"ML-DSA-65", m.mldsa, pqtls.MLDSA65, true},
		{"no key", tls.Certificate{}, 0, false},
	}
	for _, key := range []pqtls.KeyType{pqtls.MLDSA44, pqtls.MLDSA87} {
		tests = append(tests, struct {
			name string
			cert tls.Certificate
			want pqtls.KeyType
			ok   bool
		}{key.String(), generate(x509.NewCertPool(), key), key, true})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := pqtls.KeyOf(tc.cert)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("KeyOf = %v, %v; want %v, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestStrictServerAdvertisesOnlyHybridGroups(t *testing.T) {
	sc := serverConfig(t, pqtls.DefaultConfig(), testMaterial().p384)
	for _, g := range sc.CurvePreferences {
		switch g {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		default:
			t.Fatalf("strict config lists classical group %v", g)
		}
	}
	if sc.MinVersion != tls.VersionTLS13 || sc.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("versions = %#x..%#x, want TLS 1.3 only", sc.MinVersion, sc.MaxVersion)
	}
}
