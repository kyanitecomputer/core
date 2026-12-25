// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"src.kyanite.computer/core/cfgstore"
	"src.kyanite.computer/core/cryptopolicy"
)

// memStore is an in-memory KeyStore.
type memStore map[string][]byte

func (m memStore) Get(k string) ([]byte, error) {
	v, ok := m[k]
	if !ok {
		return nil, cfgstore.ErrNotFound
	}
	return v, nil
}

func (m memStore) Set(k string, v []byte) error { m[k] = v; return nil }

// failStore is a memStore whose value under key cannot be read.
type failStore struct {
	memStore
	key string
	err error
}

func (s failStore) Get(k string) ([]byte, error) {
	if k == s.key {
		return nil, s.err
	}
	return s.memStore.Get(k)
}

func newServer(t testing.TB, store memStore, cfg Config) *Server {
	t.Helper()
	srv, err := NewWithConfig(store, func(io.ReadWriter) {}, cfg)
	if err != nil {
		t.Fatalf("NewWithConfig: %v", err)
	}
	return srv
}

// result is what one in-memory SSH handshake produced.
type result struct {
	algs      gossh.NegotiatedAlgorithms
	hostKey   gossh.PublicKey
	clientErr error
	serverErr error
}

// loopback returns the two ends of a TCP connection on the loopback
// interface. Both SSH peers send before they read, which deadlocks on the
// unbuffered net.Pipe.
func loopback(t testing.TB) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	server = <-accepted
	deadline := time.Now().Add(time.Minute)
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// handshake runs the SSH handshake and user authentication between a client
// built from cc and srv over a loopback connection.
func handshake(t testing.TB, srv *Server, cc *gossh.ClientConfig) result {
	t.Helper()
	cc.User = "admin"
	if cc.Auth == nil {
		cc.Auth = []gossh.AuthMethod{gossh.Password("admin")}
	}
	var r result
	cc.HostKeyCallback = func(_ string, _ net.Addr, key gossh.PublicKey) error {
		r.hostKey = key
		return nil
	}

	cConn, sConn := loopback(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer sConn.Close()
		conn, chans, reqs, err := gossh.NewServerConn(sConn, srv.config())
		if err != nil {
			r.serverErr = err
			return
		}
		go gossh.DiscardRequests(reqs)
		go func() {
			for range chans {
			}
		}()
		_ = conn.Wait()
	}()

	conn, chans, reqs, err := gossh.NewClientConn(cConn, "bmc", cc)
	if err != nil {
		r.clientErr = err
		cConn.Close()
		<-done
		return r
	}
	r.algs = conn.(gossh.AlgorithmsConnMetadata).Algorithms()
	go gossh.DiscardRequests(reqs)
	go func() {
		for range chans {
		}
	}()
	conn.Close()
	<-done
	return r
}

func TestHandshakeKeyExchange(t *testing.T) {
	const strict, lenient cryptopolicy.Level = 0, 1

	tests := []struct {
		name    string
		server  cryptopolicy.Level
		kex     []string
		want    string
		refused bool
	}{
		{name: "strict/client default", server: strict, want: gossh.KeyExchangeMLKEM768X25519},
		{
			name: "strict/hybrid and classical offered", server: strict,
			kex: []string{gossh.KeyExchangeCurve25519, gossh.KeyExchangeMLKEM768X25519}, want: gossh.KeyExchangeMLKEM768X25519,
		},
		{name: "strict/curve25519 only", server: strict, kex: []string{gossh.KeyExchangeCurve25519}, refused: true},
		{name: "strict/ecdh P-384 only", server: strict, kex: []string{gossh.KeyExchangeECDHP384}, refused: true},
		{name: "strict/ecdh P-256 only", server: strict, kex: []string{gossh.KeyExchangeECDHP256}, refused: true},
		{name: "strict/dh group14 only", server: strict, kex: []string{gossh.KeyExchangeDH14SHA256}, refused: true},
		{name: "downgraded/curve25519 only", server: lenient, kex: []string{gossh.KeyExchangeCurve25519}, want: gossh.KeyExchangeCurve25519},
		{name: "downgraded/ecdh P-384 only", server: lenient, kex: []string{gossh.KeyExchangeECDHP384}, want: gossh.KeyExchangeECDHP384},
		{name: "downgraded/ecdh P-256 only", server: lenient, kex: []string{gossh.KeyExchangeECDHP256}, refused: true},
		{name: "downgraded/client default still hybrid", server: lenient, want: gossh.KeyExchangeMLKEM768X25519},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, memStore{}, DefaultConfig())
			if err := srv.SetLevel(tc.server); err != nil {
				t.Fatal(err)
			}
			r := handshake(t, srv, &gossh.ClientConfig{KeyExchanges: tc.kex})
			if tc.refused {
				if r.clientErr == nil || r.serverErr == nil {
					t.Fatalf("handshake succeeded (client %v, server %v), want it refused", r.clientErr, r.serverErr)
				}
				if !strings.Contains(r.serverErr.Error(), "no common algorithm for key exchange") {
					t.Fatalf("server error = %v, want a key exchange mismatch", r.serverErr)
				}
				return
			}
			if r.clientErr != nil || r.serverErr != nil {
				t.Fatalf("handshake failed: client %v, server %v", r.clientErr, r.serverErr)
			}
			if r.algs.KeyExchange != tc.want {
				t.Fatalf("key exchange = %q, want %q", r.algs.KeyExchange, tc.want)
			}
		})
	}
}

func TestHandshakeHostKey(t *testing.T) {
	def := DefaultConfig()
	p384 := DefaultConfig()
	p384.HostKeys = cryptopolicy.Tiers[string]{{HostKeyECDSAP384}}

	tests := []struct {
		name    string
		server  Config
		algos   []string
		want    string
		refused bool
	}{
		{name: "default/client default prefers P-384", server: def, want: gossh.KeyAlgoECDSA384},
		{name: "default/composite only", server: def, algos: []string{gossh.KeyAlgoMLDSA44Ed25519}, want: gossh.KeyAlgoMLDSA44Ed25519},
		{name: "default/ML-DSA-65 only", server: def, algos: []string{gossh.KeyAlgoMLDSA65}, want: gossh.KeyAlgoMLDSA65},
		{name: "default/P-384 only", server: def, algos: []string{gossh.KeyAlgoECDSA384}, want: gossh.KeyAlgoECDSA384},
		{name: "default/Ed25519 not offered", server: def, algos: []string{gossh.KeyAlgoED25519}, refused: true},
		{name: "default/P-256 not offered", server: def, algos: []string{gossh.KeyAlgoECDSA256}, refused: true},
		{name: "P-384 only server/ML-DSA-65 client", server: p384, algos: []string{gossh.KeyAlgoMLDSA65}, refused: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, memStore{}, tc.server)
			r := handshake(t, srv, &gossh.ClientConfig{HostKeyAlgorithms: tc.algos})
			if tc.refused {
				if r.clientErr == nil || r.serverErr == nil {
					t.Fatalf("handshake succeeded (client %v, server %v), want it refused", r.clientErr, r.serverErr)
				}
				return
			}
			if r.clientErr != nil || r.serverErr != nil {
				t.Fatalf("handshake failed: client %v, server %v", r.clientErr, r.serverErr)
			}
			if r.algs.HostKey != tc.want || r.hostKey.Type() != tc.want {
				t.Fatalf("host key = %q (key type %q), want %q", r.algs.HostKey, r.hostKey.Type(), tc.want)
			}
		})
	}
}

func TestHandshakeCiphers(t *testing.T) {
	tests := []struct {
		name    string
		ciphers []string
		want    string
		refused bool
	}{
		{name: "client default", want: gossh.CipherAES128GCM},
		{name: "AES-256-GCM", ciphers: []string{gossh.CipherAES256GCM}, want: gossh.CipherAES256GCM},
		{name: "ChaCha20-Poly1305", ciphers: []string{gossh.CipherChaCha20Poly1305}, want: gossh.CipherChaCha20Poly1305},
		{name: "AES-256-CTR", ciphers: []string{gossh.CipherAES256CTR}, refused: true},
		{name: "AES-128-CBC", ciphers: []string{gossh.InsecureCipherAES128CBC}, refused: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, memStore{}, DefaultConfig())
			r := handshake(t, srv, &gossh.ClientConfig{Ciphers: tc.ciphers})
			if tc.refused {
				if r.clientErr == nil {
					t.Fatal("handshake succeeded, want it refused")
				}
				return
			}
			if r.clientErr != nil || r.serverErr != nil {
				t.Fatalf("handshake failed: client %v, server %v", r.clientErr, r.serverErr)
			}
			if r.algs.Read.Cipher != tc.want || r.algs.Write.Cipher != tc.want {
				t.Fatalf("ciphers = %q/%q, want %q", r.algs.Read.Cipher, r.algs.Write.Cipher, tc.want)
			}
		})
	}
}

// authorize stores keys as the authorized_keys of a new store.
func authorize(keys ...gossh.PublicKey) memStore {
	var lines []string
	for _, k := range keys {
		lines = append(lines, base64.StdEncoding.EncodeToString(k.Marshal()))
	}
	return memStore{keyAuthorizedKs: []byte(strings.Join(lines, "\n"))}
}

func signerOf(t testing.TB, key any) gossh.Signer {
	t.Helper()
	s, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return s
}

func TestPublicKeyAuth(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	composite, err := gossh.GenerateCompositeKey(gossh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("composite key: %v", err)
	}
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)

	withRSA := DefaultConfig()
	withRSA.PublicKeyAlgorithms = append(DefaultPublicKeyAlgorithms(), gossh.KeyAlgoRSASHA512)

	tests := []struct {
		name   string
		server Config
		key    any
		ok     bool
	}{
		{"composite", DefaultConfig(), composite, true},
		{"Ed25519", DefaultConfig(), edKey, true},
		{"ECDSA P-384", DefaultConfig(), p384, true},
		{"ECDSA P-256", DefaultConfig(), p256, true},
		{"RSA-2048 not offered", DefaultConfig(), rsa2048, false},
		{"RSA-2048 offered but too short", withRSA, rsa2048, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signer := signerOf(t, tc.key)
			srv := newServer(t, authorize(signer.PublicKey()), tc.server)
			r := handshake(t, srv, &gossh.ClientConfig{Auth: []gossh.AuthMethod{gossh.PublicKeys(signer)}})
			if (r.clientErr == nil) != tc.ok {
				t.Fatalf("client error = %v, want success=%v", r.clientErr, tc.ok)
			}
		})
	}
}

func TestHostKeysPersist(t *testing.T) {
	store := memStore{}
	cfg := DefaultConfig()
	cfg.HostKeys = cryptopolicy.Tiers[string]{{HostKeyECDSAP384, HostKeyMLDSA44Ed25519, HostKeyMLDSA65}}
	first := newServer(t, store, cfg)
	second := newServer(t, store, cfg)

	for _, algo := range cfg.HostKeys.Allowed() {
		if len(store[hostKeyKinds[algo].slot]) == 0 {
			t.Errorf("%s: host key not persisted", algo)
		}
	}
	for _, algo := range cfg.HostKeys.Allowed() {
		a := handshake(t, first, &gossh.ClientConfig{HostKeyAlgorithms: []string{algo}})
		b := handshake(t, second, &gossh.ClientConfig{HostKeyAlgorithms: []string{algo}})
		if a.clientErr != nil || b.clientErr != nil {
			t.Fatalf("%s: handshake failed: %v, %v", algo, a.clientErr, b.clientErr)
		}
		if string(a.hostKey.Marshal()) != string(b.hostKey.Marshal()) {
			t.Errorf("%s: host key changed across restarts", algo)
		}
	}
}

func TestCorruptHostKeyIsAnError(t *testing.T) {
	for _, algo := range []string{HostKeyECDSAP384, HostKeyMLDSA44Ed25519, HostKeyMLDSA65} {
		t.Run(algo, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.HostKeys = cryptopolicy.Tiers[string]{{algo}}
			store := memStore{hostKeyKinds[algo].slot: []byte("garbage")}
			if _, err := NewWithConfig(store, nil, cfg); err == nil {
				t.Fatal("NewWithConfig accepted a corrupt host key")
			}
			if string(store[hostKeyKinds[algo].slot]) != "garbage" {
				t.Fatal("corrupt host key was overwritten")
			}
		})
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"classical key exchange in the first tier", func(c *Config) {
			c.KeyExchanges = cryptopolicy.Tiers[string]{{gossh.KeyExchangeCurve25519}}
		}},
		{"mixed first tier", func(c *Config) {
			c.KeyExchanges = cryptopolicy.Tiers[string]{{gossh.KeyExchangeMLKEM768X25519, gossh.KeyExchangeCurve25519}}
		}},
		{"unknown key exchange in a later tier", func(c *Config) {
			c.KeyExchanges = cryptopolicy.Tiers[string]{{gossh.KeyExchangeMLKEM768X25519}, {"nope"}}
		}},
		{"key exchange in two tiers", func(c *Config) {
			c.KeyExchanges = cryptopolicy.Tiers[string]{{gossh.KeyExchangeMLKEM768X25519}, {gossh.KeyExchangeMLKEM768X25519}}
		}},
		{"empty tier", func(c *Config) {
			c.Ciphers = cryptopolicy.Tiers[string]{{gossh.CipherAES256GCM}, {}}
		}},
		{"unknown cipher", func(c *Config) { c.Ciphers = cryptopolicy.Tiers[string]{{"nope"}} }},
		{"unknown cipher in a later tier", func(c *Config) {
			c.Ciphers = cryptopolicy.Tiers[string]{{gossh.CipherAES256GCM}, {"nope"}}
		}},
		{"unknown MAC", func(c *Config) { c.MACs = cryptopolicy.Tiers[string]{{"nope"}} }},
		{"unknown host key", func(c *Config) { c.HostKeys = cryptopolicy.Tiers[string]{{"nope"}} }},
		{"Ed25519 host key", func(c *Config) { c.HostKeys = cryptopolicy.Tiers[string]{{gossh.KeyAlgoED25519}} }},
		{"negative login timeout", func(c *Config) { c.LoginTimeout = -1 }},
		{"negative number of connections", func(c *Config) { c.MaxConns = -1 }},
		{"unknown public key algorithm", func(c *Config) { c.PublicKeyAlgorithms = []string{"nope"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.edit(&cfg)
			if _, err := NewWithConfig(memStore{}, nil, cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewWithConfig error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestNormalizeIsIdempotent(t *testing.T) {
	var a Config
	a.Normalize()
	b := a
	b.Normalize()
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("Normalize changed a normalized config: %+v vs %+v", a, b)
	}
	if got := DefaultConfig(); len(got.KeyExchanges) != 2 || got.KeyExchanges[0][0] != gossh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("DefaultConfig = %+v, want a hybrid first tier and a classical second", got)
	}
}

func TestSetLevel(t *testing.T) {
	strictOnly := DefaultConfig()
	strictOnly.KeyExchanges = cryptopolicy.Tiers[string]{{gossh.KeyExchangeMLKEM768X25519}}
	tests := []struct {
		name   string
		cfg    Config
		levels int
		set    cryptopolicy.Level
		ok     bool
	}{
		{"default, same level", DefaultConfig(), 2, 0, true},
		{"default, downgrade", DefaultConfig(), 2, 1, true},
		{"default, past the allowed set", DefaultConfig(), 2, 2, false},
		{"default, negative", DefaultConfig(), 2, -1, false},
		{"strict build, no downgrade", strictOnly, 1, 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, memStore{}, tc.cfg)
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

// TestLevelAppliesToNewConnections moves one server down and up again with a
// client that has no hybrid key exchange.
func TestLevelAppliesToNewConnections(t *testing.T) {
	srv := newServer(t, memStore{}, DefaultConfig())
	for _, step := range []struct {
		level cryptopolicy.Level
		ok    bool
	}{{0, false}, {1, true}, {0, false}, {1, true}} {
		if err := srv.SetLevel(step.level); err != nil {
			t.Fatal(err)
		}
		r := handshake(t, srv, &gossh.ClientConfig{KeyExchanges: []string{gossh.KeyExchangeCurve25519}})
		if (r.clientErr == nil && r.serverErr == nil) != step.ok {
			t.Fatalf("level %d: client %v, server %v, want ok=%v", step.level, r.clientErr, r.serverErr, step.ok)
		}
	}
}

// TestLevelNarrowsEveryList gives each list a second tier and checks that the
// client's algorithm is refused at level 0 and accepted at level 1.
func TestLevelNarrowsEveryList(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Ciphers = cryptopolicy.Tiers[string]{{gossh.CipherAES256GCM}, {gossh.CipherAES128GCM}}
	cfg.HostKeys = cryptopolicy.Tiers[string]{{HostKeyMLDSA44Ed25519}, {HostKeyECDSAP384}}
	tests := []struct {
		name   string
		client gossh.ClientConfig
		want   string
		got    func(result) string
	}{
		{"cipher", gossh.ClientConfig{Ciphers: []string{gossh.CipherAES128GCM}}, gossh.CipherAES128GCM,
			func(r result) string { return r.algs.Read.Cipher }},
		{"host key", gossh.ClientConfig{HostKeyAlgorithms: []string{gossh.KeyAlgoECDSA384}}, gossh.KeyAlgoECDSA384,
			func(r result) string { return r.algs.HostKey }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, memStore{}, cfg)
			down := tc.client
			if r := handshake(t, srv, &down); r.clientErr == nil {
				t.Fatalf("level 0 accepted %s", tc.name)
			}
			if err := srv.SetLevel(1); err != nil {
				t.Fatal(err)
			}
			up := tc.client
			r := handshake(t, srv, &up)
			if r.clientErr != nil || r.serverErr != nil || tc.got(r) != tc.want {
				t.Fatalf("level 1: client %v, server %v, got %q, want %q", r.clientErr, r.serverErr, tc.got(r), tc.want)
			}
		})
	}
}

func TestLevelConcurrent(t *testing.T) {
	srv := newServer(t, memStore{}, DefaultConfig())
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for j := range 4 {
				_ = srv.SetLevel(cryptopolicy.Level((i + j) % 2))
				r := handshake(t, srv, &gossh.ClientConfig{KeyExchanges: []string{gossh.KeyExchangeMLKEM768X25519}})
				if r.clientErr != nil || r.serverErr != nil {
					t.Errorf("handshake failed: client %v, server %v", r.clientErr, r.serverErr)
				}
			}
		})
	}
	wg.Wait()
}

// TestKeyExchangeMLKEM1024P384 follows x/crypto: the exchange is refused as
// unsupported until it implements it, then it must be listed by default and
// negotiable.
func TestKeyExchangeMLKEM1024P384(t *testing.T) {
	supported := slices.Contains(gossh.SupportedAlgorithms().KeyExchanges, KeyExchangeMLKEM1024P384)
	if got := slices.Contains(DefaultKeyExchanges()[0], KeyExchangeMLKEM1024P384); got != supported {
		t.Fatalf("default lists it = %v, x/crypto supports it = %v", got, supported)
	}
	cfg := DefaultConfig()
	cfg.KeyExchanges = cryptopolicy.Tiers[string]{{KeyExchangeMLKEM1024P384}}
	srv, err := NewWithConfig(memStore{}, nil, cfg)
	if !supported {
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("NewWithConfig error = %v, want ErrInvalidConfig", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	r := handshake(t, srv, &gossh.ClientConfig{KeyExchanges: []string{KeyExchangeMLKEM1024P384}})
	if r.clientErr != nil || r.algs.KeyExchange != KeyExchangeMLKEM1024P384 {
		t.Fatalf("handshake: %v, key exchange %q", r.clientErr, r.algs.KeyExchange)
	}
}

func TestStoreReadErrorIsAnError(t *testing.T) {
	errRead := errors.New("flash read error")
	for _, key := range []string{keyPassword, keyAuthorizedKs, hostKeyKinds[HostKeyECDSAP384].slot} {
		t.Run(key, func(t *testing.T) {
			store := memStore{key: []byte("stored")}
			if _, err := New(failStore{store, key, errRead}, nil); !errors.Is(err, errRead) {
				t.Errorf("New = %v, want %v", err, errRead)
			}
			if got := string(store[key]); got != "stored" {
				t.Errorf("stored value is now %q", got)
			}
		})
	}
}

func FuzzLoadAuthorizedKeys(f *testing.F) {
	key := signerOf(f, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))).PublicKey()
	f.Add([]byte(base64.StdEncoding.EncodeToString(key.Marshal()) + "\n# comment\n\nnot base64"))
	f.Add([]byte("AAAA"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		keys, err := loadAuthorizedKeys(memStore{keyAuthorizedKs: raw})
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if k == nil {
				t.Fatal("nil key")
			}
		}
	})
}
