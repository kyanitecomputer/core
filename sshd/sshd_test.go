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
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// memStore is an in-memory KeyStore.
type memStore map[string][]byte

func (m memStore) Get(k string) ([]byte, error) {
	v, ok := m[k]
	if !ok {
		return nil, errors.New("not found")
	}
	return v, nil
}

func (m memStore) Set(k string, v []byte) error { m[k] = v; return nil }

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
		conn, chans, reqs, err := gossh.NewServerConn(sConn, srv.cfg)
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
	strict := DefaultConfig()
	lenient := DefaultConfig()
	lenient.AllowClassical = true

	tests := []struct {
		name    string
		server  Config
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
		{name: "classical allowed/curve25519 only", server: lenient, kex: []string{gossh.KeyExchangeCurve25519}, want: gossh.KeyExchangeCurve25519},
		{name: "classical allowed/ecdh P-384 only", server: lenient, kex: []string{gossh.KeyExchangeECDHP384}, want: gossh.KeyExchangeECDHP384},
		{name: "classical allowed/ecdh P-256 only", server: lenient, kex: []string{gossh.KeyExchangeECDHP256}, refused: true},
		{name: "classical allowed/client default still hybrid", server: lenient, want: gossh.KeyExchangeMLKEM768X25519},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, memStore{}, tc.server)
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
	both := DefaultConfig()
	ed := DefaultConfig()
	ed.HostKeys = []string{HostKeyEd25519}
	all := DefaultConfig()
	all.HostKeys = []string{HostKeyECDSAP384, HostKeyMLDSA44Ed25519, HostKeyEd25519}

	tests := []struct {
		name    string
		server  Config
		algos   []string
		want    string
		refused bool
	}{
		{name: "default/client default prefers P-384", server: both, want: gossh.KeyAlgoECDSA384},
		{name: "default/composite only", server: both, algos: []string{gossh.KeyAlgoMLDSA44Ed25519}, want: gossh.KeyAlgoMLDSA44Ed25519},
		{name: "default/P-384 only", server: both, algos: []string{gossh.KeyAlgoECDSA384}, want: gossh.KeyAlgoECDSA384},
		{name: "default/Ed25519 not offered", server: both, algos: []string{gossh.KeyAlgoED25519}, refused: true},
		{name: "default/P-256 not offered", server: both, algos: []string{gossh.KeyAlgoECDSA256}, refused: true},
		{name: "Ed25519 only server", server: ed, algos: []string{gossh.KeyAlgoED25519}, want: gossh.KeyAlgoED25519},
		{name: "Ed25519 only server/P-384 client", server: ed, algos: []string{gossh.KeyAlgoECDSA384}, refused: true},
		{name: "all three/Ed25519", server: all, algos: []string{gossh.KeyAlgoED25519}, want: gossh.KeyAlgoED25519},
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

func signerOf(t *testing.T, key any) gossh.Signer {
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
	cfg.HostKeys = []string{HostKeyECDSAP384, HostKeyMLDSA44Ed25519, HostKeyEd25519}
	first := newServer(t, store, cfg)
	second := newServer(t, store, cfg)

	for _, algo := range cfg.HostKeys {
		if len(store[hostKeyKinds[algo].slot]) == 0 {
			t.Errorf("%s: host key not persisted", algo)
		}
	}
	for _, algo := range cfg.HostKeys {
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

func TestLegacyEd25519HostKeyStillLoads(t *testing.T) {
	_, legacy, _ := ed25519.GenerateKey(rand.Reader)
	store := memStore{keyHostKey: []byte(legacy)}
	cfg := DefaultConfig()
	cfg.HostKeys = []string{HostKeyEd25519}
	srv := newServer(t, store, cfg)
	r := handshake(t, srv, &gossh.ClientConfig{HostKeyAlgorithms: []string{gossh.KeyAlgoED25519}})
	if r.clientErr != nil {
		t.Fatalf("handshake: %v", r.clientErr)
	}
	if got := r.hostKey.Marshal(); string(got) != string(signerOf(t, legacy).PublicKey().Marshal()) {
		t.Fatal("stored Ed25519 host key was replaced")
	}
}

func TestCorruptHostKeyIsAnError(t *testing.T) {
	for _, algo := range []string{HostKeyECDSAP384, HostKeyMLDSA44Ed25519, HostKeyEd25519} {
		t.Run(algo, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.HostKeys = []string{algo}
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
		{"classical key exchange in KeyExchanges", func(c *Config) { c.KeyExchanges = []string{gossh.KeyExchangeCurve25519} }},
		{"PQ key exchange in ClassicalKeyExchanges", func(c *Config) { c.ClassicalKeyExchanges = []string{gossh.KeyExchangeMLKEM768X25519} }},
		{"unknown classical key exchange", func(c *Config) { c.ClassicalKeyExchanges = []string{"nope"} }},
		{"unknown cipher", func(c *Config) { c.Ciphers = []string{"nope"} }},
		{"unknown MAC", func(c *Config) { c.MACs = []string{"nope"} }},
		{"unknown host key", func(c *Config) { c.HostKeys = []string{"nope"} }},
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
	if strings.Join(a.KeyExchanges, ",") != strings.Join(b.KeyExchanges, ",") ||
		strings.Join(a.HostKeys, ",") != strings.Join(b.HostKeys, ",") {
		t.Fatalf("Normalize changed a normalized config: %+v vs %+v", a, b)
	}
	if got := DefaultConfig(); got.AllowClassical || len(got.KeyExchanges) != 1 {
		t.Fatalf("DefaultConfig = %+v, want strict with one hybrid key exchange", got)
	}
}
