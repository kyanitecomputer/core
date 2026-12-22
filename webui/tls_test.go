package webui

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"src.kyanite.computer/core/cfgstore"
	"src.kyanite.computer/core/pqtls"
)

// memStore is an in-memory CertStore for tests.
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

func TestCertificateGeneratesAndPersists(t *testing.T) {
	store := memStore{}
	cert, err := Certificate(store, []string{"ast2700-dcscm", "192.168.0.2"})
	if err != nil {
		t.Fatalf("Certificate: %v", err)
	}
	if len(store[keyTLSCert]) == 0 || len(store[keyTLSKey]) == 0 {
		t.Fatal("cert/key not persisted")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "ast2700-dcscm" {
		t.Fatalf("DNS SANs = %v", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "192.168.0.2" {
		t.Fatalf("IP SANs = %v", leaf.IPAddresses)
	}
}

func TestCertificateIsP384(t *testing.T) {
	cert, err := Certificate(memStore{}, []string{"host"})
	if err != nil {
		t.Fatalf("Certificate: %v", err)
	}
	if got := leafOf(t, cert).PublicKeyAlgorithm; got != x509.ECDSA {
		t.Fatalf("key = %v, want ECDSA", got)
	}
}

func leafOf(t *testing.T, cert tls.Certificate) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return leaf
}

func TestCertificatesGeneratesBothAndReuses(t *testing.T) {
	store := memStore{}
	certs, err := Certificates(store, []string{"host"})
	if err != nil {
		t.Fatalf("Certificates: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certificates, want 2", len(certs))
	}
	if got := leafOf(t, certs[0]).PublicKeyAlgorithm; got != x509.ECDSA {
		t.Fatalf("first key = %v, want ECDSA", got)
	}
	if got := leafOf(t, certs[1]).PublicKeyAlgorithm; got != x509.MLDSA {
		t.Fatalf("second key = %v, want ML-DSA", got)
	}
	again, err := Certificates(store, []string{"host"})
	if err != nil {
		t.Fatalf("second Certificates: %v", err)
	}
	for i := range certs {
		if string(certs[i].Certificate[0]) != string(again[i].Certificate[0]) {
			t.Fatalf("certificate %d regenerated instead of reused", i)
		}
	}
}

// caSigned returns a PEM pair whose leaf is signed by another key.
func caSigned(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	caPEM, caKey, err := pqtls.GenerateSelfSigned(pqtls.DefaultCertConfig("ca"))
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	ca, err := tls.X509KeyPair(caPEM, caKey)
	if err != nil {
		t.Fatalf("CA pair: %v", err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "host"},
		DNSNames:     []string{"host"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, leafOf(t, ca), &priv.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatalf("sign leaf: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestCertificatesUploadedCASignedServedAlone(t *testing.T) {
	store := memStore{}
	certPEM, keyPEM := caSigned(t)
	if err := SetCertificate(store, certPEM, keyPEM); err != nil {
		t.Fatalf("SetCertificate: %v", err)
	}
	certs, err := Certificates(store, []string{"host"})
	if err != nil {
		t.Fatalf("Certificates: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certificates, want only the uploaded one", len(certs))
	}
}

func TestSetCertificateDropsGeneratedMLDSA(t *testing.T) {
	store := memStore{}
	if _, err := Certificates(store, []string{"host"}); err != nil {
		t.Fatalf("Certificates: %v", err)
	}
	certPEM, keyPEM := caSigned(t)
	if err := SetCertificate(store, certPEM, keyPEM); err != nil {
		t.Fatalf("SetCertificate: %v", err)
	}
	certs, err := Certificates(store, []string{"host"})
	if err != nil {
		t.Fatalf("Certificates: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certificates after upload, want 1", len(certs))
	}
}

// TestServeTLS runs the HTTPS server the way the runtimes do and checks what
// a client negotiates with it.
func TestServeTLS(t *testing.T) {
	certs, err := Certificates(memStore{}, []string{"bmc.test"})
	if err != nil {
		t.Fatalf("Certificates: %v", err)
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(leafOf(t, c))
	}
	cfg, err := pqtls.DefaultConfig().Server(certs...)
	if err != nil {
		t.Fatalf("Server: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Group", r.TLS.CurveID.String())
		w.Header().Set("X-Proto", r.Proto)
	})
	go func() { served <- serveTLS(ctx, ln, h, cfg) }()

	client := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}}
	resp, err := client.Get("https://bmc.test/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("X-Group"); got != tls.X25519MLKEM768.String() {
		t.Fatalf("group = %q, want X25519MLKEM768", got)
	}
	wantProto := "HTTP/2.0"
	if !http2Compiled {
		wantProto = "HTTP/1.1"
	}
	if got := resp.Header.Get("X-Proto"); got != wantProto {
		t.Fatalf("proto = %q, want %s", got, wantProto)
	}
	if got := resp.TLS.PeerCertificates[0].PublicKeyAlgorithm; got != x509.MLDSA {
		t.Fatalf("certificate key = %v, want ML-DSA", got)
	}

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		RootCAs:    pool,
		ServerName: "bmc.test",
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	wantALPN := "h2"
	if !http2Compiled {
		wantALPN = "http/1.1"
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != wantALPN {
		t.Errorf("ALPN = %q, want %q", got, wantALPN)
	}
	conn.Close()

	strict := &http.Client{Transport: &http.Transport{
		DialContext: client.Transport.(*http.Transport).DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs:          pool,
			CurvePreferences: []tls.CurveID{tls.X25519},
		},
	}}
	if resp, err := strict.Get("https://bmc.test/"); err == nil {
		resp.Body.Close()
		t.Fatal("classical-only client was served")
	}

	cancel()
	if err := <-served; err != nil {
		t.Fatalf("serveTLS: %v", err)
	}
}

func TestCertificateReusesPersisted(t *testing.T) {
	store := memStore{}
	c1, _ := Certificate(store, []string{"host"})
	c2, err := Certificate(store, []string{"host"})
	if err != nil {
		t.Fatalf("second Certificate: %v", err)
	}
	// Same persisted material ⇒ identical leaf DER (no regeneration).
	if string(c1.Certificate[0]) != string(c2.Certificate[0]) {
		t.Fatal("certificate regenerated instead of reused")
	}
}

func TestStoreReadErrorIsAnError(t *testing.T) {
	stored := memStore{}
	if _, err := Certificates(stored, []string{"host"}); err != nil {
		t.Fatal(err)
	}
	errFlash := errors.New("flash read error")
	for key := range stored {
		t.Run(key, func(t *testing.T) {
			store := maps.Clone(stored)
			if _, err := Certificates(failStore{store, key, errFlash}, []string{"host"}); !errors.Is(err, errFlash) {
				t.Errorf("Certificates = %v, want %v", err, errFlash)
			}
			if !maps.EqualFunc(store, stored, bytes.Equal) {
				t.Error("the stored certificates changed")
			}
		})
	}
}

func TestSetCertificateValidates(t *testing.T) {
	store := memStore{}
	if err := SetCertificate(store, []byte("not a cert"), []byte("not a key")); err == nil {
		t.Fatal("expected validation error for garbage PEM")
	}
	// A generated pair round-trips through SetCertificate and is then reused.
	certPEM, keyPEM, err := pqtls.GenerateSelfSigned(pqtls.DefaultCertConfig("host"))
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if err := SetCertificate(store, certPEM, keyPEM); err != nil {
		t.Fatalf("SetCertificate: %v", err)
	}
	if string(store[keyTLSCert]) != string(certPEM) {
		t.Fatal("uploaded cert not stored")
	}
}

func TestRedirectHandler(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://bmc.local:80/nodes?x=1", nil)
	rec := httptest.NewRecorder()
	RedirectHandler().ServeHTTP(rec, req)
	resp := rec.Result()
	if resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "https://bmc.local/nodes?x=1" {
		t.Fatalf("Location = %q", loc)
	}
}
