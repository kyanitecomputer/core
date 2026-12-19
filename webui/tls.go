package webui

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"

	"src.kyanite.computer/core/pqtls"
)

// CertStore is the minimal persistence needed for the TLS material.
// cfgstore.Store satisfies it directly (as does sshd.KeyStore).
type CertStore interface {
	Get(key string) ([]byte, error)
	Set(key string, val []byte) error
}

// KV keys holding the PEM-encoded TLS material. The same slots hold either a
// generated self-signed pair or an operator-uploaded certificate, so uploading
// simply overwrites them and survives reboot. The ML-DSA pair is only ever
// generated here; see [Certificates].
const (
	keyTLSCert = "web.tls_cert" // PEM CERTIFICATE (leaf, optional chain)
	keyTLSKey  = "web.tls_key"  // PEM PRIVATE KEY (PKCS#8)

	keyTLSCertMLDSA = "web.tls_cert_mldsa"
	keyTLSKeyMLDSA  = "web.tls_key_mldsa"
)

// mldsaKey is the parameter set of the generated ML-DSA certificate. ML-DSA-65
// is the NIST category 3 set, matching P-384, and its handshake is 2.4 KB
// smaller than ML-DSA-87's; browsers that verify ML-DSA accept all three.
const mldsaKey = pqtls.MLDSA65

// Certificate returns the classical TLS certificate to serve with. If an
// uploaded or previously generated pair is present in the store it is used;
// otherwise an ECDSA P-384 self-signed certificate is generated for hosts
// (DNS names and/or IPs), persisted, and returned. Browsers warn on the
// self-signed default until an operator uploads a trusted certificate via
// [SetCertificate].
//
// Use [Certificates] to also get the ML-DSA certificate.
func Certificate(store CertStore, hosts []string) (tls.Certificate, error) {
	cert, _, err := classical(store, hosts)
	return cert, err
}

// classical is [Certificate]; generated reports that it made the pair.
func classical(store CertStore, hosts []string) (cert tls.Certificate, generated bool, err error) {
	if stored, ok := load(store, keyTLSCert, keyTLSKey); ok {
		return stored, false, nil
	}
	cert, err = generate(store, hosts, pqtls.ECDSAP384, keyTLSCert, keyTLSKey)
	return cert, true, err
}

// Certificates returns every certificate to serve, for [pqtls.Config.Server]
// or [ListenAndServeTLS]: the classical one from [Certificate] and, when the
// classical one is self-signed, an ML-DSA-65 self-signed one that clients
// verifying ML-DSA are given instead.
//
// A certificate an operator uploaded with [SetCertificate] that is not
// self-signed is served alone. Browsers verifying ML-DSA would otherwise be
// handed an untrusted self-signed certificate in place of the trusted one.
func Certificates(store CertStore, hosts []string) ([]tls.Certificate, error) {
	cert, generated, err := classical(store, hosts)
	if err != nil {
		return nil, err
	}
	certs := []tls.Certificate{cert}
	if pq, ok := load(store, keyTLSCertMLDSA, keyTLSKeyMLDSA); ok {
		return append(certs, pq), nil
	}
	if !generated && !selfSigned(cert) {
		return certs, nil
	}
	pq, err := generate(store, hosts, mldsaKey, keyTLSCertMLDSA, keyTLSKeyMLDSA)
	if err != nil {
		return nil, err
	}
	return append(certs, pq), nil
}

// load returns the pair stored under the given keys, if it is present and valid.
func load(store CertStore, certKey, keyKey string) (tls.Certificate, bool) {
	certPEM, cerr := store.Get(certKey)
	keyPEM, kerr := store.Get(keyKey)
	if cerr != nil || kerr != nil || len(certPEM) == 0 || len(keyPEM) == 0 {
		return tls.Certificate{}, false
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	return cert, err == nil
}

// generate makes a self-signed pair of the given key type and persists it
// under the given keys. A pair that cannot be persisted is still returned and
// is regenerated at the next start.
func generate(store CertStore, hosts []string, key pqtls.KeyType, certKey, keyKey string) (tls.Certificate, error) {
	cfg := pqtls.DefaultCertConfig(hosts...)
	cfg.Key = key
	certPEM, keyPEM, err := pqtls.GenerateSelfSigned(cfg)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("webui: self-signed %v cert: %w", key, err)
	}
	if err := store.Set(certKey, certPEM); err != nil {
		println("[web] WARNING: could not persist TLS cert:", err.Error())
	}
	if err := store.Set(keyKey, keyPEM); err != nil {
		println("[web] WARNING: could not persist TLS key:", err.Error())
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// selfSigned reports whether the leaf of cert signed itself.
func selfSigned(cert tls.Certificate) bool {
	if len(cert.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	return err == nil && leaf.CheckSignatureFrom(leaf) == nil
}

// SetCertificate validates a PEM certificate/key pair and stores it, replacing
// the current (possibly self-signed) material, including any generated ML-DSA
// certificate, which [Certificates] makes again only if the new certificate is
// self-signed. The change takes effect on the next server start. It is the
// entry point for operator certificate upload; a PQ-only deployment uploads
// an ML-DSA pair here.
func SetCertificate(store CertStore, certPEM, keyPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("webui: invalid certificate/key pair: %w", err)
	}
	if err := store.Set(keyTLSCert, certPEM); err != nil {
		return fmt.Errorf("webui: store cert: %w", err)
	}
	if err := store.Set(keyTLSKey, keyPEM); err != nil {
		return fmt.Errorf("webui: store key: %w", err)
	}
	for _, k := range []string{keyTLSCertMLDSA, keyTLSKeyMLDSA} {
		if err := store.Set(k, nil); err != nil {
			return fmt.Errorf("webui: clear ML-DSA cert: %w", err)
		}
	}
	return nil
}

// ListenAndServeTLS serves h over HTTPS on the given TCP port until ctx is
// cancelled, with the strict [pqtls.DefaultConfig]: TLS 1.3, hybrid
// post-quantum key exchange only, and ML-DSA certificates for clients that
// verify them. Go's net/http negotiates HTTP/2 automatically via TLS ALPN. On
// bare metal the listener comes from the lneto stack via net.SocketFunc.
//
// Pass the result of [Certificates] to serve both an ML-DSA and a P-384
// certificate.
func ListenAndServeTLS(ctx context.Context, port uint16, h http.Handler, certs ...tls.Certificate) error {
	cfg, err := pqtls.DefaultConfig().Server(certs...)
	if err != nil {
		return fmt.Errorf("webui: tls config: %w", err)
	}
	return ListenAndServeTLSConfig(ctx, port, h, cfg)
}

// ListenAndServeTLSConfig is [ListenAndServeTLS] with a caller-built
// configuration, for example [pqtls.Server.Config] of a server whose level the
// caller changes at runtime.
func ListenAndServeTLSConfig(ctx context.Context, port uint16, h http.Handler, cfg *tls.Config) error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("webui: listen :%d: %w", port, err)
	}
	return serveTLS(ctx, ln, h, cfg)
}

// serveTLS serves h over HTTPS on ln until ctx is cancelled.
func serveTLS(ctx context.Context, ln net.Listener, h http.Handler, cfg *tls.Config) error {
	srv := newHTTPServer(h)
	srv.TLSConfig = cfg
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("webui: serve tls: %w", err)
	}
	return nil
}

// RedirectHandler returns a handler that permanently redirects every request to
// the same host/path over https. Serve it on :80 with [ListenAndServe] while TLS
// terminates on :443.
func RedirectHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
}
