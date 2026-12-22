package webui

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"

	"src.kyanite.computer/core/cfgstore"
	"src.kyanite.computer/core/pqtls"
)

// CertStore is the minimal persistence needed for the TLS material.
// cfgstore.Store satisfies it directly (as does sshd.KeyStore).
type CertStore interface {
	// Get returns the value of key. Only an error that wraps
	// [cfgstore.ErrNotFound] says that there is none.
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

// deviceConfig returns the pqtls configuration for the slots above: the
// P-384 certificate, then the ML-DSA-65 one unless mldsa is false.
func deviceConfig(store CertStore, hosts []string, mldsa bool) pqtls.DeviceConfig {
	cfg := pqtls.DefaultDeviceConfig(hosts...)
	cfg.Store = certStore{store}
	cfg.Certs = []pqtls.DeviceCert{{Type: pqtls.ECDSAP384, Slot: pqtls.Slot{Cert: keyTLSCert, Key: keyTLSKey}}}
	if mldsa {
		// ML-DSA-65 is the NIST category 3 set, matching P-384, and its
		// handshake is 2.4 KB smaller than ML-DSA-87's; browsers that verify
		// ML-DSA accept all three.
		pq := pqtls.DeviceCert{Type: pqtls.MLDSA65, Slot: pqtls.Slot{Cert: keyTLSCertMLDSA, Key: keyTLSKeyMLDSA}}
		cfg.Certs = append(cfg.Certs, pq)
	}
	return cfg
}

// errRead marks the error of a CertStore that could not be read.
var errRead = errors.New("read certificate store")

// certStore adapts a CertStore to [pqtls.Store], where a missing key is no
// error.
type certStore struct{ CertStore }

func (s certStore) Get(key string) ([]byte, error) {
	v, err := s.CertStore.Get(key)
	if errors.Is(err, cfgstore.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", errRead, key, err)
	}
	return v, nil
}

// provision is [pqtls.Provision] that fails if the store cannot be read, as it
// may hold an operator's certificate. A certificate it could not persist is
// reported on the console: the pair is still served and made again at the next
// start.
func provision(store CertStore, hosts []string, mldsa bool) ([]tls.Certificate, error) {
	certs, res, err := pqtls.Provision(deviceConfig(store, hosts, mldsa))
	if err != nil {
		return nil, fmt.Errorf("webui: %w", err)
	}
	if errors.Is(res.SaveErr, errRead) {
		return nil, fmt.Errorf("webui: %w", res.SaveErr)
	}
	if res.SaveErr != nil {
		println("[web] WARNING: could not persist TLS cert:", res.SaveErr.Error())
	}
	return certs, nil
}

// Certificate returns the classical TLS certificate to serve with. If an
// uploaded or previously generated pair is present in the store it is used;
// otherwise an ECDSA P-384 self-signed certificate is generated for hosts
// (DNS names and/or IPs), persisted, and returned. Browsers warn on the
// self-signed default until an operator uploads a trusted certificate via
// [SetCertificate].
//
// Use [Certificates] to also get the ML-DSA certificate.
func Certificate(store CertStore, hosts []string) (tls.Certificate, error) {
	certs, err := provision(store, hosts, false)
	if err != nil {
		return tls.Certificate{}, err
	}
	return certs[0], nil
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
	return provision(store, hosts, true)
}

// SetCertificate validates a PEM certificate/key pair and stores it, replacing
// the current (possibly self-signed) material, including any generated ML-DSA
// certificate, which [Certificates] makes again only if the new certificate is
// self-signed. The change takes effect on the next server start. It is the
// entry point for operator certificate upload; a PQ-only deployment uploads
// an ML-DSA pair here.
func SetCertificate(store CertStore, certPEM, keyPEM []byte) error {
	if err := pqtls.Install(deviceConfig(store, nil, true), certPEM, keyPEM); err != nil {
		return fmt.Errorf("webui: %w", err)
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
