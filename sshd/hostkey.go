// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"

	gossh "golang.org/x/crypto/ssh"
)

// hostKeyKind describes how one host key algorithm is generated and stored.
type hostKeyKind struct {
	// slot is the KV key holding the private key.
	slot     string
	generate func() (crypto.Signer, error)
	marshal  func(crypto.Signer) ([]byte, error)
	parse    func([]byte) (crypto.Signer, error)
}

// hostKeyKinds maps a host key algorithm to its storage.
var hostKeyKinds = map[string]hostKeyKind{
	HostKeyECDSAP384: {
		slot:     "ssh.host_key_ecdsa_p384",
		generate: func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) },
		marshal: func(k crypto.Signer) ([]byte, error) {
			return x509.MarshalPKCS8PrivateKey(k)
		},
		parse: func(b []byte) (crypto.Signer, error) {
			k, err := x509.ParsePKCS8PrivateKey(b)
			if err != nil {
				return nil, err
			}
			ec, ok := k.(*ecdsa.PrivateKey)
			if !ok || ec.Curve != elliptic.P384() {
				return nil, errors.New("not a P-384 key")
			}
			return ec, nil
		},
	},
	HostKeyMLDSA44Ed25519: {
		slot: "ssh.host_key_mldsa44_ed25519",
		generate: func() (crypto.Signer, error) {
			return gossh.GenerateCompositeKey(gossh.KeyAlgoMLDSA44Ed25519)
		},
		marshal: func(k crypto.Signer) ([]byte, error) {
			ck, ok := k.(*gossh.CompositePrivateKey)
			if !ok {
				return nil, fmt.Errorf("unexpected key type %T", k)
			}
			return ck.Bytes(), nil
		},
		parse: func(b []byte) (crypto.Signer, error) {
			return gossh.NewCompositePrivateKey(gossh.KeyAlgoMLDSA44Ed25519, b)
		},
	},
	HostKeyMLDSA65: {
		slot: "ssh.host_key_mldsa65",
		generate: func() (crypto.Signer, error) {
			return mldsa.GenerateKey(mldsa.MLDSA65())
		},
		marshal: func(k crypto.Signer) ([]byte, error) {
			return x509.MarshalPKCS8PrivateKey(k)
		},
		parse: func(b []byte) (crypto.Signer, error) {
			k, err := x509.ParsePKCS8PrivateKey(b)
			if err != nil {
				return nil, err
			}
			mk, ok := k.(*mldsa.PrivateKey)
			if !ok || mk.PublicKey().Parameters() != mldsa.MLDSA65() {
				return nil, errors.New("not an ML-DSA-65 key")
			}
			return mk, nil
		},
	},
}

// loadOrGenHostKey loads the host key of the given algorithm from store, or
// generates a new one and saves it. A stored key that cannot be read or does
// not parse is an error, not a reason to replace the server's identity.
func loadOrGenHostKey(store KeyStore, algo string) (gossh.Signer, error) {
	kind := hostKeyKinds[algo]
	raw, err := load(store, kind.slot)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", algo, err)
	}
	var key crypto.Signer
	if len(raw) == 0 {
		key, err = kind.generate()
		if err != nil {
			return nil, fmt.Errorf("%s: generate: %w", algo, err)
		}
		if raw, err = kind.marshal(key); err != nil {
			return nil, fmt.Errorf("%s: marshal: %w", algo, err)
		}
		if err := store.Set(kind.slot, raw); err != nil {
			slog.Warn("ssh: could not persist host key", "algorithm", algo, "err", err)
			// Continue with the in-memory key; it is regenerated next boot.
		}
		slog.Info("ssh: generated new host key", "algorithm", algo)
	} else if key, err = kind.parse(raw); err != nil {
		return nil, fmt.Errorf("%s: stored host key: %w", algo, err)
	}
	signer, err := gossh.NewSignerFromSigner(key)
	if err != nil {
		return nil, fmt.Errorf("%s: signer: %w", algo, err)
	}
	slog.Info("ssh: host key", "algorithm", algo, "fingerprint", gossh.FingerprintSHA256(signer.PublicKey()))
	return signer, nil
}
