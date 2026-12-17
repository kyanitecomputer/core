// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"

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

// hostKeyKinds maps a host key algorithm to its storage. The Ed25519 slot and
// encoding are the ones earlier versions wrote, so an existing key still loads.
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
	HostKeyEd25519: {
		slot: keyHostKey,
		generate: func() (crypto.Signer, error) {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			return priv, err
		},
		marshal: func(k crypto.Signer) ([]byte, error) {
			priv, ok := k.(ed25519.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("unexpected key type %T", k)
			}
			return []byte(priv), nil
		},
		parse: func(b []byte) (crypto.Signer, error) {
			if len(b) != ed25519.PrivateKeySize {
				return nil, fmt.Errorf("corrupt host key (len %d)", len(b))
			}
			return ed25519.PrivateKey(b), nil
		},
	},
}

// loadOrGenHostKey loads the host key of the given algorithm from store, or
// generates a new one and saves it. A stored key that does not parse is an
// error, not a reason to replace the server's identity.
func loadOrGenHostKey(store KeyStore, algo string) (gossh.Signer, error) {
	kind := hostKeyKinds[algo]
	raw, err := store.Get(kind.slot)
	var key crypto.Signer
	if err != nil || len(raw) == 0 {
		key, err = kind.generate()
		if err != nil {
			return nil, fmt.Errorf("%s: generate: %w", algo, err)
		}
		if raw, err = kind.marshal(key); err != nil {
			return nil, fmt.Errorf("%s: marshal: %w", algo, err)
		}
		if err := store.Set(kind.slot, raw); err != nil {
			println("[ssh] WARNING: could not persist host key:", err.Error())
			// Continue with the in-memory key; it is regenerated next boot.
		}
		println("[ssh] generated new", algo, "host key")
	} else if key, err = kind.parse(raw); err != nil {
		return nil, fmt.Errorf("%s: stored host key: %w", algo, err)
	}
	signer, err := gossh.NewSignerFromSigner(key)
	if err != nil {
		return nil, fmt.Errorf("%s: signer: %w", algo, err)
	}
	println("[ssh] host key", algo, "fingerprint:", gossh.FingerprintSHA256(signer.PublicKey()))
	return signer, nil
}
