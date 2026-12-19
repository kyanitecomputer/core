// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package pqtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Store persists device certificate material by key. cfgstore.Store satisfies
// it; a store with another vocabulary needs a small adapter.
type Store interface {
	// Get returns the value of key, or nil and no error when there is none.
	// An error that wraps [ErrCorrupt] says the stored value failed an
	// integrity check; any other error says the store could not be read.
	Get(key string) ([]byte, error)

	// Set stores val under key. An empty val clears the key.
	Set(key string, val []byte) error
}

// ErrCorrupt is wrapped by a [Store] error for a value that failed its
// integrity check. [Provision] replaces such a value.
var ErrCorrupt = errors.New("pqtls: stored value is corrupt")

// Slot names where the store keeps one certificate and its key.
type Slot struct {
	// Cert is the store key of the PEM certificate.
	Cert string
	// Key is the store key of the PEM PKCS#8 private key. Empty means that
	// the value under Cert holds the certificate and the key in one PEM
	// document, the certificate first.
	Key string
}

// DeviceCert is one certificate of a device and where it is kept.
type DeviceCert struct {
	Type KeyType
	Slot Slot
}

// DeviceConfig configures [Provision] and [Install]. The zero value is not
// useful; start from [DefaultDeviceConfig] or call [DeviceConfig.Normalize].
type DeviceConfig struct {
	// Store keeps the certificates. Nil makes them at every boot.
	Store Store

	// Hosts are the DNS names and addresses the certificates are valid for;
	// the first is the common name. Browsers warn on a self-signed
	// certificate whatever it holds, so the name is what a person reads in
	// the warning. Empty means "kyanite".
	Hosts []string

	// Certs are the certificates to keep, in the order they are returned.
	// Empty means [DefaultDeviceCerts].
	Certs []DeviceCert

	// NotBefore is the start of the validity of a generated certificate.
	// A device with no trustworthy clock at boot sets a fixed date in the
	// past, so that a clock far off does not make a certificate that a client
	// pins look expired. Zero means an hour before Now.
	NotBefore time.Time

	// Validity is the lifetime of a generated certificate, counted from
	// NotBefore. Zero means [DefaultValidity].
	Validity time.Duration

	// Now supplies the time when NotBefore is zero. Nil means time.Now.
	Now func() time.Time

	// Entropy reports whether the random number generator is healthy enough
	// to make keys. Nil means it is. No key is made while it returns an
	// error.
	Entropy func() error
}

// DefaultDeviceCerts returns the certificates a device keeps: ML-DSA-65 for
// the clients that verify it and P-384 for the others, each in one value.
func DefaultDeviceCerts() []DeviceCert {
	return []DeviceCert{
		{MLDSA65, Slot{Cert: "pqtls.cert.mldsa65"}},
		{ECDSAP384, Slot{Cert: "pqtls.cert.p384"}},
	}
}

// DefaultDeviceConfig returns the configuration for hosts without a store, for
// the caller to fill in.
func DefaultDeviceConfig(hosts ...string) DeviceConfig {
	c := DeviceConfig{Hosts: hosts}
	c.Normalize()
	return c
}

// Normalize fills unset fields with defaults. It is idempotent.
func (c *DeviceConfig) Normalize() {
	if len(c.Hosts) == 0 {
		c.Hosts = []string{"kyanite"}
	}
	if len(c.Certs) == 0 {
		c.Certs = DefaultDeviceCerts()
	}
	if c.Validity == 0 {
		c.Validity = DefaultValidity
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Entropy == nil {
		c.Entropy = func() error { return nil }
	}
}

// Result tells what [Provision] did.
type Result struct {
	// Generated is the number of certificates made this time.
	Generated int

	// Persisted is whether the certificates are in a store that keeps them.
	// It is false without a store and when saving failed, see SaveErr.
	Persisted bool

	// SaveErr is why a generated certificate could not be saved, if so.
	SaveErr error

	// Corrupt is set when a stored certificate was unreadable and replaced.
	Corrupt bool
}

// Provision returns the certificates to serve with, loading or making each of
// cfg.Certs, in order, for [New].
//
// A stored certificate that is not self-signed was installed by an operator
// ([Install]). While there is one, no self-signed certificate is made for the
// slots that are empty: a client that verifies ML-DSA would otherwise be
// given an untrusted certificate in place of the trusted one.
//
// A store that cannot be read may still hold a certificate that a new one
// would replace, so then nothing made is saved and Result says so.
func Provision(cfg DeviceConfig) ([]tls.Certificate, Result, error) {
	cfg.Normalize()
	res := Result{Persisted: cfg.Store != nil}
	certs := make([]tls.Certificate, len(cfg.Certs))
	have := make([]bool, len(cfg.Certs))
	operator := false
	for i, dc := range cfg.Certs {
		c, ok, err := load(cfg.Store, dc.Slot)
		switch {
		case ok:
			certs[i], have[i] = c, true
			operator = operator || !selfSigned(c)
		case errors.Is(err, ErrCorrupt):
			res.Corrupt = true
		case err != nil:
			res.Persisted, res.SaveErr = false, err
		}
	}
	out := make([]tls.Certificate, 0, len(certs))
	for i, dc := range cfg.Certs {
		if have[i] {
			out = append(out, certs[i])
			continue
		}
		if operator {
			continue
		}
		c, certPEM, keyPEM, err := generate(cfg, dc.Type)
		if err != nil {
			return nil, res, err
		}
		res.Generated++
		out = append(out, c)
		if cfg.Store != nil && res.SaveErr == nil {
			if err := save(cfg.Store, dc.Slot, certPEM, keyPEM); err != nil {
				res.Persisted, res.SaveErr = false, err
			}
		}
	}
	return out, res, nil
}

// Install validates a PEM certificate and key and stores them in place of the
// certificates of the device, for [Provision] to return from the next start.
// The pair takes the slot of its key type; a type with no slot takes the first
// slot of a classical key type, or else the last slot. The other slots are cleared, so that
// the device is not left serving a self-signed certificate beside it.
func Install(cfg DeviceConfig, certPEM, keyPEM []byte) error {
	cfg.Normalize()
	if cfg.Store == nil {
		return errors.New("pqtls: no store to install into")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("pqtls: invalid certificate/key pair: %w", err)
	}
	target := slices.IndexFunc(cfg.Certs, func(dc DeviceCert) bool { return !dc.Type.PostQuantum() })
	if target < 0 {
		target = len(cfg.Certs) - 1
	}
	if kt, ok := KeyOf(pair); ok {
		if i := slices.IndexFunc(cfg.Certs, func(dc DeviceCert) bool { return dc.Type == kt }); i >= 0 {
			target = i
		}
	}
	if err := save(cfg.Store, cfg.Certs[target].Slot, certPEM, keyPEM); err != nil {
		return fmt.Errorf("pqtls: store certificate: %w", err)
	}
	for i, dc := range cfg.Certs {
		if i == target {
			continue
		}
		for _, k := range []string{dc.Slot.Cert, dc.Slot.Key} {
			if k == "" {
				continue
			}
			if err := cfg.Store.Set(k, nil); err != nil {
				return fmt.Errorf("pqtls: clear %s: %w", k, err)
			}
		}
	}
	return nil
}

// load returns the pair in slot. It reports a slot that is empty, or has a
// certificate and no key, as no pair and no error.
func load(store Store, slot Slot) (c tls.Certificate, ok bool, err error) {
	if store == nil {
		return c, false, nil
	}
	certPEM, err := store.Get(slot.Cert)
	if err != nil || len(certPEM) == 0 {
		return c, false, err
	}
	keyPEM := certPEM
	if slot.Key != "" {
		if keyPEM, err = store.Get(slot.Key); err != nil || len(keyPEM) == 0 {
			return c, false, err
		}
	}
	if c, err = tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return c, false, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return c, true, nil
}

// save writes the pair to slot, the certificate first.
func save(store Store, slot Slot, certPEM, keyPEM []byte) error {
	if slot.Key == "" {
		return store.Set(slot.Cert, slices.Concat(certPEM, keyPEM))
	}
	if err := store.Set(slot.Cert, certPEM); err != nil {
		return err
	}
	return store.Set(slot.Key, keyPEM)
}

// generate makes a self-signed certificate and returns it with its PEM
// encoding and that of its key.
func generate(cfg DeviceConfig, key KeyType) (c tls.Certificate, certPEM, keyPEM []byte, err error) {
	if err := cfg.Entropy(); err != nil {
		return c, nil, nil, fmt.Errorf("pqtls: no keys without entropy: %w", err)
	}
	cc := DefaultCertConfig(cfg.Hosts...)
	cc.Key = key
	cc.Validity = cfg.Validity
	cc.Now = cfg.Now
	if !cfg.NotBefore.IsZero() {
		cc.Now = func() time.Time { return cfg.NotBefore.Add(time.Hour) }
		cc.Validity += time.Hour
	}
	if certPEM, keyPEM, err = GenerateSelfSigned(cc); err != nil {
		return c, nil, nil, fmt.Errorf("pqtls: %v certificate: %w", key, err)
	}
	c, err = tls.X509KeyPair(certPEM, keyPEM)
	return c, certPEM, keyPEM, err
}

// selfSigned reports whether the leaf of cert signed itself.
func selfSigned(cert tls.Certificate) bool {
	if len(cert.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	return err == nil && leaf.CheckSignatureFrom(leaf) == nil
}
