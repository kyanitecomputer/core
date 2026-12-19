// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// BenchmarkHandshake times a full SSH handshake and password authentication,
// client and server on the same core, for each key exchange and host key. It
// is the SSH half of the crypto baseline: run it on the host for a reference
// and, since the loop only needs [NewWithConfig] and an x/crypto client, copy
// it into a small TamaGo program to measure the target SoC.
func BenchmarkHandshake(b *testing.B) {
	kexes := []string{gossh.KeyExchangeMLKEM768X25519, gossh.KeyExchangeCurve25519}
	hostKeys := []string{HostKeyECDSAP384, HostKeyMLDSA44Ed25519}
	for _, kex := range kexes {
		for _, hostKey := range hostKeys {
			b.Run(kex+"/"+hostKey, func(b *testing.B) {
				srv := newServer(b, memStore{}, DefaultConfig())
				if err := srv.SetLevel(1); err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					r := handshake(b, srv, &gossh.ClientConfig{
						KeyExchanges:      []string{kex},
						HostKeyAlgorithms: []string{hostKey},
					})
					if r.clientErr != nil || r.serverErr != nil {
						b.Fatalf("handshake: client %v, server %v", r.clientErr, r.serverErr)
					}
				}
			})
		}
	}
}
