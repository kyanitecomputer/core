// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package pqtls_test

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"

	"src.kyanite.computer/core/pqtls"
)

// The benchmarks time one full TLS 1.3 handshake, client and server on the
// same core, for each key exchange group and certificate type. They are the
// handshake half of the crypto baseline: run them on the host for a reference
// and, since they use only the exported API, copy benchHandshake into a small
// TamaGo program (testing.Benchmark, or one timed loop under supervise) to
// measure the target SoC.

func BenchmarkHandshake(b *testing.B) {
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024}
	keys := []pqtls.KeyType{pqtls.ECDSAP384, pqtls.MLDSA44, pqtls.MLDSA65, pqtls.MLDSA87}
	for _, group := range groups {
		for _, key := range keys {
			b.Run(group.String()+"/"+key.String(), func(b *testing.B) {
				pool := x509.NewCertPool()
				cert := generate(pool, key)
				cfg := pqtls.DefaultConfig()
				cfg.DisableSessionTickets = true
				server, err := cfg.Server(cert)
				if err != nil {
					b.Fatal(err)
				}
				client := &tls.Config{RootCAs: pool, ServerName: testHost, CurvePreferences: []tls.CurveID{group}}
				b.ReportAllocs()
				b.ResetTimer()
				var wire int64
				for b.Loop() {
					wire = benchHandshake(b, server, client)
				}
				b.ReportMetric(float64(wire), "wire-B/op")
			})
		}
	}
}

// benchHandshake runs one handshake and returns the bytes both sides sent.
func benchHandshake(b *testing.B, server, client *tls.Config) int64 {
	cc, sc := net.Pipe()
	counted := &countConn{Conn: cc}
	done := make(chan error, 1)
	go func() {
		defer sc.Close()
		done <- tls.Server(sc, server).Handshake()
	}()
	err := tls.Client(counted, client).Handshake()
	cc.Close()
	if serr := <-done; err != nil || serr != nil {
		b.Fatalf("handshake: client %v, server %v", err, serr)
	}
	return counted.n
}

// countConn counts every byte that crosses it in either direction.
type countConn struct {
	net.Conn
	n int64
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.n += int64(n)
	return n, err
}
