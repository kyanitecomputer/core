// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"src.kyanite.computer/core/pqtls"
)

const (
	flagFIN = 0x01
	flagRST = 0x04
)

// lossyDev loses the TCP segments that it sends for which lose is true, and
// counts all of them. lose is called with the number of times that the sequence
// number was sent before.
type lossyDev struct {
	*pipeDev
	mu   sync.Mutex
	lose func(s wireSegment) bool
	sent []wireSegment
}

type wireSegment struct {
	at      time.Time
	flags   byte
	seq     uint32
	payload int
	// again is how often a segment with this start, and with or without payload,
	// was sent before.
	again int
}

func (d *lossyDev) SendOffsetEthFrame(frame []byte) error {
	if len(frame) >= 54 && frame[12] == 8 && frame[13] == 0 && frame[23] == 6 {
		tcp := frame[34:]
		s := wireSegment{at: time.Now(), flags: tcp[13], seq: binary.BigEndian.Uint32(tcp[4:]),
			payload: int(binary.BigEndian.Uint16(frame[16:])) - 20 - int(tcp[12]>>4)*4}
		d.mu.Lock()
		for _, o := range d.sent {
			if o.seq == s.seq && (o.payload > 0) == (s.payload > 0) && o.flags&(flagSYN|flagFIN) == s.flags&(flagSYN|flagFIN) {
				s.again++
			}
		}
		d.sent = append(d.sent, s)
		lost := d.lose != nil && d.lose(s)
		d.mu.Unlock()
		if lost {
			return nil
		}
	}
	return d.pipeDev.SendOffsetEthFrame(frame)
}

func (d *lossyDev) setLose(lose func(wireSegment) bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lose = lose
}

func (d *lossyDev) take() []wireSegment {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.sent
	d.sent = nil
	return s
}

var (
	serverNet = netip.MustParsePrefix("10.0.0.1/24")
	clientNet = netip.MustParsePrefix("10.0.0.2/24")
)

// lossyPair returns a server and a client with the devices that they send with.
func lossyPair(t *testing.T) (server, client *Stack, fromServer, fromClient *lossyDev) {
	t.Helper()
	a, b := newPipe(macA, macB)
	fromServer, fromClient = &lossyDev{pipeDev: a}, &lossyDev{pipeDev: b}
	start := func(mac [6]byte, prefix netip.Prefix, dev *lossyDev) *Stack {
		s, err := New(Config{MAC: mac, Seed: 1})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if err := s.SetAddr(prefix); err != nil {
			t.Fatalf("SetAddr() error = %v", err)
		}
		run(t, s, dev, 0)
		return s
	}
	return start(macA, serverNet, fromServer), start(macB, clientNet, fromClient), fromServer, fromClient
}

func dial(t *testing.T, client *Stack) net.Conn {
	t.Helper()
	c, err := client.Socket(t.Context(), "tcp", syscall.AF_INET, syscall.SOCK_STREAM, nil, &net.TCPAddr{IP: serverNet.Addr().AsSlice(), Port: 7})
	if err != nil {
		t.Fatalf("dial error = %v", err)
	}
	return c.(net.Conn)
}

// serve handles each connection to s until the end of the test, and closes it
// then. wrap, if set, changes the listener.
func serve(t *testing.T, s *Stack, wrap func(net.Listener) net.Listener, handle func(net.Conn)) {
	t.Helper()
	l := listen(t, s)
	if wrap != nil {
		l = wrap(l)
	}
	var serving sync.WaitGroup
	serving.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			serving.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Hour))
				handle(conn)
			})
		}
	})
	t.Cleanup(func() {
		_ = l.Close()
		serving.Wait()
	})
}

// respond answers a request of one byte.
func respond(response []byte) func(net.Conn) {
	return func(conn net.Conn) {
		if _, err := io.ReadFull(conn, make([]byte, 1)); err == nil {
			_, _ = conn.Write(response)
		}
	}
}

func testData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 31 >> 3)
	}
	return b
}

// TestLostSegments loses single segments of an exchange of a request and a
// response of several segments, which has to come through all the same.
func TestLostSegments(t *testing.T) {
	data := testData(10000)
	nth := func(n int, match func(wireSegment) bool) func(wireSegment) bool {
		return func(s wireSegment) bool {
			if !match(s) {
				return false
			}
			n--
			return n == 0
		}
	}
	first := func(match func(wireSegment) bool) func(wireSegment) bool {
		return func(s wireSegment) bool { return s.again == 0 && match(s) }
	}
	payload := func(s wireSegment) bool { return s.payload > 0 }
	tests := []struct {
		name           string
		server, client func(wireSegment) bool
	}{
		{name: "SYN-ACK", server: nth(1, func(s wireSegment) bool { return s.flags&flagSYN != 0 })},
		{name: "three SYN-ACKs", server: func(s wireSegment) bool { return s.flags&flagSYN != 0 && s.again < 3 }},
		{name: "first data segment", server: nth(1, payload)},
		{name: "middle data segment", server: nth(4, payload)},
		{name: "last data segment", server: func() func(wireSegment) bool {
			total := 0
			return func(s wireSegment) bool {
				if s.again == 0 {
					total += s.payload
				}
				return s.again == 0 && s.payload > 0 && total == len(data)
			}
		}()},
		{name: "every data segment once", server: first(payload)},
		{name: "every data segment three times", server: func(s wireSegment) bool { return s.payload > 0 && s.again < 3 }},
		{name: "FIN", server: first(func(s wireSegment) bool { return s.flags&flagFIN != 0 })},
		{name: "request", client: nth(1, payload)},
		{name: "last ACK of the handshake", client: nth(1, func(s wireSegment) bool { return s.flags == flagACK })},
		{name: "every other ACK", client: func() func(wireSegment) bool {
			n := 0
			return func(s wireSegment) bool { n++; return s.payload == 0 && s.flags == flagACK && n%2 == 0 }
		}()},
		{name: "the ACKs after the first five", client: func() func(wireSegment) bool {
			n := 0
			return func(s wireSegment) bool { n++; return n > 5 && n < 9 }
		}()},
		{name: "FIN of the client", client: first(func(s wireSegment) bool { return s.flags&flagFIN != 0 })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, client, fromServer, fromClient := lossyPair(t)
				serve(t, server, nil, respond(data))
				fromServer.setLose(tt.server)
				fromClient.setLose(tt.client)
				conn := dial(t, client)
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Minute))
				if _, err := conn.Write([]byte("?")); err != nil {
					t.Fatalf("Write() error = %v", err)
				}
				got, err := io.ReadAll(conn)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("got %d bytes, %v, want %d", len(got), err, len(data))
				}
			})
		})
	}
}

// TestRandomLoss sends a TLS handshake with the certificate of a device, which
// takes several segments, and a response over a link that loses one frame in ten
// in both directions.
func TestRandomLoss(t *testing.T) {
	cfg := pqtls.DefaultDeviceConfig("bmc")
	cfg.NotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	certs, _, err := pqtls.Provision(cfg)
	if err != nil {
		t.Fatalf("Provision() error = %v", err)
	}
	srv, err := pqtls.New(pqtls.Config{}, certs...)
	if err != nil {
		t.Fatalf("pqtls.New() error = %v", err)
	}
	data := testData(50000)
	for seed := range uint64(10) {
		synctest.Test(t, func(t *testing.T) {
			server, client, fromServer, fromClient := lossyPair(t)
			for i, d := range []*lossyDev{fromServer, fromClient} {
				rng := rand.New(rand.NewPCG(seed, uint64(i)))
				d.setLose(func(wireSegment) bool { return rng.IntN(10) == 0 })
			}
			serve(t, server, func(l net.Listener) net.Listener { return tls.NewListener(l, srv.Config()) }, respond(data))
			conn := tls.Client(dial(t, client), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
			start := time.Now()
			if _, err := conn.Write([]byte("?")); err != nil {
				t.Fatalf("seed %d: Write() error = %v", seed, err)
			}
			got, err := io.ReadAll(conn)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("seed %d: got %d bytes, %v, want %d", seed, len(got), err, len(data))
			}
			t.Logf("seed %d: %v", seed, time.Since(start))
		})
	}
}

// TestVanishedPeer has clients that go away during a response, more than there
// are sockets, and checks that few segments are sent to them and that all
// sockets come back.
func TestVanishedPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, client, fromServer, fromClient := lossyPair(t)
		accepted, ended := make(chan struct{}, defaultTCPSockets), make(chan time.Time, defaultTCPSockets)
		serve(t, server, nil, func(conn net.Conn) {
			accepted <- struct{}{}
			_, _ = conn.Write(testData(100000))
			ended <- time.Now()
		})
		for round := range 2 {
			var open []net.Conn
			fromServer.setLose(nil)
			fromClient.setLose(nil)
			const conns = defaultTCPSockets - 1 // The rest is for the next one.
			for range conns {
				open = append(open, dial(t, client))
			}
			for range conns {
				<-accepted // A dial returns before its last ACK is out.
			}
			// In the second round the clients have no room any more.
			time.Sleep(time.Duration(round) * 10 * time.Second)
			gone := func(wireSegment) bool { return true }
			fromServer.setLose(gone)
			fromClient.setLose(gone)
			start := time.Now()
			fromServer.take()
			for range conns {
				select {
				case at := <-ended:
					if took := at.Sub(start); took > peerWait+70*time.Second {
						t.Errorf("round %d: Write() returned after %v", round, took)
					}
				case <-time.After(5 * time.Minute):
					t.Fatalf("round %d: Write() still waits for a peer that is gone", round)
				}
			}
			if n := len(fromServer.take()); n > conns*20 {
				t.Errorf("round %d: %d segments to %d peers that are gone", round, n, conns)
			}
			for _, conn := range open {
				_ = conn.Close()
			}
			time.Sleep(5 * time.Minute)
		}
	})
}

// TestSlowReader checks that a peer that has no room for a while, but answers,
// keeps its connection.
func TestSlowReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, client, fromServer, _ := lossyPair(t)
		data := testData(30000)
		serve(t, server, nil, respond(data))
		conn := dial(t, client)
		defer conn.Close()
		if _, err := conn.Write([]byte("?")); err != nil {
			t.Fatalf("Write() error = %v", err)
		}
		time.Sleep(10 * time.Minute)
		if n := len(fromServer.take()); n > 40 {
			t.Errorf("%d segments in 10 min to a peer without room", n)
		}
		got, err := io.ReadAll(conn)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("got %d bytes, %v, want %d", len(got), err, len(data))
		}
	})
}

// TestIdleSendsNothing checks that a connection without data in flight is quiet.
func TestIdleSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, client, fromServer, fromClient := lossyPair(t)
		serve(t, server, nil, func(conn net.Conn) {
			_ = conn.SetDeadline(time.Time{})
			_, _ = io.Copy(conn, conn)
		})
		conn := dial(t, client)
		defer conn.Close()
		checkEcho(t, conn)
		_ = conn.SetDeadline(time.Time{})
		time.Sleep(time.Second)
		fromServer.take()
		fromClient.take()
		time.Sleep(time.Hour)
		if n := len(fromServer.take()) + len(fromClient.take()); n != 0 {
			t.Errorf("%d segments in an idle hour", n)
		}
		checkEcho(t, conn)
	})
}
