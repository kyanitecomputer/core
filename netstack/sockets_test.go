// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/x/xnet"
)

// hosts is a wire with several hosts on it.
type hosts struct {
	*pipeDev
	mu   sync.Mutex
	devs []*hostDev
}

// hostDev is the device of one of them.
type hostDev struct {
	*pipeDev
	wire *hosts
}

// SendOffsetEthFrame delivers a frame of the server to every host, as a hub does.
func (h *hosts) SendOffsetEthFrame(frame []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, d := range h.devs {
		if dst := [6]byte(frame); dst != d.mac && dst[0]&1 == 0 {
			continue
		}
		d.mu.Lock()
		d.queue = append(d.queue, bytes.Clone(frame))
		d.mu.Unlock()
	}
	return nil
}

// newHosts returns a server and n clients, 10.0.0.2 and up, on the same wire.
func newHosts(t *testing.T, n int) (server *Stack, clients []*Stack) {
	t.Helper()
	wire := &hosts{pipeDev: &pipeDev{mac: macA}}
	for i := range n {
		mac := [6]byte{2, 0, 0, 0, 1, byte(i)}
		wire.devs = append(wire.devs, &hostDev{pipeDev: &pipeDev{mac: mac, peer: wire.pipeDev}, wire: wire})
	}
	start := func(cfg Config, addr netip.Addr) *Stack {
		s, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if err := s.SetAddr(netip.PrefixFrom(addr, 24)); err != nil {
			t.Fatalf("SetAddr() error = %v", err)
		}
		return s
	}
	addr := serverNet.Addr()
	server = start(Config{MAC: macA, Seed: 1}, addr)
	run(t, server, wire, 0)
	for _, d := range wire.devs {
		addr = addr.Next()
		client := start(Config{MAC: d.mac, Seed: 1, TCPSockets: 400}, addr)
		run(t, client, d, 0)
		clients = append(clients, client)
	}
	return server, clients
}

// tryDial connects to a port of the server.
func tryDial(t *testing.T, client *Stack, port int) (net.Conn, error) {
	t.Helper()
	c, err := client.Socket(t.Context(), "tcp", syscall.AF_INET, syscall.SOCK_STREAM, nil, &net.TCPAddr{IP: serverNet.Addr().AsSlice(), Port: port})
	if err != nil {
		return nil, err
	}
	conn := c.(net.Conn)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, nil
}

// sink sends more than fits and gives up after 5 s, as a server does with a write
// timeout.
func sink(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write(testData(100000))
}

// TestClosedWithoutRoom has clients that never read and take every socket, and
// checks that others can connect after the server closed those connections.
func TestClosedWithoutRoom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, clients := newHosts(t, 2)
		serve(t, server, nil, sink)
		for range defaultTCPSockets {
			if _, err := tryDial(t, clients[0], 7); err != nil {
				t.Fatalf("dial of a client that never reads: %v", err)
			}
		}
		time.Sleep(5*time.Second + closingWait + time.Second)
		for i := range defaultTCPSockets {
			conn, err := tryDial(t, clients[1], 7)
			if err != nil {
				t.Fatalf("dial %d after the server closed all others: %v", i, err)
			}
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Fatalf("read %d: %v", i, err)
			}
			time.Sleep(time.Second)
		}
	})
}

// TestClientKeepsItsSide has clients that do not close their side after the
// server did, at several rates.
func TestClientKeepsItsSide(t *testing.T) {
	for _, pause := range []time.Duration{300 * time.Millisecond, 100 * time.Millisecond, 20 * time.Millisecond} {
		t.Run(pause.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, clients := newHosts(t, 1)
				serve(t, server, nil, respond([]byte("bye")))
				for i := range 3 * defaultTCPSockets {
					conn, err := tryDial(t, clients[0], 7)
					if err != nil {
						t.Fatalf("dial %d: %v", i, err)
					}
					_, _ = conn.Write([]byte("?"))
					if got, err := io.ReadAll(conn); err != nil || string(got) != "bye" {
						t.Fatalf("response %d = %q, %v", i, got, err)
					}
					time.Sleep(pause)
				}
			})
		})
	}
}

// TestOpenConnectionsStay takes every socket with connections that the server
// keeps open, and checks that new ones are refused and the old ones go on.
func TestOpenConnectionsStay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, clients := newHosts(t, 2)
		data := testData(20000)
		serve(t, server, nil, respond(data))
		var conns []net.Conn
		for i := range defaultTCPSockets {
			conn, err := tryDial(t, clients[0], 7)
			if err != nil {
				t.Fatalf("dial %d: %v", i, err)
			}
			if i%2 == 0 { // These do not read their response yet, the others are idle.
				_, _ = conn.Write([]byte("?"))
			}
			conns = append(conns, conn)
		}
		for range 50 {
			if _, err := tryDial(t, clients[1], 7); err == nil {
				t.Fatal("a socket for one connection too many")
			}
			time.Sleep(time.Second)
		}
		for i, conn := range conns {
			if i%2 != 0 {
				_, _ = conn.Write([]byte("?"))
			}
			if got, err := io.ReadAll(conn); err != nil || !bytes.Equal(got, data) {
				t.Errorf("connection %d: got %d bytes, %v, want %d", i, len(got), err, len(data))
			}
		}
	})
}

// TestSlowReaderAmongOthers has a client that takes the end of its response
// slowly, after the server closed the connection, while another host uses up the
// sockets.
func TestSlowReaderAmongOthers(t *testing.T) {
	others := map[string]func(net.Conn){
		"which never read":      func(conn net.Conn) { _, _ = conn.Write([]byte("!")) },
		"which keep their side": func(conn net.Conn) { _, _ = conn.Write([]byte("?")); _, _ = io.ReadAll(conn) },
	}
	for name, other := range others {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, clients := newHosts(t, 2)
				data := testData(8000) // More than the client has room for.
				serve(t, server, nil, func(conn net.Conn) {
					kind := make([]byte, 1)
					switch _, _ = io.ReadFull(conn, kind); kind[0] {
					case 's':
						_, _ = conn.Write(data)
					case '!':
						sink(conn)
					default:
						_, _ = conn.Write([]byte("bye"))
					}
				})
				stop := make(chan struct{})
				var attack sync.WaitGroup
				defer attack.Wait()
				defer close(stop)
				attack.Go(func() {
					for {
						select {
						case <-stop:
							return
						case <-time.After(100 * time.Millisecond):
						}
						attack.Go(func() {
							if conn, err := tryDial(t, clients[0], 7); err == nil {
								other(conn)
							}
						})
					}
				})
				time.Sleep(15 * time.Second)
				var conn net.Conn
				var err error
				for range 100 { // With the application's own connections, all may be in use.
					if conn, err = tryDial(t, clients[1], 7); err == nil {
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
				if err != nil {
					t.Fatalf("no socket: %v", err)
				}
				_, _ = conn.Write([]byte("s"))
				var got []byte
				for buf := make([]byte, 1000); err == nil && len(got) < 5000; time.Sleep(3 * time.Second) {
					var n int
					n, err = conn.Read(buf)
					got = append(got, buf[:n]...)
				}
				// The server has sent everything now, so its side may be gone.
				rest, _ := io.ReadAll(conn)
				if got = append(got, rest...); !bytes.Equal(got, data) {
					t.Errorf("got %d bytes, %v, want %d", len(got), err, len(data))
				}
			})
		})
	}
}

// TestHostWithFewConnections has a client that got everything but reads it slowly,
// while another host uses up the sockets with connections that wait. Those are to
// end first, although the one of the client waits longer than most of them.
func TestHostWithFewConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, clients := newHosts(t, 2)
		serve(t, server, nil, respond(testData(tcpBufferSize)))
		conn, err := tryDial(t, clients[1], 7)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write([]byte("?"))
		time.Sleep(time.Second)
		stop := time.Now().Add(8 * time.Second)
		for i := 0; time.Now().Before(stop); i++ {
			other, err := tryDial(t, clients[0], 7)
			if err != nil {
				t.Fatalf("dial %d: %v", i, err)
			}
			_, _ = other.Write([]byte("?"))
			_, _ = io.ReadAll(other)
			time.Sleep(50 * time.Millisecond)
			if i%20 == 0 {
				n, _ := conn.Read(make([]byte, 500))
				if n != 500 {
					t.Fatalf("read %d bytes after %d other connections, want 500", n, i)
				}
			}
		}
	})
}

// TestFreeSocketsAreNotEnded has fewer free sockets than the reserve, all used
// before, and checks that the pool does not take those for ones to end.
func TestFreeSocketsAreNotEnded(t *testing.T) {
	stack, err := New(Config{MAC: macA})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := newSockets(stack.ns.StackAsync(), xnet.TCPPoolConfig{
		PoolSize: 32, QueueSize: 4, TxBufSize: 512, RxBufSize: 512, EstablishedTimeout: time.Minute, ClosingTimeout: time.Minute,
		NewBackoff: func() lneto.BackoffStrategy { return stack.cfg.Backoff },
	})
	if err != nil {
		t.Fatal(err)
	}
	var conns []*tcp.Conn
	for range 32 {
		conn, _, err := pool.GetTCP(netip.AddrPort{}, netip.AddrPort{}, false)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	for i, s := range pool.all[:3] {
		s.waiting.Store(1)
		pool.PutTCP(conns[i])
	}
	pool.makeRoom(4)
	for i, s := range pool.all {
		if s.waiting.Load() < 0 {
			t.Errorf("socket %d is to end", i)
		}
	}
	if !pool.short {
		t.Error("three free sockets are enough for a reserve of four")
	}
}

// TestTrickle has a peer that takes one byte every 5 s after the application closed
// the connection, and checks when the pool may end it.
func TestTrickle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h tcp.Handler
		buf := make([]byte, 2048)
		if err := h.SetBuffers(buf[:1024], buf[1024:], 1); err != nil {
			t.Fatal(err)
		}
		tcb := h.ControlBlock()
		sent := tcp.Segment{SEQ: 101, ACK: 2, WND: 1000, DATALEN: 500, Flags: tcp.FlagACK}
		if err := errors.Join(
			tcb.Open(100, 1000),
			tcb.Recv(tcp.Segment{SEQ: 1, WND: 1000, Flags: tcp.FlagSYN}),
			tcb.Send(tcp.Segment{SEQ: 100, ACK: 2, WND: 1000, Flags: tcp.FlagSYN | tcp.FlagACK}),
			tcb.Recv(tcp.Segment{SEQ: 2, ACK: 101, WND: 1000, Flags: tcp.FlagACK}),
			tcb.Send(sent),
		); err != nil {
			t.Fatal(err)
		}
		if _, err := h.Write([]byte("the rest")); err != nil {
			t.Fatal(err)
		}
		r := testResender()
		frame := tcpFrame(t, sent)
		if r.PreTx(&h, frame); r.socket.waiting.Load() != 0 {
			t.Fatal("waiting before the application closed the connection")
		}
		h.ShutdownRead()
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		r.PreTx(&h, frame)
		for ack := tcp.Value(102); ; ack++ {
			at := r.socket.waiting.Load()
			if at <= 0 {
				t.Fatalf("waiting = %d after the application closed the connection", at)
			}
			if r.nanotime()-at >= int64(closingWait) {
				break
			}
			time.Sleep(5 * time.Second)
			progress := tcp.Segment{SEQ: 2, ACK: ack, WND: 1000, Flags: tcp.FlagACK}
			if err := tcb.Recv(progress); err != nil {
				t.Fatal(err)
			}
			r.PostRx(&h, tcp.StateEstablished, tcpFrame(t, progress))
		}
		if took := time.Since(start); took != lingerWait {
			t.Errorf("may end after %v, want %v", took, lingerWait)
		}
	})
}
