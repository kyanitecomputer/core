// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/x/netdev"
)

// pipeDev is a netdev.DevEthernet whose frames arrive at its peer.
type pipeDev struct {
	mac  [6]byte
	peer *pipeDev

	mu    sync.Mutex
	queue [][]byte
}

var _ netdev.DevEthernet = (*pipeDev)(nil)

// newPipe returns two devices connected to each other.
func newPipe(macA, macB [6]byte) (a, b *pipeDev) {
	a, b = &pipeDev{mac: macA}, &pipeDev{mac: macB}
	a.peer, b.peer = b, a
	return a, b
}

func (d *pipeDev) HardwareAddr6() ([6]byte, error) { return d.mac, nil }

func (d *pipeDev) SendOffsetEthFrame(frame []byte) error {
	d.peer.mu.Lock()
	defer d.peer.mu.Unlock()
	d.peer.queue = append(d.peer.queue, append([]byte(nil), frame...))
	return nil
}

func (d *pipeDev) SetEthRecvHandler(func([]byte)) {}

func (d *pipeDev) EthPoll(buf []byte) (off, n int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.queue) == 0 {
		return 0, 0, nil
	}
	n = copy(buf, d.queue[0])
	d.queue = d.queue[1:]
	return 0, n, nil
}

func (d *pipeDev) MaxFrameSizeAndOffset() (int, int) { return 1518, 0 }

var (
	macA = [6]byte{0x02, 0, 0, 0, 0, 1}
	macB = [6]byte{0x02, 0, 0, 0, 0, 2}
)

// run serves dev with s from delay on until the end of the test.
func run(t *testing.T, s *Stack, dev netdev.DevEthernet, delay time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(delay)
		done <- s.Run(ctx, dev)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("Run() error = %v, want %v", err, context.Canceled)
		}
	})
}

// staticPair returns two stacks with static addresses that serve the two
// ends of a pipe, and know each other's hardware address.
func staticPair(t *testing.T) (a, b *Stack) {
	t.Helper()
	a, err := New(Config{MAC: macA, StaticAddr: netip.MustParseAddr("10.0.0.1")})
	if err != nil {
		t.Fatalf("New(a) error = %v", err)
	}
	b, err = New(Config{MAC: macB, StaticAddr: netip.MustParseAddr("10.0.0.2")})
	if err != nil {
		t.Fatalf("New(b) error = %v", err)
	}
	a.Netstack().StackAsync().SetGatewayHardwareAddr(macB)
	b.Netstack().StackAsync().SetGatewayHardwareAddr(macA)
	devA, devB := newPipe(macA, macB)
	run(t, a, devA, 0)
	run(t, b, devB, 0)
	return a, b
}

// echoTCP checks that a TCP stream to server comes back unchanged.
func echoTCP(t *testing.T, server, client *Stack) {
	t.Helper()
	ctx := t.Context()
	l, err := server.Socket(ctx, "tcp", syscall.AF_INET, syscall.SOCK_STREAM, &net.TCPAddr{Port: 7}, nil)
	if err != nil {
		t.Fatalf("listen error = %v", err)
	}
	listener := l.(net.Listener)
	var served sync.WaitGroup
	defer served.Wait()
	defer listener.Close()
	served.Go(func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	})

	remote := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 7}
	c, err := client.Socket(ctx, "tcp", syscall.AF_INET, syscall.SOCK_STREAM, nil, remote)
	if err != nil {
		t.Fatalf("dial error = %v", err)
	}
	conn := c.(net.Conn)
	defer conn.Close()
	checkEcho(t, conn)
}

// echoUDP checks that a datagram to server is answered with the same data
// from the server's address.
func echoUDP(t *testing.T, server, client *Stack) {
	t.Helper()
	ctx := t.Context()
	p, err := server.Socket(ctx, "udp", syscall.AF_INET, syscall.SOCK_DGRAM, &net.UDPAddr{Port: 7}, nil)
	if err != nil {
		t.Fatalf("listen error = %v", err)
	}
	pc := p.(net.PacketConn)
	var served sync.WaitGroup
	defer served.Wait()
	defer pc.Close()
	served.Go(func() {
		buf := make([]byte, 64)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(buf[:n], from)
	})

	remote := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 7}
	c, err := client.Socket(ctx, "udp", syscall.AF_INET, syscall.SOCK_DGRAM, nil, remote)
	if err != nil {
		t.Fatalf("dial error = %v", err)
	}
	conn := c.(net.Conn)
	defer conn.Close()
	checkEcho(t, conn)
}

func checkEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	const msg = "ping through the stack"
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetDeadline() error = %v", err)
	}
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != msg {
		t.Fatalf("echo = %q, %v, want %q", got, err, msg)
	}
}

func TestSocketEcho(t *testing.T) {
	tests := []struct {
		name string
		echo func(t *testing.T, server, client *Stack)
	}{
		{name: "tcp", echo: echoTCP},
		{name: "udp", echo: echoUDP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, client := staticPair(t)
				tt.echo(t, server, client)
			})
		})
	}
}

func TestSocketErrors(t *testing.T) {
	tests := []struct {
		name    string
		network string
		family  int
		sotype  int
		laddr   net.Addr
		wantErr error
		wantMsg string // substring, for errors that have no sentinel
	}{
		{name: "unix network", network: "unix", family: syscall.AF_INET, sotype: syscall.SOCK_STREAM, wantMsg: "unsupported network"},
		{name: "tcp6", network: "tcp6", family: syscall.AF_INET6, sotype: syscall.SOCK_STREAM, wantMsg: "unsupported network"},
		{name: "udp over a stream socket", network: "udp", family: syscall.AF_INET, sotype: syscall.SOCK_STREAM, wantErr: lneto.ErrUnsupported},
		{name: "tcp over a datagram socket", network: "tcp", family: syscall.AF_INET, sotype: syscall.SOCK_DGRAM, wantErr: lneto.ErrUnsupported},
		{name: "bad port", network: "tcp", family: syscall.AF_INET, sotype: syscall.SOCK_STREAM, laddr: &net.TCPAddr{Port: 70000}, wantMsg: "invalid port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(Config{MAC: macA, StaticAddr: netip.MustParseAddr("10.0.0.1")})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			_, err = s.Socket(t.Context(), tt.network, tt.family, tt.sotype, tt.laddr, nil)
			if err == nil {
				t.Fatal("Socket() error = nil")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("Socket() error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantMsg != "" && !strings.Contains(err.Error(), tt.wantMsg) {
				t.Fatalf("Socket() error = %q, want it to mention %q", err, tt.wantMsg)
			}
		})
	}
}

func TestAddrPort(t *testing.T) {
	var nilTCP *net.TCPAddr
	var nilUDP *net.UDPAddr
	tests := []struct {
		name    string
		addr    net.Addr
		want    netip.AddrPort
		wantErr bool
	}{
		{name: "nil", addr: nil},
		{name: "typed nil tcp", addr: nilTCP},
		{name: "typed nil udp", addr: nilUDP},
		{name: "wildcard tcp", addr: &net.TCPAddr{Port: 22}, want: netip.MustParseAddrPort("0.0.0.0:22")},
		{name: "wildcard udp", addr: &net.UDPAddr{Port: 123}, want: netip.MustParseAddrPort("0.0.0.0:123")},
		{name: "ipv4 in 16 bytes", addr: &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1).To16(), Port: 9}, want: netip.MustParseAddrPort("10.0.0.1:9")},
		{name: "ipv6", addr: &net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 80}, want: netip.MustParseAddrPort("[fe80::1]:80")},
		{name: "port too large", addr: &net.TCPAddr{Port: 65536}, wantErr: true},
		{name: "negative port", addr: &net.UDPAddr{Port: -1}, wantErr: true},
		{name: "other address type", addr: stringAddr("10.0.0.3:5"), want: netip.MustParseAddrPort("10.0.0.3:5")},
		{name: "unparsable address type", addr: stringAddr("host"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := addrPort(tt.addr)
			if (err != nil) != tt.wantErr {
				t.Fatalf("addrPort() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("addrPort() = %v, want %v", got, tt.want)
			}
		})
	}
}

type stringAddr string

func (stringAddr) Network() string  { return "test" }
func (a stringAddr) String() string { return string(a) }

func TestConfigNormalize(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		check   func(Config) bool
		wantErr error
	}{
		{name: "no MAC", cfg: Config{}, wantErr: lneto.ErrInvalidConfig},
		{name: "IPv6 static address", cfg: Config{MAC: macA, StaticAddr: netip.MustParseAddr("fe80::1")}, wantErr: lneto.ErrInvalidConfig},
		{name: "defaults", cfg: Config{MAC: macA}, check: func(c Config) bool {
			return c.Hostname == "kyanite" && c.MTU == 1500 && c.TCPSockets == 16 && c.UDPSockets == 8 &&
				c.Seed != 0 && c.Backoff != nil && c.RunnerFlags == netdev.RunnerInterfacePoll &&
				c.DHCPWait == 4*time.Second && c.DHCPRetry == 5*time.Second
		}},
		{name: "values are kept", cfg: Config{MAC: macA, Hostname: "bmc", MTU: 1400, TCPSockets: 2, UDPSockets: 3, Seed: 5, DHCPWait: time.Second, DHCPRetry: 2 * time.Second}, check: func(c Config) bool {
			return c.Hostname == "bmc" && c.MTU == 1400 && c.TCPSockets == 2 && c.UDPSockets == 3 && c.Seed == 5 &&
				c.DHCPWait == time.Second && c.DHCPRetry == 2*time.Second
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.normalize()
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("normalize() error = %v, want %v", err, tt.wantErr)
			}
			if tt.check != nil && !tt.check(tt.cfg) {
				t.Fatalf("normalize() gave %+v", tt.cfg)
			}
		})
	}
}

func TestAddr(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want netip.Addr
	}{
		{name: "static", cfg: Config{MAC: macA, StaticAddr: netip.MustParseAddr("10.0.0.9")}, want: netip.MustParseAddr("10.0.0.9")},
		{name: "none yet", cfg: Config{MAC: macA}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(tt.cfg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			if got := s.Addr(); got != tt.want {
				t.Fatalf("Addr() = %v, want %v", got, tt.want)
			}
		})
	}
}

// dhcpPair returns a stack at 10.0.0.1 that hands out addresses of its
// subnet, and the client stack without an address.
func dhcpPair(t *testing.T, clientCfg Config) (server, client *Stack) {
	t.Helper()
	server, err := New(Config{MAC: macA, StaticAddr: netip.MustParseAddr("10.0.0.1"), AcceptBroadcast: true})
	if err != nil {
		t.Fatalf("New(server) error = %v", err)
	}
	var sv dhcpv4.Server
	err = sv.Configure(dhcpv4.ServerConfig{
		ServerAddr: [4]byte{10, 0, 0, 1},
		Gateway:    [4]byte{10, 0, 0, 1},
		Subnet:     ipv4.PrefixFrom([4]byte{10, 0, 0, 1}, 24),
	})
	if err != nil {
		t.Fatalf("Configure(DHCP server) error = %v", err)
	}
	if err := server.Netstack().StackAsync().RegisterUDP4(&sv, [4]byte{}, dhcpv4.DefaultClientPort); err != nil {
		t.Fatalf("RegisterUDP4() error = %v", err)
	}
	clientCfg.MAC = macB
	client, err = New(clientCfg)
	if err != nil {
		t.Fatalf("New(client) error = %v", err)
	}
	return server, client
}

func TestDHCP(t *testing.T) {
	tests := []struct {
		name string
		// serverDelay is how long the server is down after the client starts.
		serverDelay time.Duration
	}{
		{name: "server answers"},
		{name: "server comes up after failed attempts", serverDelay: 10 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, client := dhcpPair(t, Config{DHCPWait: time.Second, DHCPRetry: time.Second})
				devServer, devClient := newPipe(macA, macB)
				run(t, client, devClient, 0)
				run(t, server, devServer, tt.serverDelay)
				if client.Addr().IsValid() {
					t.Fatalf("Addr() = %v before DHCP", client.Addr())
				}

				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				lease, err := client.DHCP(ctx)
				if err != nil {
					t.Fatalf("DHCP() error = %v", err)
				}
				want := Lease{Addr: netip.MustParseAddr("10.0.0.2"), Gateway: netip.MustParseAddr("10.0.0.1"), SubnetBits: 24}
				if lease != want {
					t.Fatalf("DHCP() = %+v, want %+v", lease, want)
				}
				if got := client.WaitReady(ctx); got != want.Addr {
					t.Fatalf("WaitReady() = %v, want %v", got, want.Addr)
				}
			})
		})
	}
}

func TestDHCPStopsWithContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, client := dhcpPair(t, Config{DHCPWait: time.Second, DHCPRetry: time.Second})
		_, devClient := newPipe(macA, macB)
		run(t, client, devClient, 0)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		if _, err := client.DHCP(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DHCP() error = %v, want %v", err, context.DeadlineExceeded)
		}
		if got := client.WaitReady(ctx); got.IsValid() {
			t.Fatalf("WaitReady() = %v after the context ended, want no address", got)
		}
	})
}
