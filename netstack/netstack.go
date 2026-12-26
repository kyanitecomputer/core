// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package netstack runs lneto's TCP/IP stack on an Ethernet device and
// serves the sockets of the Go runtime from it.
//
// A target brings up its MAC and PHY, wraps them as a [netdev.DevEthernet],
// and gives that to [Stack.Run]. On GOOS=tamago it assigns [Stack.Socket] to
// net.SocketFunc, which makes net.Listen, net.Dial, net.ListenPacket and
// net.DialUDP work over the device. A target with its own frame path, such as
// a switch CPU port, uses [Stack.Frames] to move frames itself.
//
// Run and DHCP block until their context ends, so the caller runs each as a
// supervised child. DHCP keeps the lease for as long as it runs.
//
// A connection does not notice that the address of the stack changed or went
// away, and holds its socket until it is closed. So servers need idle timeouts.
package netstack

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/x/netdev"
	"github.com/soypat/lneto/x/xnet"
)

const (
	defaultHostname   = "kyanite"
	defaultMTU        = 1500
	defaultTCPSockets = 32
	defaultUDPSockets = 8
	defaultBackoff    = 5 * time.Millisecond
	// Long enough for four messages: the pauses of 1, 2 and 4 s vary by a
	// quarter, and a fifth would follow after another 8 s.
	defaultDHCPWait  = 11 * time.Second
	defaultDHCPRetry = 15 * time.Second

	tcpBufferSize      = 4096
	tcpQueueSize       = 8
	tcpEstablishedWait = 30 * time.Second
	closingWait        = 10 * time.Second
	dialWait           = 2 * time.Second
	dialTries          = 5
	passivePeers       = 8
	icmpQueueLimit     = 4
	runnerBuffers      = 4

	// Every socket may be a listener, and a listener holds a port.
	tcpPortsPerSocket = 4
	udpPortsPerSocket = 2
)

// Config configures a [Stack]. Zero values select the defaults noted.
type Config struct {
	// Hostname is sent in DHCP requests. Default "kyanite".
	Hostname string

	// MAC is the hardware address of the device. It is required.
	MAC [6]byte

	// MTU is the largest Ethernet payload. Default 1500.
	MTU uint16

	// StaticAddr is an IPv4 address to use without DHCP.
	StaticAddr netip.Addr

	// TCPSockets and UDPSockets size the pools of sockets that listeners
	// and dials share. A TCP socket takes about 10 KB, and a connection holds
	// one until it is closed on both sides. When less than an eighth is free,
	// connections that the application closed are ended if their peers have
	// everything, took nothing for 10 s or needed more than a minute. While none is free, the stack
	// refuses a new connection with a RST, so a server that limits its
	// connections has to stay below. Defaults 32 and 8.
	TCPSockets, UDPSockets uint16

	// AcceptBroadcast makes the stack accept IPv4 broadcast frames, which a
	// DHCP server needs.
	AcceptBroadcast bool

	// Seed seeds the stack's pseudo-random numbers. Default the time.
	Seed int64

	// Backoff paces waits for the stack. Default a sleep of 5 ms.
	Backoff lneto.BackoffStrategy

	// RunnerFlags says how the device delivers frames. Default
	// [netdev.RunnerInterfacePoll].
	RunnerFlags netdev.RunnerFlags

	// DHCPWait bounds each DHCP attempt, within which a message without an
	// answer is sent again after about 1, 2 and 4 s. DHCPRetry is the least
	// time between the starts of two attempts to get a lease, for a server
	// that refuses at once or gives leases that end at once. Defaults 11 s and 15 s.
	DHCPWait, DHCPRetry time.Duration
}

func (c *Config) normalize() error {
	if c.MAC == [6]byte{} {
		return fmt.Errorf("netstack: %w: no MAC address", lneto.ErrInvalidConfig)
	}
	if c.StaticAddr.IsValid() && !c.StaticAddr.Is4() {
		return fmt.Errorf("netstack: %w: static address %s is not IPv4", lneto.ErrInvalidConfig, c.StaticAddr)
	}
	if c.Hostname == "" {
		c.Hostname = defaultHostname
	}
	if c.MTU == 0 {
		c.MTU = defaultMTU
	}
	if c.TCPSockets == 0 {
		c.TCPSockets = defaultTCPSockets
	}
	if c.UDPSockets == 0 {
		c.UDPSockets = defaultUDPSockets
	}
	if c.Seed == 0 {
		c.Seed = time.Now().UnixNano() | 1
	}
	if c.Backoff == nil {
		c.Backoff = func(uint) time.Duration { return defaultBackoff }
	}
	if c.RunnerFlags == 0 {
		c.RunnerFlags = netdev.RunnerInterfacePoll
	}
	if c.DHCPWait == 0 {
		c.DHCPWait = defaultDHCPWait
	}
	if c.DHCPRetry == 0 {
		c.DHCPRetry = defaultDHCPRetry
	}
	return nil
}

// Stack is a TCP/IP stack for one Ethernet device.
type Stack struct {
	cfg    Config
	ns     xnet.Netstack
	tcp    xnet.StackGo // with the TCP sockets; ns has the others
	iface  netdev.Interface[struct{}]
	runner netdev.Runner[struct{}]
	hosts  neighbors

	// requesting is set while DHCP asks for a new lease.
	requesting atomic.Bool
	// prefix is the address of the stack, and gateway the one that packets for
	// other networks go to, if known.
	prefix  netip.Prefix
	gateway netip.Addr
}

// New returns a stack configured by cfg, with ICMP echo enabled. It sends
// nothing until [Stack.Run] serves a device.
func New(cfg Config) (*Stack, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	s := &Stack{cfg: cfg, prefix: netip.PrefixFrom(cfg.StaticAddr, 32)}
	s.hosts.mac = cfg.MAC
	s.hosts.setPrefix(s.prefix)
	s.hosts.setGateway(netip.Addr{}, ethernet.BroadcastAddr())
	backoff := func() lneto.BackoffStrategy { return cfg.Backoff }
	err := s.ns.Reset(xnet.NetstackConfig{
		StackConfig: xnet.StackConfig{
			Hostname:            cfg.Hostname,
			HardwareAddress:     cfg.MAC,
			MTU:                 cfg.MTU,
			StaticAddress4:      staticAddr4(cfg.StaticAddr),
			RandSeed:            cfg.Seed,
			MaxActiveTCPPorts:   tcpPortsPerSocket * cfg.TCPSockets,
			MaxActiveUDPPorts:   udpPortsPerSocket * cfg.UDPSockets,
			ICMPQueueLimit:      icmpQueueLimit,
			AcceptIPv4Broadcast: cfg.AcceptBroadcast,
			// Spares an ARP request for a dial to one of the first peers.
			PassivePeers: passivePeers,
		},
		BackoffStack: cfg.Backoff,
		UDPPoolConfig: xnet.UDPPoolConfig{
			PoolSize:       cfg.UDPSockets,
			ClosingTimeout: closingWait,
			NewBackoff:     backoff,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("netstack: reset stack: %w", err)
	}
	pool, err := newSockets(s.ns.StackAsync(), xnet.TCPPoolConfig{
		PoolSize:           cfg.TCPSockets,
		QueueSize:          tcpQueueSize,
		TxBufSize:          tcpBufferSize,
		RxBufSize:          tcpBufferSize,
		EstablishedTimeout: tcpEstablishedWait,
		ClosingTimeout:     closingWait,
		NewBackoff:         backoff,
	})
	if err != nil {
		return nil, fmt.Errorf("netstack: make TCP sockets: %w", err)
	}
	s.tcp = s.ns.StackAsync().StackGo(cfg.Backoff, xnet.StackGoConfig{
		TCPPool: pool,
		// A lost SYN is sent again after each dialWait.
		TCPDialTimeout: dialWait,
		TCPDialRetries: dialTries,
	})
	if err := s.ns.EnableICMP(true); err != nil {
		return nil, fmt.Errorf("netstack: enable ICMP: %w", err)
	}
	return s, nil
}

func staticAddr4(addr netip.Addr) [4]byte {
	if !addr.IsValid() {
		return [4]byte{}
	}
	return addr.As4()
}

// Frames returns the side of the stack that takes and gives Ethernet frames, for
// a target that moves them without [Stack.Run].
func (s *Stack) Frames() netdev.Stack {
	return frames{&s.ns, s}
}

// Netstack returns the underlying stack, for what this package does not offer. It
// has no TCP sockets, those are in [Stack.Socket].
// Frames go through [Stack.Frames] instead, which sends those for hosts on the
// link to their hardware addresses.
func (s *Stack) Netstack() *xnet.Netstack {
	return &s.ns
}

// Run moves frames between the device and the stack until ctx ends. It
// returns the reason the runner stopped, which is ctx's error after a
// cancel.
func (s *Stack) Run(ctx context.Context, dev netdev.DevEthernet) error {
	err := s.iface.Init(linkUp{}, dev, netdev.InterfaceConfig{HardwareAddr6: s.cfg.MAC, MTU: s.cfg.MTU})
	if err != nil {
		return fmt.Errorf("netstack: init interface: %w", err)
	}
	err = s.runner.Configure(netdev.RunnerConfig[struct{}]{
		Buffers: s.iface.RunnerBuffers(runnerBuffers),
		Backoff: s.cfg.Backoff,
		Flags:   s.cfg.RunnerFlags,
	})
	if err != nil {
		return fmt.Errorf("netstack: configure runner: %w", err)
	}
	return s.runner.Run(ctx, &s.iface, s.Frames())
}

// Addr returns the IPv4 address of the stack, which is the zero address
// until DHCP assigns one and after a lease was lost.
func (s *Stack) Addr() netip.Addr {
	addr := netip.AddrFrom4(s.ns.IPAddr4())
	if addr.IsUnspecified() {
		return netip.Addr{}
	}
	return addr
}

// WaitReady blocks until the stack has an address or ctx ends, and returns
// the address, or the zero address after ctx ended.
func (s *Stack) WaitReady(ctx context.Context) netip.Addr {
	const poll = 200 * time.Millisecond
	for {
		if addr := s.Addr(); addr.IsValid() {
			return addr
		}
		select {
		case <-ctx.Done():
			return netip.Addr{}
		case <-time.After(poll):
		}
	}
}

// Socket serves the sockets of the Go runtime, and is meant to be assigned to
// net.SocketFunc. It supports the TCP and UDP networks over IPv4: a
// net.Listener or net.Conn for TCP, and for UDP a conn that is also a
// net.PacketConn.
func (s *Stack) Socket(ctx context.Context, network string, family, sotype int, laddr, raddr net.Addr) (any, error) {
	switch network {
	case "tcp", "tcp4", "udp", "udp4":
	default:
		return nil, fmt.Errorf("netstack: unsupported network %q", network)
	}
	local, err := addrPort(laddr)
	if err != nil {
		return nil, fmt.Errorf("netstack: local address: %w", err)
	}
	remote, err := addrPort(raddr)
	if err != nil {
		return nil, fmt.Errorf("netstack: remote address: %w", err)
	}
	if network == "tcp" || network == "tcp4" {
		return s.tcp.SocketNetip(ctx, network, family, sotype, local, remote)
	}
	return s.ns.Socket(ctx, network, family, sotype, local, remote)
}

// addrPort converts a socket address. A nil address, or one without a host,
// is the unspecified IPv4 address, which the stack replaces by its own.
func addrPort(addr net.Addr) (netip.AddrPort, error) {
	var ip net.IP
	var port int
	switch a := addr.(type) {
	case nil:
		return netip.AddrPort{}, nil
	case *net.TCPAddr:
		if a == nil {
			return netip.AddrPort{}, nil
		}
		ip, port = a.IP, a.Port
	case *net.UDPAddr:
		if a == nil {
			return netip.AddrPort{}, nil
		}
		ip, port = a.IP, a.Port
	default:
		return netip.ParseAddrPort(addr.String())
	}
	if port < 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("invalid port %d", port)
	}
	if len(ip) == 0 {
		ip = net.IPv4zero
	}
	nip, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("invalid IP %v", ip)
	}
	return netip.AddrPortFrom(nip.Unmap(), uint16(port)), nil
}

// linkUp is the netlink of a wired device, which is always connected.
type linkUp struct{}

func (linkUp) LinkConnect(struct{}) error { return nil }
func (linkUp) LinkDisconnect()            {}
func (linkUp) LinkNotify(cb netdev.NotifyCallback[struct{}]) {
	cb(true)
}
