// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/soypat/lneto/ethernet"
)

const (
	flagSYN = 0x02
	flagACK = 0x10
)

func isBroadcastTCP(frame []byte) bool {
	return len(frame) >= 34 && binary.BigEndian.Uint16(frame[12:]) == 0x0800 && frame[23] == 6 &&
		[6]byte(frame) == ethernet.BroadcastAddr()
}

// segment is a TCP segment that arrived at a peer.
type segment struct {
	dst        [4]byte
	port       uint16
	seq, ack   uint32
	flags      byte
	hasPayload bool
}

func newSegment(frame []byte) segment {
	tcp := frame[34:]
	return segment{
		dst:        [4]byte(frame[30:34]),
		port:       binary.BigEndian.Uint16(tcp[2:]),
		seq:        binary.BigEndian.Uint32(tcp[4:]),
		ack:        binary.BigEndian.Uint32(tcp[8:]),
		flags:      tcp[13],
		hasPayload: int(binary.BigEndian.Uint16(frame[16:])) > 20+int(tcp[12]>>4)*4,
	}
}

// arrives reports whether a host takes the IPv4 frame.
func (f *fakeServer) arrives(frame []byte) bool {
	mac, dst := [6]byte(frame), [4]byte(frame[30:34])
	broadcast := mac == ethernet.BroadcastAddr()
	if dst == [4]byte{255, 255, 255, 255} {
		return broadcast
	}
	if broadcast {
		return frame[23] != 6
	}
	// The gateway takes what is for others.
	return mac == f.hosts[dst] || mac == serverMAC && dst == f.id || mac == f.hosts[f.router] && !f.isolated
}

// send queues a frame of a host with payload in the protocol proto.
func (f *fakeServer) send(mac [6]byte, src, dst netip.Addr, proto byte, payload []byte) {
	s, d := src.As4(), dst.As4()
	b := slices.Concat(macA[:], mac[:], []byte{8, 0, 0x45, 0}, binary.BigEndian.AppendUint16(nil, uint16(20+len(payload))),
		[]byte{0, 0, 0, 0, 64, proto, 0, 0}, s[:], d[:], payload)
	binary.BigEndian.PutUint16(b[24:], internetSum(b[14:34]))
	f.queueFrame(append(b, make([]byte, max(0, 60-len(b)))...))
}

// segment queues a TCP segment to port 7.
func (f *fakeServer) segment(mac [6]byte, src, dst netip.Addr, port uint16, seq, ack uint32, flags byte) {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp, port)
	binary.BigEndian.PutUint16(tcp[2:], 7)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12], tcp[13], tcp[14] = 5<<4, flags, 0x10
	s, d := src.As4(), dst.As4()
	binary.BigEndian.PutUint16(tcp[16:], internetSum(slices.Concat(s[:], d[:], []byte{0, 6, 0, 20}, tcp)))
	f.send(mac, src, dst, 6, tcp)
}

// await returns the first segment to a host for which ok is true.
func (f *fakeServer) await(t *testing.T, what string, dst netip.Addr, ok func(segment) bool) segment {
	t.Helper()
	for range 1000 {
		time.Sleep(10 * time.Millisecond)
		f.mu.Lock()
		i := slices.IndexFunc(f.segments, func(s segment) bool { return s.dst == dst.As4() && ok(s) })
		var got segment
		if i >= 0 {
			got = f.segments[i]
		}
		f.mu.Unlock()
		if i >= 0 {
			return got
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	t.Fatalf("%v got no %s in 10 s, %d frames lost", dst, what, f.lost)
	return segment{}
}

// connect opens a TCP connection from a host to l and returns the end of the
// stack.
func (f *fakeServer) connect(t *testing.T, l net.Listener, mac [6]byte, src, dst netip.Addr) net.Conn {
	t.Helper()
	f.set(func() { f.hosts[src.As4()] = mac })
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := l.Accept(); err == nil {
			accepted <- conn
		}
	}()
	const port, seq = 40000, 1000
	f.segment(mac, src, dst, port, seq, 0, flagSYN)
	got := f.await(t, "SYN-ACK", src, func(s segment) bool { return s.port == port && s.flags == flagSYN|flagACK })
	f.segment(mac, src, dst, port, seq+1, got.seq+1, flagACK)
	select {
	case conn := <-accepted:
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	case <-time.After(10 * time.Second):
		t.Fatalf("connection from %v not accepted", src)
		return nil
	}
}

func listen(t *testing.T, s *Stack) net.Listener {
	t.Helper()
	l, err := s.Socket(t.Context(), "tcp", syscall.AF_INET, syscall.SOCK_STREAM, &net.TCPAddr{Port: 7}, nil)
	if err != nil {
		t.Fatalf("listen error = %v", err)
	}
	t.Cleanup(func() { _ = l.(net.Listener).Close() })
	return l.(net.Listener)
}

// links are the ways the stack gets its address. peers are in the subnet.
var links = []struct {
	name   string
	setup  func(f *fakeServer)
	static bool
	peers  netip.Prefix
}{
	{name: "static address", static: true, peers: netip.MustParsePrefix("192.168.0.0/24")},
	{name: "lease without a router", setup: func(f *fakeServer) { f.router = [4]byte{} }, peers: netip.MustParsePrefix("10.0.0.0/24")},
	{name: "lease with a router", peers: netip.MustParsePrefix("10.0.0.0/24")},
	{name: "lease with a router that does not pass on", setup: func(f *fakeServer) { f.isolated = true }, peers: netip.MustParsePrefix("10.0.0.0/24")},
	{name: "lease with a silent router", setup: func(f *fakeServer) { f.router = [4]byte{10, 0, 0, 2} }, peers: netip.MustParsePrefix("10.0.0.0/24")},
}

// onLinks runs test for each of links, with a host of the subnet by its number.
func onLinks(t *testing.T, test func(t *testing.T, f *fakeServer, s *Stack, host func(i byte) netip.Addr)) {
	for _, tt := range links {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFakeServer()
				if tt.setup != nil {
					tt.setup(f)
				}
				s := newClient(t, f)
				if tt.static {
					if err := s.SetAddr(static); err != nil {
						t.Fatalf("SetAddr() error = %v", err)
					}
				} else {
					evs, _ := startDHCP(t, s)
					time.Sleep(10 * time.Second)
					wantChanges(t, evs.take(), LeaseAcquired)
				}
				base := tt.peers.Addr().As4()
				test(t, f, s, func(i byte) netip.Addr {
					return netip.AddrFrom4([4]byte{base[0], base[1], base[2], i})
				})
			})
		})
	}
}

func TestConnectOnLink(t *testing.T) {
	onLinks(t, func(t *testing.T, f *fakeServer, s *Stack, host func(byte) netip.Addr) {
		l := listen(t, s)
		// More hosts than lneto remembers.
		for i := byte(100); i < 100+2*passivePeers; i++ {
			conn := f.connect(t, l, [6]byte{2, 0, 0, 0, 1, i}, host(i), s.Addr())
			if _, err := conn.Write([]byte("hello")); err != nil {
				t.Fatalf("Write() error = %v", err)
			}
			f.await(t, "data", host(i), func(s segment) bool { return s.hasPayload })
			_ = conn.Close()
		}
	})
}

// TestMadeUpPeers checks that a host that sends from many addresses does not
// keep others out, neither new ones nor one that is connected but quiet.
func TestMadeUpPeers(t *testing.T) {
	onLinks(t, func(t *testing.T, f *fakeServer, s *Stack, host func(byte) netip.Addr) {
		l := listen(t, s)
		flood := func() {
			for i := range byte(150) {
				f.send([6]byte{2, 0, 0, 0, 6, 6}, host(100+i), s.Addr(), 17, []byte{1, 1, 9, 9, 0, 8, 0, 0})
			}
			time.Sleep(10 * time.Second)
		}
		flood()
		conn := f.connect(t, l, [6]byte{2, 0, 0, 0, 1, 20}, host(20), s.Addr())
		flood()
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatalf("Write() error = %v", err)
		}
		f.await(t, "data", host(20), func(s segment) bool { return s.hasPayload })
	})
}

// TestPipeDropsBroadcastTCP keeps the test peer as strict as Linux.
func TestPipeDropsBroadcastTCP(t *testing.T) {
	a, b := newPipe(macA, macB)
	frame := append(bytes.Repeat([]byte{0xff}, 6), make([]byte, 54)...)
	frame[12], frame[23] = 8, 6
	_ = a.SendOffsetEthFrame(frame)
	frame[23] = 17
	_ = a.SendOffsetEthFrame(frame)
	if len(b.queue) != 1 || b.queue[0][23] != 17 {
		t.Errorf("%d frames arrived, want only the UDP one", len(b.queue))
	}
}

// TestNeighborsKeep checks the frames that must stay as lneto addressed them, and
// that a broadcast in the subnet does not go to the gateway.
func TestNeighborsKeep(t *testing.T) {
	unknown, gateway := [6]byte{2, 0, 0, 0, 0, 7}, [6]byte{2, 0, 0, 0, 0, 8}
	tests := []struct {
		name    string
		prefix  string
		gateway string
		dst     string
		port    uint16
		mac     [6]byte
		want    [6]byte // default mac
	}{
		{name: "limited broadcast", prefix: "10.0.0.2/24", dst: "255.255.255.255", mac: ethernet.BroadcastAddr()},
		{name: "subnet broadcast", prefix: "10.0.0.2/24", dst: "10.0.0.255", mac: ethernet.BroadcastAddr()},
		{name: "subnet broadcast with a gateway", prefix: "10.0.0.2/24", gateway: "10.0.0.1", dst: "10.0.0.255", mac: gateway, want: ethernet.BroadcastAddr()},
		{name: "multicast", prefix: "10.0.0.2/24", dst: "224.0.0.251", mac: [6]byte{1, 0, 0x5e, 0, 0, 0xfb}},
		{name: "DHCP client without an address", dst: "10.0.0.1", mac: ethernet.BroadcastAddr()},
		{name: "reply of a DHCP server", prefix: "10.0.0.2/24", dst: "10.0.0.9", port: 68, mac: ethernet.BroadcastAddr()},
		{name: "other network", prefix: "10.0.0.2/24", gateway: "10.0.0.1", dst: "192.0.2.1", mac: gateway},
		{name: "the gateway", prefix: "10.0.0.2/24", gateway: "10.0.0.1", dst: "10.0.0.1", mac: gateway},
		{name: "resolved by a dial", prefix: "10.0.0.2/24", gateway: "10.0.0.1", dst: "10.0.0.9", mac: unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := neighbors{mac: macA, gatewayMAC: gateway}
			if tt.prefix != "" {
				n.setPrefix(netip.MustParsePrefix(tt.prefix))
			}
			if tt.gateway != "" {
				n.setGateway(addr(tt.gateway), gateway)
			}
			frame := udpFrame(make([]byte, 100), [4]byte{10, 0, 0, 2}, addr(tt.dst).As4())
			copy(frame, tt.mac[:])
			binary.BigEndian.PutUint16(frame[36:], tt.port)
			want := slices.Clone(frame)
			if tt.want != [6]byte{} {
				copy(want, tt.want[:])
			}
			if got := n.direct(frame, len(frame)); got != len(want) || !bytes.Equal(frame, want) || len(n.held) != 0 {
				t.Errorf("frame changed to %d bytes %x, want %x", got, frame, want)
			}
		})
	}
}

// frameTo returns what n makes of a frame for host i of the subnet of static.
func frameTo(n *neighbors, i byte) []byte {
	frame := udpFrame(make([]byte, 100), static.Addr().As4(), [4]byte{192, 168, 0, i})
	copy(frame, bytes.Repeat([]byte{0xff}, 6))
	frame[37] = 9
	return frame[:n.direct(frame, len(frame))]
}

// TestNeighborsWithoutAnswer checks that the frames for silent hosts go out in
// the end, and that a silent host leaves room for the frames of others.
func TestNeighborsWithoutAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := neighbors{mac: macA}
		n.setPrefix(static)
		for i := range byte(maxHeld) {
			host := 10 + i/maxHeldPerHost
			if got := frameTo(&n, host); len(got) != minSize || got[13] != 6 || [4]byte(got[38:]) != [4]byte{192, 168, 0, host} {
				t.Fatalf("got %x, want an ARP request for host %d", got, host)
			}
			if i%maxHeldPerHost == maxHeldPerHost-1 {
				if got := frameTo(&n, host); len(got) != 100 {
					t.Errorf("got %x with %d frames held for the host, want the frame", got, maxHeldPerHost)
				}
			}
		}
		if got := frameTo(&n, 99); len(got) != 100 {
			t.Errorf("got %x with %d frames held, want the frame", got, maxHeld)
		}
		buf := make([]byte, 1514)
		if got := n.release(buf); got != 0 {
			t.Errorf("released %d bytes before the time", got)
		}
		time.Sleep(holdTime)
		for range maxHeld {
			if got := n.release(buf); got != 100 || [6]byte(buf) != ethernet.BroadcastAddr() {
				t.Errorf("released %x, want the frame as it was", buf[:got])
			}
		}
		if got := n.release(buf); got != 0 {
			t.Errorf("released %d bytes more", got)
		}
	})
}

// TestNeighborsNewPrefix checks that a renewed lease keeps the frames that wait,
// and that a new address drops them.
func TestNeighborsNewPrefix(t *testing.T) {
	n := neighbors{mac: macA}
	n.setPrefix(static)
	frameTo(&n, 9)
	n.setPrefix(static)
	n.setPrefix(netip.PrefixFrom(static.Addr(), 25))
	if len(n.held) != 1 {
		t.Errorf("%d frames wait after a renewal, want 1", len(n.held))
	}
	n.setPrefix(netip.MustParsePrefix("192.168.0.3/24"))
	if len(n.held) != 0 {
		t.Errorf("%d frames wait with the old address", len(n.held))
	}
}

func TestNeighborsLearn(t *testing.T) {
	host := [6]byte{2, 0, 0, 0, 0, 9}
	from := [4]byte{192, 168, 0, 9}
	ip := func() []byte {
		b := udpFrame(make([]byte, 100), from, static.Addr().As4())
		copy(b[6:], host[:])
		return b
	}
	arp := func() []byte {
		b := make([]byte, 60)
		n := neighbors{mac: host, prefix: netip.PrefixFrom(netip.AddrFrom4(from), 24)}
		n.ask(b, static.Addr())
		return b
	}
	tests := []struct {
		name  string
		frame []byte
		at    int // changes the bytes from here on
		to    []byte
		want  bool
	}{
		{name: "IP", frame: ip(), want: true},
		{name: "IP in a broadcast frame", frame: ip(), to: bytes.Repeat([]byte{0xff}, 6), want: true},
		{name: "IP in a frame for another host", frame: ip(), to: macB[:]},
		{name: "wrong checksum", frame: ip(), at: 24, to: []byte{1, 2}},
		{name: "header longer than the frame", frame: ip()[:42], at: 14, to: []byte{0x4f}},
		{name: "IP from no hardware address", frame: ip(), at: 6, to: make([]byte, 6)},
		{name: "IP from a multicast hardware address", frame: ip(), at: 6, to: []byte{1}},
		{name: "ARP", frame: arp(), want: true},
		{name: "ARP in a frame for another host", frame: arp(), to: macB[:]},
		{name: "ARP from no hardware address", frame: arp(), at: 22, to: make([]byte, 6)},
		{name: "ARP answer", frame: arp(), at: 20, to: []byte{0, 2}, want: true},
		{name: "ARP of another link type", frame: arp(), at: 14, to: []byte{0, 6}},
		{name: "ARP of another protocol", frame: arp(), at: 16, to: []byte{0x86, 0xdd}},
		{name: "ARP without hardware addresses", frame: arp(), at: 18, to: []byte{0}},
		{name: "ARP with long protocol addresses", frame: arp(), at: 19, to: []byte{16}},
		{name: "RARP", frame: arp(), at: 20, to: []byte{0, 3}},
		{name: "ARP for another host", frame: arp(), at: 38, to: []byte{192, 168, 0, 7}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := neighbors{mac: macA}
			n.setPrefix(static)
			copy(tt.frame[tt.at:], tt.to)
			n.learn(tt.frame)
			h := n.find(netip.AddrFrom4(from))
			if (h != nil) != tt.want || h != nil && h.mac != host {
				t.Errorf("learned %+v, want %v", h, tt.want)
			}
		})
	}
}

// BenchmarkLearn has a full table, with the sender in the last place.
func BenchmarkLearn(b *testing.B) {
	n := neighbors{mac: macA}
	n.setPrefix(static)
	frame := udpFrame(make([]byte, 100), [4]byte{192, 168, 0, 9}, static.Addr().As4())
	for i := range n.hosts {
		n.hosts[i].addr = netip.AddrFrom4([4]byte{192, 168, 0, byte(100 + i)})
	}
	n.hosts[maxNeighbors-1].addr = netip.AddrFrom4([4]byte{192, 168, 0, 9})
	for b.Loop() {
		n.learn(frame)
	}
}
