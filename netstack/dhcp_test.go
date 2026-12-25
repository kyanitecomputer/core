// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/dns"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/ipv4"
	"github.com/soypat/lneto/x/netdev"
	"github.com/soypat/lneto/x/xnet"
)

// replyMode is how a fakeServer addresses its replies.
type replyMode int

const (
	// replyRFC does as systemd-networkd: a broadcast if the client asks for
	// one or for a NAK, and unicast to the offered address otherwise.
	replyRFC replyMode = iota
	// replyUnicast ignores the BROADCAST flag.
	replyUnicast
	// replyBroadcast broadcasts everything.
	replyBroadcast
)

func (m replyMode) String() string {
	return [...]string{"rfc", "unicast", "broadcast"}[m]
}

// request is a DHCP message that a fakeServer got.
type request struct {
	typ       dhcpv4.MessageType
	at        time.Duration
	broadcast bool // sent to the broadcast address
	flag      bool // asks for a broadcast reply
}

// fakeServer is a network of the addresses in hosts, which answer ARP requests,
// and 10.0.0.1 is a DHCP server. As on a real link, nobody gets an IP broadcast
// in a unicast frame, or a unicast in the frame for another host, and as in Linux
// a TCP segment in a broadcast frame is dropped.
type fakeServer struct {
	pipeDev
	start time.Time

	mu       sync.Mutex
	mode     replyMode
	addr     [4]byte
	id       [4]byte
	secs     uint32 // lease time
	t1, t2   uint32 // left out if zero
	noTime   bool   // leaves the lease time out of an ACK
	mask     byte   // last byte of the mask
	router   [4]byte
	bare     bool          // sends neither mask nor router nor DNS server
	delay    time.Duration // of the replies
	silent   bool
	drop     int  // loses this many messages, as a link that is not ready
	isolated bool // the gateway passes nothing on within the subnet
	deaf     bool // to unicast requests
	nak      bool
	requests []request
	arps     int
	hosts    map[[4]byte][6]byte
	lookups  [][4]byte // where DNS queries went
	lost     int       // frames that nobody got
	segments []segment // what TCP peers got
}

func newFakeServer() *fakeServer {
	return &fakeServer{
		mac:    macB,
		start:  time.Now(),
		addr:   [4]byte{10, 0, 0, 50},
		id:     [4]byte{10, 0, 0, 1},
		secs:   600,
		router: [4]byte{10, 0, 0, 1},
		hosts:  map[[4]byte][6]byte{{10, 0, 0, 1}: serverMAC},
	}
}

func (f *fakeServer) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// take returns the messages since the last call.
func (f *fakeServer) take() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.requests
	f.requests = nil
	return r
}

func (f *fakeServer) arpCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.arps
}

// SendOffsetEthFrame takes a frame of the client and queues the replies.
func (f *fakeServer) SendOffsetEthFrame(frame []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch binary.BigEndian.Uint16(frame[12:]) {
	case 0x0806:
		f.arp(frame)
	case 0x0800:
		if !f.arrives(frame) {
			f.lost++
			return nil
		}
		if frame[23] == 6 {
			f.segments = append(f.segments, newSegment(frame))
		}
		if frame[23] == 17 && binary.BigEndian.Uint16(frame[36:]) == dhcpv4.DefaultServerPort {
			f.dhcp(frame)
		}
		if frame[23] == 17 && binary.BigEndian.Uint16(frame[36:]) == dns.ServerPort {
			f.lookups = append(f.lookups, [4]byte(frame[30:34]))
		}
	}
	return nil
}

func (f *fakeServer) queueFrame(b []byte) {
	f.pipeDev.mu.Lock()
	defer f.pipeDev.mu.Unlock()
	f.queue = append(f.queue, b)
}

func (f *fakeServer) arp(req []byte) {
	target := [4]byte(req[38:42])
	mac, ok := f.hosts[target]
	if req[21] != 1 || !ok {
		return
	}
	f.arps++
	r := append([]byte(nil), req[:42]...)
	copy(r[0:], req[6:12])
	copy(r[6:], mac[:])
	r[21] = 2
	copy(r[22:], mac[:])
	copy(r[28:], target[:])
	copy(r[32:], req[22:32])
	f.queueFrame(r)
}

var serverMAC = [6]byte{0x02, 0, 0, 0, 0, 9}

func (f *fakeServer) dhcp(raw []byte) {
	in, err := dhcpv4.NewFrame(raw[42:])
	if err != nil {
		return
	}
	var typ dhcpv4.MessageType
	_ = in.ForEachOption(func(_ int, opt dhcpv4.OptNum, data []byte) error {
		if opt == dhcpv4.OptMessageType {
			typ = dhcpv4.MessageType(data[0])
		}
		return nil
	})
	broadcast := [4]byte(raw[30:34]) == [4]byte{255, 255, 255, 255}
	flag := in.Flags()&dhcpv4.FlagBroadcast != 0
	f.requests = append(f.requests, request{typ: typ, at: time.Since(f.start), broadcast: broadcast, flag: flag})
	if f.drop > 0 {
		f.drop--
		return
	}
	if f.silent || f.deaf && !broadcast {
		return
	}
	reply := dhcpv4.MsgOffer
	if typ == dhcpv4.MsgRequest {
		reply = dhcpv4.MsgAck
		if f.nak {
			reply = dhcpv4.MsgNack
		}
	}

	b := make([]byte, 342)
	out, _ := dhcpv4.NewFrame(b[42:])
	out.SetOp(dhcpv4.OpReply)
	out.SetHardware(1, 6, 0)
	out.SetXID(in.XID())
	out.SetFlags(in.Flags())
	out.SetMagicCookie(dhcpv4.MagicCookie)
	*out.CHAddrAs6() = *in.CHAddrAs6()
	opts, n := out.OptionsPayload(), 0
	add := func(opt dhcpv4.OptNum, data ...byte) {
		m, _ := dhcpv4.EncodeOption(opts[n:], opt, data...)
		n += m
	}
	add(dhcpv4.OptMessageType, byte(reply))
	add(dhcpv4.OptServerIdentification, f.id[:]...)
	if reply != dhcpv4.MsgNack {
		*out.YIAddr() = f.addr
		if !f.noTime || reply != dhcpv4.MsgAck {
			add(dhcpv4.OptIPAddressLeaseTime, binary.BigEndian.AppendUint32(nil, f.secs)...)
		}
		if f.t1 != 0 {
			add(dhcpv4.OptRenewTimeValue, binary.BigEndian.AppendUint32(nil, f.t1)...)
			add(dhcpv4.OptRebindingTimeValue, binary.BigEndian.AppendUint32(nil, f.t2)...)
		}
		if !f.bare {
			add(dhcpv4.OptSubnetMask, 255, 255, 255, f.mask)
			add(dhcpv4.OptRouter, f.router[:]...)
			add(dhcpv4.OptDNSServers, 10, 0, 0, 53)
		}
	}
	opts[n] = byte(dhcpv4.OptEnd)

	dst := *in.CIAddr()
	switch {
	case f.mode == replyBroadcast, reply == dhcpv4.MsgNack, f.mode == replyRFC && flag && dst == [4]byte{}:
		dst = [4]byte{255, 255, 255, 255}
	case dst == [4]byte{}:
		dst = f.addr
	}
	udpFrame(b, f.id, dst)
	time.AfterFunc(f.delay, func() { f.queueFrame(b) })
}

// udpFrame completes the headers of an Ethernet frame with a datagram of a DHCP
// server to the client.
func udpFrame(b []byte, src, dst [4]byte) []byte {
	copy(b, macA[:])
	if dst == [4]byte{255, 255, 255, 255} {
		copy(b, bytes.Repeat([]byte{0xff}, 6))
	}
	copy(b[6:], serverMAC[:])
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	copy(ip[12:], src[:])
	copy(ip[16:], dst[:])
	binary.BigEndian.PutUint16(ip[10:], 0)
	binary.BigEndian.PutUint16(ip[10:], internetSum(ip[:20]))
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp, dhcpv4.DefaultServerPort)
	binary.BigEndian.PutUint16(udp[2:], dhcpv4.DefaultClientPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	binary.BigEndian.PutUint16(udp[6:], 0)
	binary.BigEndian.PutUint16(udp[6:], udpSum(b))
	return b
}

func udpSum(frame []byte) uint16 {
	udp := frame[34:]
	pseudo := append([]byte(nil), frame[26:34]...)
	pseudo = append(pseudo, 0, 17)
	pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(udp)))
	return internetSum(append(pseudo, udp...))
}

func internetSum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// events collects what DHCP reports.
type events struct {
	mu  sync.Mutex
	all []LeaseEvent
	// gateway is the hardware address of the gateway at the last event, and at
	// the time of that.
	gateway [6]byte
	at      time.Time
}

func (e *events) add(ev LeaseEvent, gateway [6]byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gateway, e.at = gateway, time.Now()
	e.all = append(e.all, ev)
}

// take returns the events since the last call.
func (e *events) take() []LeaseEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	all := e.all
	e.all = nil
	return all
}

func changes(evs []LeaseEvent) []LeaseChange {
	var out []LeaseChange
	for _, ev := range evs {
		out = append(out, ev.Change)
	}
	return out
}

func wantChanges(t *testing.T, evs []LeaseEvent, want ...LeaseChange) {
	t.Helper()
	if got := changes(evs); !slices.Equal(got, want) {
		t.Fatalf("changes = %v, want %v (%+v)", got, want, evs)
	}
}

// startDHCP runs a client on dev until the end of the test, or until the
// function it returns is called.
func startDHCP(t *testing.T, client *Stack) (*events, func()) {
	t.Helper()
	evs := &events{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- client.DHCP(ctx, func(ev LeaseEvent) {
			evs.add(ev, client.Netstack().StackAsync().GatewayHardwareAddr())
		})
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("DHCP() error = %v, want %v", err, context.Canceled)
		}
	})
	t.Cleanup(stop)
	return evs, stop
}

func newClient(t *testing.T, dev netdev.DevEthernet) *Stack {
	t.Helper()
	s, err := New(Config{MAC: macA, Backoff: func(uint) time.Duration { return 50 * time.Millisecond }})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	run(t, s, dev, 0)
	return s
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

var static = netip.MustParsePrefix("192.168.0.2/24")

func TestDHCPAcquires(t *testing.T) {
	tests := []struct {
		name string
		mode replyMode
		// static is on the stack from the start, and late the time until the
		// server answers.
		static bool
		late   time.Duration
		bare   bool
	}{
		{name: "rfc", mode: replyRFC},
		{name: "unicast", mode: replyUnicast},
		{name: "broadcast", mode: replyBroadcast},
		{name: "rfc late over a static address", mode: replyRFC, static: true, late: 10 * time.Minute},
		{name: "unicast late over a static address", mode: replyUnicast, static: true, late: 10 * time.Minute},
		{name: "broadcast late over a static address", mode: replyBroadcast, static: true, late: 10 * time.Minute},
		{name: "no mask, router or DNS server", bare: true},
		{name: "no mask, router or DNS server over a static address", mode: replyUnicast, bare: true, static: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := newFakeServer()
				srv.mode, srv.bare, srv.silent = tt.mode, tt.bare, tt.late > 0
				client := newClient(t, srv)
				if tt.static {
					if err := client.SetAddr(static); err != nil {
						t.Fatalf("SetAddr() error = %v", err)
					}
				}
				evs, _ := startDHCP(t, client)
				if tt.late > 0 {
					time.Sleep(tt.late)
					if got := client.Addr(); got != static.Addr() {
						t.Fatalf("Addr() = %v without a server, want the static one", got)
					}
					failed := evs.take()
					if len(failed) < 39 || slices.ContainsFunc(failed, func(ev LeaseEvent) bool { return ev.Change != LeaseFailed || ev.Err == nil }) {
						t.Fatalf("%d events without a server: %v", len(failed), changes(failed))
					}
					srv.set(func() { srv.silent = false })
				}
				time.Sleep(12 * time.Second)
				// The attempt that was under way may fail first.
				all := slices.DeleteFunc(evs.take(), func(ev LeaseEvent) bool { return tt.late > 0 && ev.Change == LeaseFailed })
				wantChanges(t, all, LeaseAcquired)
				got := all[0].Lease
				want := Lease{Addr: addr("10.0.0.50"), SubnetBits: 24, Gateway: addr("10.0.0.1"), DNS: []netip.Addr{addr("10.0.0.53")}}
				if tt.bare {
					want = Lease{Addr: want.Addr, SubnetBits: 8}
				}
				if got.Addr != want.Addr || got.SubnetBits != want.SubnetBits || got.Gateway != want.Gateway || !slices.Equal(got.DNS, want.DNS) {
					t.Errorf("lease = %+v, want %+v", got, want)
				}
				if got.Server != addr("10.0.0.1") || got.Time != 10*time.Minute {
					t.Errorf("lease from %v for %v, want 10.0.0.1 and 10m", got.Server, got.Time)
				}
				if client.Addr() != want.Addr {
					t.Errorf("Addr() = %v, want %v", client.Addr(), want.Addr)
				}
				wantGW := serverMAC
				if tt.bare {
					wantGW = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
				}
				if evs.gateway != wantGW {
					t.Errorf("gateway hardware address with the lease = %x, want %x", evs.gateway, wantGW)
				}
			})
		})
	}
}

// TestDHCPLosesTheFirstMessages covers a peer whose link comes up after ours, or
// a switch port that does not forward yet.
func TestDHCPLosesTheFirstMessages(t *testing.T) {
	tests := []struct {
		drop     int
		min, max time.Duration // until the lease
	}{
		{drop: 0, max: 100 * time.Millisecond},
		{drop: 1, min: 700 * time.Millisecond, max: 1400 * time.Millisecond},
		{drop: 2, min: 2 * time.Second, max: 4 * time.Second},
		{drop: 3, min: 5 * time.Second, max: 9 * time.Second},
		{drop: 4, min: 15 * time.Second, max: 15200 * time.Millisecond},
	}
	for _, tt := range tests {
		for seed := range int64(20) { // The pauses have a random part.
			synctest.Test(t, func(t *testing.T) {
				srv := newFakeServer()
				srv.drop = tt.drop
				client, err := New(Config{MAC: macA, Seed: 1 + seed*7919})
				if err != nil {
					t.Fatalf("New() error = %v", err)
				}
				run(t, client, srv, 0)
				startDHCP(t, client)
				got := client.WaitReady(t.Context())
				// WaitReady polls every 200 ms.
				if took := time.Since(srv.start); !got.IsValid() || took < tt.min || took > tt.max+200*time.Millisecond {
					t.Errorf("%d lost, seed %d: lease after %v, want %v to %v", tt.drop, seed, took, tt.min, tt.max)
				}
			})
		}
	}
}

func TestDHCPDoesNotFlood(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newFakeServer()
		srv.silent = true
		startDHCP(t, newClient(t, srv))
		time.Sleep(10 * time.Minute)
		sent := srv.take()
		if n := len(sent); n < 156 || n > 164 {
			t.Errorf("%d messages in 10 minutes without a server, want about 16 a minute", n)
		}
		for i := range sent[1:] {
			if gap := sent[i+1].at - sent[i].at; gap < 700*time.Millisecond || gap > 9900*time.Millisecond {
				t.Errorf("%v between messages %d and %d", gap, i, i+1)
			}
		}
	})
}

// bound returns a client with a lease of 10 minutes that is a second old.
func bound(t *testing.T) (*fakeServer, *Stack, *events, func()) {
	t.Helper()
	srv := newFakeServer()
	client := newClient(t, srv)
	evs, stop := startDHCP(t, client)
	time.Sleep(time.Second)
	wantChanges(t, evs.take(), LeaseAcquired)
	srv.take()
	return srv, client, evs, stop
}

func TestDHCPRenewsAtT1(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, client, evs, _ := bound(t)
		time.Sleep(298 * time.Second)
		if got := srv.take(); len(got) != 0 {
			t.Fatalf("requests before T1: %+v", got)
		}
		time.Sleep(2 * time.Hour)
		all := evs.take()
		if len(all) != 24 {
			t.Fatalf("%d events in 2 h, want 24 renewals: %v", len(all), changes(all))
		}
		for i, ev := range all {
			if ev.Change != LeaseRenewed || ev.Lease.Addr != addr("10.0.0.50") || ev.Lease.Time != 10*time.Minute {
				t.Fatalf("event %d = %+v, want a renewal", i, ev)
			}
		}
		if gap := all[1].Lease.Start.Sub(all[0].Lease.Start); gap < 300*time.Second || gap > 301*time.Second {
			t.Errorf("renewed after %v, want T1", gap)
		}
		for _, r := range srv.take() {
			if r.typ != dhcpv4.MsgRequest || r.broadcast {
				t.Errorf("message = %+v, want a REQUEST to the server", r)
			}
		}
		if client.Addr() != addr("10.0.0.50") {
			t.Errorf("Addr() = %v after renewals", client.Addr())
		}
	})
}

func TestDHCPRebindsAtT2(t *testing.T) {
	tests := []struct {
		name string
		addr [4]byte
	}{
		{name: "same address", addr: [4]byte{10, 0, 0, 50}},
		{name: "other address", addr: [4]byte{10, 0, 0, 51}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, client, evs, _ := bound(t)
				srv.set(func() { srv.deaf, srv.id, srv.addr = true, [4]byte{10, 0, 0, 2}, tt.addr })
				time.Sleep(523 * time.Second)
				failed := evs.take()
				if len(failed) == 0 || slices.ContainsFunc(failed, func(ev LeaseEvent) bool { return ev.Change != LeaseFailed || !ev.Lease.Addr.IsValid() }) {
					t.Fatalf("events before T2 = %+v, want failures with the lease", failed)
				}
				if client.Addr() != addr("10.0.0.50") {
					t.Fatalf("Addr() = %v before T2, want it kept", client.Addr())
				}
				srv.take()
				time.Sleep(3 * time.Second)
				all := evs.take()
				wantChanges(t, all, LeaseRenewed)
				want := netip.AddrFrom4(tt.addr)
				if l := all[0].Lease; l.Addr != want || l.Server != addr("10.0.0.2") || client.Addr() != want {
					t.Errorf("lease = %+v, Addr() = %v, want %v from 10.0.0.2", l, client.Addr(), want)
				}
				if got := srv.take(); len(got) != 1 || !got[0].broadcast || got[0].typ != dhcpv4.MsgRequest {
					t.Errorf("messages at T2 = %+v, want one broadcast REQUEST", got)
				}
			})
		})
	}
}

func TestDHCPExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, client, evs, _ := bound(t)
		srv.set(func() { srv.silent = true })
		time.Sleep(598 * time.Second)
		if client.Addr() != addr("10.0.0.50") {
			t.Fatalf("Addr() = %v before the end", client.Addr())
		}
		n := len(srv.take())
		if n < 3 || n > 8 {
			t.Errorf("%d requests between T1 and the end, want a few", n)
		}
		evs.take()
		time.Sleep(2 * time.Second)
		all := evs.take()
		wantChanges(t, all, LeaseLost)
		if !errors.Is(all[0].Err, ErrLeaseExpired) || all[0].Lease.Addr != addr("10.0.0.50") {
			t.Errorf("event = %+v, want the expired lease", all[0])
		}
		if client.Addr().IsValid() {
			t.Errorf("Addr() = %v after the end, want none", client.Addr())
		}
		srv.set(func() { srv.silent, srv.addr = false, [4]byte{10, 0, 0, 60} })
		time.Sleep(10 * time.Second)
		all = evs.take()
		if last := all[len(all)-1]; last.Change != LeaseAcquired || client.Addr() != addr("10.0.0.60") {
			t.Errorf("last event = %+v, Addr() = %v, want a new lease", last, client.Addr())
		}
	})
}

func TestDHCPRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, client, evs, _ := bound(t)
		srv.set(func() { srv.nak = true })
		time.Sleep(300 * time.Second)
		all := evs.take()
		if len(all) < 1 || all[0].Change != LeaseLost || !errors.Is(all[0].Err, ErrLeaseRefused) {
			t.Fatalf("events = %+v, want the lease refused", all)
		}
		if client.Addr().IsValid() {
			t.Fatalf("Addr() = %v after a NAK, want none", client.Addr())
		}
		// A server that refuses everything is asked once per DHCPRetry.
		srv.take()
		time.Sleep(time.Minute)
		if n := len(srv.take()); n > 10 {
			t.Errorf("%d messages in a minute to a server that refuses", n)
		}
		evs.take()
		srv.set(func() { srv.nak, srv.addr = false, [4]byte{10, 0, 0, 60} })
		time.Sleep(16 * time.Second)
		all = evs.take()
		if last := all[len(all)-1]; last.Change != LeaseAcquired || client.Addr() != addr("10.0.0.60") {
			t.Errorf("last event = %+v, Addr() = %v, want a new lease", last, client.Addr())
		}
	})
}

func TestDHCPAfterLinkLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, client, _, stop := bound(t)
		time.Sleep(200 * time.Second)
		stop()
		if err := client.Netstack().StackAsync().DHCPv4Results(&xnet.DHCPResults{}); err == nil {
			t.Error("lneto still has a lease after DHCP stopped")
		}
		if client.Addr() != addr("10.0.0.50") {
			t.Fatalf("Addr() = %v after DHCP stopped, want it kept", client.Addr())
		}
		srv.take()
		time.Sleep(time.Hour)
		if got := srv.take(); len(got) != 0 {
			t.Fatalf("messages after DHCP stopped: %+v", got)
		}
		srv.set(func() { srv.addr = [4]byte{10, 0, 0, 70} })
		evs, _ := startDHCP(t, client)
		time.Sleep(time.Second)
		wantChanges(t, evs.take(), LeaseAcquired)
		if client.Addr() != addr("10.0.0.70") {
			t.Errorf("Addr() = %v, want the new lease", client.Addr())
		}
	})
}

func TestDHCPLeaseTimes(t *testing.T) {
	tests := []struct {
		name string
		secs uint32
		want time.Duration
	}{
		{name: "infinite", secs: 0xffffffff, want: 0},
		{name: "longest", secs: 0xfffffffe, want: 0xfffffffe * time.Second},
		{name: "above 31 bits", secs: 0x80000001, want: 0x80000001 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := newFakeServer()
				srv.secs = tt.secs
				client := newClient(t, srv)
				evs, _ := startDHCP(t, client)
				time.Sleep(2 * time.Hour)
				all := evs.take()
				wantChanges(t, all, LeaseAcquired)
				if all[0].Lease.Time != tt.want {
					t.Errorf("lease time = %v, want %v", all[0].Lease.Time, tt.want)
				}
				if got := srv.take(); len(got) != 2 {
					t.Errorf("messages = %+v, want one DISCOVER and one REQUEST", got)
				}
			})
		})
	}
}

// TestDHCPUnusableLease covers servers that break RFC 2131: the lease neither
// starts nor replaces a good one.
func TestDHCPUnusableLease(t *testing.T) {
	tests := []struct {
		name string
		spec func(*fakeServer)
	}{
		{name: "lease time 0", spec: func(f *fakeServer) { f.secs = 0 }},
		{name: "ACK without a lease time", spec: func(f *fakeServer) { f.noTime = true }},
		{name: "broadcast address", spec: func(f *fakeServer) { f.addr = [4]byte{10, 0, 0, 255} }},
		{name: "network address", spec: func(f *fakeServer) { f.addr = [4]byte{10, 0, 0, 0} }},
		{name: "broadcast address of a /30", spec: func(f *fakeServer) { f.addr, f.mask = [4]byte{10, 0, 0, 7}, 0xfc }},
	}
	for _, tt := range tests {
		t.Run("new/"+tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := newFakeServer()
				tt.spec(srv)
				client := newClient(t, srv)
				evs, _ := startDHCP(t, client)
				time.Sleep(time.Minute - time.Second)
				all := evs.take()
				wantChanges(t, all, LeaseFailed, LeaseFailed, LeaseFailed, LeaseFailed)
				if !errors.Is(all[0].Err, ErrLeaseUnusable) || client.Addr().IsValid() {
					t.Errorf("error = %v, Addr() = %v, want %v and none", all[0].Err, client.Addr(), ErrLeaseUnusable)
				}
			})
		})
		t.Run("renewal/"+tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, client, evs, _ := bound(t)
				srv.set(func() { tt.spec(srv) })
				time.Sleep(598 * time.Second)
				all := evs.take()
				if len(all) < 3 || slices.ContainsFunc(all, func(ev LeaseEvent) bool { return ev.Change != LeaseFailed }) {
					t.Fatalf("changes = %v, want failures", changes(all))
				}
				if !errors.Is(all[0].Err, ErrLeaseUnusable) || client.Addr() != addr("10.0.0.50") {
					t.Errorf("error = %v, Addr() = %v, want %v and the old lease", all[0].Err, client.Addr(), ErrLeaseUnusable)
				}
				time.Sleep(1500 * time.Millisecond)
				if all = evs.take(); len(all) == 0 || all[0].Change != LeaseLost || !errors.Is(all[0].Err, ErrLeaseExpired) {
					t.Errorf("events at the end of the old lease = %+v, want it to expire", all)
				}
			})
		})
	}
}

// TestDHCPPrefixesWithoutNetworkAddress checks that the first and the last
// address of a /31 and the one of a /32 are good.
func TestDHCPPrefixesWithoutNetworkAddress(t *testing.T) {
	for _, tt := range []struct {
		addr [4]byte
		mask byte
	}{
		{addr: [4]byte{10, 0, 0, 2}, mask: 0xfe},
		{addr: [4]byte{10, 0, 0, 255}, mask: 0xfe},
		{addr: [4]byte{10, 0, 0, 255}, mask: 0xff},
	} {
		synctest.Test(t, func(t *testing.T) {
			srv := newFakeServer()
			srv.addr, srv.mask = tt.addr, tt.mask
			evs, _ := startDHCP(t, newClient(t, srv))
			time.Sleep(time.Second)
			all := evs.take()
			wantChanges(t, all, LeaseAcquired)
			if l := all[0].Lease; l.Addr != netip.AddrFrom4(tt.addr) || l.Gateway != addr("10.0.0.1") {
				t.Errorf("lease = %+v, want %v by 10.0.0.1", l, tt.addr)
			}
		})
	}
}

func TestDHCPIgnoresUnusableRouters(t *testing.T) {
	for _, router := range [][4]byte{
		{}, {255, 255, 255, 255}, {127, 0, 0, 1}, {224, 0, 0, 1}, {10, 0, 0, 0}, {10, 0, 0, 255}, {10, 0, 0, 50},
	} {
		synctest.Test(t, func(t *testing.T) {
			srv := newFakeServer()
			srv.router = router
			srv.hosts[router] = serverMAC
			evs, _ := startDHCP(t, newClient(t, srv))
			time.Sleep(4 * time.Minute)
			all := evs.take()
			wantChanges(t, all, LeaseAcquired)
			if gw := all[0].Lease.Gateway; gw.IsValid() || evs.gateway != ethernet.BroadcastAddr() || srv.arpCount() != 0 {
				t.Errorf("router %v: gateway %v at %x after %d lookups, want none", router, gw, evs.gateway, srv.arpCount())
			}
		})
	}
}

// TestDHCPShortTimes checks that times which are too short do not fill the log
// of a caller that writes a line for each event.
func TestDHCPShortTimes(t *testing.T) {
	tests := []struct {
		name           string
		secs, t1, t2   uint32
		acquired, lost int // in 10 minutes
		renewed        int
	}{
		{name: "lease of 1 s", secs: 1, acquired: 40, lost: 40},
		{name: "lease of 2 s", secs: 2, acquired: 40, lost: 40},
		{name: "lease of 30 s", secs: 30, acquired: 20, lost: 19},
		{name: "lease of 60 s", secs: 60, acquired: 1, renewed: 19},
		{name: "T1 of 1 s", secs: 3600, t1: 1, t2: 3000, acquired: 1, renewed: 19},
		{name: "T1 and T2 of 1 s", secs: 3600, t1: 1, t2: 1, acquired: 1},
		{name: "T1, T2 and lease equal", secs: 60, t1: 60, t2: 60, acquired: 1, renewed: 19},
		{name: "T2 equal to the lease", secs: 600, t1: 100, t2: 600, acquired: 1, renewed: 1},
		{name: "usable", secs: 600, t1: 100, t2: 200, acquired: 1, renewed: 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := newFakeServer()
				srv.secs, srv.t1, srv.t2 = tt.secs, tt.t1, tt.t2
				evs, _ := startDHCP(t, newClient(t, srv))
				time.Sleep(10*time.Minute - time.Second)
				n := map[LeaseChange]int{}
				for _, ev := range evs.take() {
					n[ev.Change]++
				}
				if n[LeaseAcquired] != tt.acquired || n[LeaseRenewed] != tt.renewed || n[LeaseLost] != tt.lost || n[LeaseFailed] != 0 {
					t.Errorf("changes = %v, want %d acquired, %d renewed, %d lost", n, tt.acquired, tt.renewed, tt.lost)
				}
			})
		})
	}
}

// TestDHCPCountsFromTheRequest checks that a slow answer does not make a lease
// longer than the server thinks it is.
func TestDHCPCountsFromTheRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newFakeServer()
		srv.delay = 3 * time.Second
		evs, _ := startDHCP(t, newClient(t, srv))
		time.Sleep(320 * time.Second)
		all := evs.take()
		wantChanges(t, all, LeaseAcquired, LeaseRenewed)
		sent := srv.take()
		for i, want := range []time.Duration{sent[0].at, sent[len(sent)-1].at} {
			if got := all[i].Lease.Start.Sub(srv.start); got > want || got < want-100*time.Millisecond {
				t.Errorf("lease %d starts at %v, asked for at %v", i, got, want)
			}
		}
	})
}

// TestDHCPEndsInTime has the last request of a lease under way at its end.
func TestDHCPEndsInTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newFakeServer()
		srv.secs = 60
		client := newClient(t, srv)
		evs, _ := startDHCP(t, client)
		time.Sleep(time.Second)
		srv.set(func() { srv.silent = true })
		evs.take()
		time.Sleep(58 * time.Second)
		if client.Addr() != addr("10.0.0.50") {
			t.Fatalf("Addr() = %v before the end", client.Addr())
		}
		time.Sleep(1200 * time.Millisecond)
		all := evs.take()
		if last := all[len(all)-1]; last.Change != LeaseLost || client.Addr().IsValid() {
			t.Errorf("last event = %+v, Addr() = %v, want the lease lost after 60 s", last, client.Addr())
		}
	})
}

// TestDHCPEndsDuringTheGatewayLookup has a lease that is shorter than the wait
// for a gateway that does not answer.
func TestDHCPEndsDuringTheGatewayLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newFakeServer()
		srv.secs, srv.hosts = 1, nil
		client := newClient(t, srv)
		evs, _ := startDHCP(t, client)
		time.Sleep(1100 * time.Millisecond)
		wantChanges(t, evs.take(), LeaseAcquired, LeaseLost)
		if client.Addr().IsValid() {
			t.Errorf("Addr() = %v after the end, want none", client.Addr())
		}
	})
}

// TestDHCPLateRefusal has a NAK arrive after the wait for it.
func TestDHCPLateRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, client, evs, _ := bound(t)
		srv.set(func() { srv.nak, srv.delay = true, 20*time.Second })
		time.Sleep(320 * time.Second)
		wantChanges(t, evs.take(), LeaseFailed)
		time.Sleep(100 * time.Second)
		all := evs.take()
		if len(all) == 0 || all[0].Change != LeaseLost || !errors.Is(all[0].Err, ErrLeaseRefused) || client.Addr().IsValid() {
			t.Errorf("events = %+v, Addr() = %v, want the lease refused", all, client.Addr())
		}
	})
}

func TestDHCPFollowsTheGateway(t *testing.T) {
	newMAC := [6]byte{0x02, 0, 0, 0, 0, 10}
	first, second := [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}
	tests := []struct {
		name   string
		router [4]byte
		hosts  map[[4]byte][6]byte
		want   [6]byte
	}{
		{name: "same", router: first, hosts: map[[4]byte][6]byte{first: serverMAC}, want: serverMAC},
		{name: "other hardware address", router: first, hosts: map[[4]byte][6]byte{first: newMAC}, want: newMAC},
		{name: "no answer", router: first, want: serverMAC},
		{name: "other address", router: second, hosts: map[[4]byte][6]byte{first: serverMAC, second: newMAC}, want: newMAC},
		{name: "other address without an answer", router: second, hosts: map[[4]byte][6]byte{first: serverMAC}, want: ethernet.BroadcastAddr()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, client, evs, _ := bound(t)
				as := client.Netstack().StackAsync()
				// As a dial to the gateway does, this leaves its answer behind.
				if err := as.StartResolveHardwareAddress6(addr("10.0.0.1")); err != nil {
					t.Fatalf("StartResolveHardwareAddress6() error = %v", err)
				}
				time.Sleep(time.Second)
				srv.set(func() { srv.router, srv.hosts = tt.router, tt.hosts })
				time.Sleep(304 * time.Second)
				all := evs.take()
				wantChanges(t, all, LeaseRenewed)
				if took := evs.at.Sub(all[0].Lease.Start); took > 200*time.Millisecond {
					t.Errorf("renewal reported after %v, want no wait for the gateway", took)
				}
				if gw := as.GatewayHardwareAddr(); gw != tt.want {
					t.Errorf("gateway hardware address = %x, want %x", gw, tt.want)
				}
			})
		})
	}
}

// TestDHCPGatewayLookupsAtOnce has another lookup of the gateway finish first,
// which drops the answer for ours.
func TestDHCPGatewayLookupsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newFakeServer()
		srv.hosts = nil
		client := newClient(t, srv)
		startDHCP(t, client)
		time.Sleep(200 * time.Millisecond)
		_ = client.Netstack().StackAsync().DiscardResolveHardwareAddress6(addr("10.0.0.1"))
		srv.set(func() { srv.hosts = map[[4]byte][6]byte{{10, 0, 0, 1}: serverMAC} })
		time.Sleep(time.Second)
		if gw := client.Netstack().StackAsync().GatewayHardwareAddr(); gw != serverMAC {
			t.Errorf("gateway hardware address = %x, want %x", gw, serverMAC)
		}
	})
}

// TestDHCPCancelledAtTheGateway ends DHCP while it waits for a gateway that does
// not answer, before the caller knows of the lease.
func TestDHCPCancelledAtTheGateway(t *testing.T) {
	for _, before := range []netip.Prefix{{}, static} {
		synctest.Test(t, func(t *testing.T) {
			srv := newFakeServer()
			srv.hosts = nil
			client := newClient(t, srv)
			if err := client.SetAddr(before); err != nil {
				t.Fatalf("SetAddr() error = %v", err)
			}
			evs, stop := startDHCP(t, client)
			time.Sleep(500 * time.Millisecond)
			if client.Addr() != addr("10.0.0.50") {
				t.Fatalf("Addr() = %v while the gateway is looked up", client.Addr())
			}
			start := time.Now()
			stop()
			if took := time.Since(start); took > 10*time.Millisecond {
				t.Errorf("DHCP returned %v after the cancel", took)
			}
			wantChanges(t, evs.take())
			if client.Addr() != before.Addr() {
				t.Errorf("Addr() = %v, want %v as before", client.Addr(), before.Addr())
			}
		})
	}
}

// TestDHCPForgetsTheDNSServer renews with a lease that names no DNS server.
func TestDHCPForgetsTheDNSServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, client, _, _ := bound(t)
		lookup := func() [][4]byte {
			_, _ = client.Netstack().StackAsync().StackBlocking(client.cfg.Backoff).DoLookupIP(make([]netip.Addr, 1), dns.MustNewName("example.com"), time.Second)
			srv.mu.Lock()
			defer srv.mu.Unlock()
			got := srv.lookups
			srv.lookups = nil
			return got
		}
		named := [4]byte{10, 0, 0, 53}
		srv.set(func() { srv.hosts[named] = [6]byte{2, 0, 0, 0, 0, 53} })
		if got := lookup(); !slices.Contains(got, named) {
			t.Fatalf("lookups went to %v, want %v", got, named)
		}
		srv.set(func() { srv.bare = true })
		time.Sleep(5 * time.Minute)
		if got := lookup(); slices.Contains(got, named) {
			t.Errorf("lookups went to %v, the server of the earlier lease", got)
		}
	})
}

// TestIngressRewritesOnlyWhileRequesting checks that replies to other addresses
// are taken only while a new lease is requested.
func TestIngressRewritesOnlyWhileRequesting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newFakeServer()
		srv.silent = true
		client := newClient(t, srv)
		rewrites := func() bool {
			other := [4]byte{10, 0, 0, 77}
			frame := udpFrame(make([]byte, 342), [4]byte{10, 0, 0, 1}, other)
			_ = frames{client.Netstack(), client}.IngressPackets([][]byte{frame}, 0)
			return [4]byte(frame[30:34]) != other
		}
		if rewrites() {
			t.Error("rewritten before DHCP")
		}
		startDHCP(t, client)
		time.Sleep(5 * time.Second)
		if !rewrites() {
			t.Error("not rewritten while a lease is requested")
		}
		time.Sleep(8 * time.Second)
		if rewrites() {
			t.Error("rewritten between two attempts")
		}
		srv.set(func() { srv.silent = false })
		time.Sleep(10 * time.Second)
		if !client.Addr().IsValid() || rewrites() {
			t.Error("rewritten with a lease")
		}
		srv.set(func() { srv.silent = true })
		time.Sleep(295 * time.Second)
		if rewrites() {
			t.Error("rewritten during a renewal")
		}
	})
}

func TestDHCPFindsTheGatewayLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newFakeServer()
		srv.hosts = nil
		client := newClient(t, srv)
		startDHCP(t, client)
		time.Sleep(time.Minute)
		srv.set(func() { srv.hosts = map[[4]byte][6]byte{{10, 0, 0, 1}: serverMAC} })
		time.Sleep(time.Minute)
		if gw := client.Netstack().StackAsync().GatewayHardwareAddr(); gw != serverMAC {
			t.Errorf("gateway hardware address = %x, want %x", gw, serverMAC)
		}
		if n := srv.arpCount(); n != 1 {
			t.Errorf("%d ARP replies, want one", n)
		}
	})
}

func TestLeaseNextRequest(t *testing.T) {
	l := Lease{Time: 600 * time.Second, renew: 300 * time.Second, rebind: 525 * time.Second}
	tests := []struct {
		name        string
		lease       Lease
		asked, want time.Duration
	}{
		{name: "T1", lease: l, want: 300 * time.Second},
		{name: "half of the time to T2", lease: l, asked: 300 * time.Second, want: 412500 * time.Millisecond},
		{name: "at least a minute", lease: l, asked: 420 * time.Second, want: 480 * time.Second},
		{name: "not after T2", lease: l, asked: 480 * time.Second, want: 525 * time.Second},
		{name: "after T2", lease: l, asked: 525 * time.Second, want: 585 * time.Second},
		{name: "not after the end", lease: l, asked: 585 * time.Second, want: 600 * time.Second},
		{name: "no end", lease: Lease{}, want: noEnd},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.lease.nextRequest(tt.asked); got != tt.want {
				t.Errorf("nextRequest(%v) = %v, want %v", tt.asked, got, tt.want)
			}
		})
	}
}

func TestSetAddr(t *testing.T) {
	s, err := New(Config{MAC: macA})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	for _, p := range []netip.Prefix{netip.MustParsePrefix("fe80::1/64"), netip.PrefixFrom(addr("10.0.0.1"), 33)} {
		if err := s.SetAddr(p); !errors.Is(err, lneto.ErrInvalidAddr) {
			t.Errorf("SetAddr(%v) error = %v, want %v", p, err, lneto.ErrInvalidAddr)
		}
	}
	if err := s.SetAddr(static); err != nil || s.Addr() != static.Addr() {
		t.Errorf("SetAddr() error = %v, Addr() = %v, want %v", err, s.Addr(), static.Addr())
	}
	if err := s.SetAddr(netip.Prefix{}); err != nil || s.Addr().IsValid() {
		t.Errorf("SetAddr(zero) error = %v, Addr() = %v, want none", err, s.Addr())
	}
}

func TestBroadcastReply(t *testing.T) {
	payload := func(n int) []byte {
		b := make([]byte, 42+n)
		for i := 42; i < len(b); i++ {
			b[i] = byte(i * 37)
		}
		return b
	}
	any4 := [4]byte{255, 255, 255, 255}
	for _, dst := range [][4]byte{{10, 0, 0, 50}, {255, 255, 0, 1}, {192, 168, 255, 254}, any4} {
		got := udpFrame(payload(300), [4]byte{10, 0, 0, 1}, dst)
		broadcastReply(got)
		if [4]byte(got[30:34]) != any4 || internetSum(got[14:34]) != 0 || udpSum(got) != 0 {
			t.Errorf("reply to %v: destination %v, header sum %x, UDP sum %x", dst, got[30:34], internetSum(got[14:34]), udpSum(got))
		}
	}

	frame := udpFrame(payload(300), [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 50})
	for _, tt := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{name: "other port", change: func(b []byte) []byte { b[37] = 69; return b }},
		{name: "TCP", change: func(b []byte) []byte { b[23] = 6; return b }},
		{name: "ARP", change: func(b []byte) []byte { b[13] = 6; return b }},
		{name: "IPv6", change: func(b []byte) []byte { b[14] = 0x65; return b }},
		{name: "fragment", change: func(b []byte) []byte { b[21] = 1; return b }},
		{name: "options past the end", change: func(b []byte) []byte { b[14] = 0x4f; return b[:60] }},
		{name: "short", change: func(b []byte) []byte { return b[:41] }},
		{name: "empty", change: func([]byte) []byte { return nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.change(slices.Clone(frame))
			want := slices.Clone(got)
			broadcastReply(got)
			if !bytes.Equal(got, want) {
				t.Errorf("frame changed to %x, want %x", got, want)
			}
		})
	}

	noSum := slices.Clone(frame)
	noSum[40], noSum[41] = 0, 0
	broadcastReply(noSum)
	if noSum[40] != 0 || noSum[41] != 0 {
		t.Errorf("a datagram without a checksum got %x", noSum[40:42])
	}
}

// TestDHCPWithLnetoServer runs the client against lneto's own server, and checks
// that a listener opened on the static address serves the leased one.
func TestDHCPWithLnetoServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, err := New(Config{MAC: macA, StaticAddr: addr("10.0.0.1"), AcceptBroadcast: true})
		if err != nil {
			t.Fatalf("New(server) error = %v", err)
		}
		var sv dhcpv4.Server
		err = sv.Configure(dhcpv4.ServerConfig{
			ServerAddr:   [4]byte{10, 0, 0, 1},
			Gateway:      [4]byte{10, 0, 0, 1},
			Subnet:       ipv4.PrefixFrom([4]byte{10, 0, 0, 1}, 24),
			LeaseSeconds: 120,
		})
		if err != nil {
			t.Fatalf("Configure(DHCP server) error = %v", err)
		}
		if err := server.Netstack().StackAsync().RegisterUDP4(&sv, [4]byte{}, dhcpv4.DefaultClientPort); err != nil {
			t.Fatalf("RegisterUDP4() error = %v", err)
		}
		client, err := New(Config{MAC: macB})
		if err != nil {
			t.Fatalf("New(client) error = %v", err)
		}
		if err := client.SetAddr(static); err != nil {
			t.Fatalf("SetAddr() error = %v", err)
		}
		devServer, devClient := newPipe(macA, macB)
		run(t, client, devClient, 0)
		run(t, server, devServer, 10*time.Second)

		l, err := client.Socket(t.Context(), "tcp", syscall.AF_INET, syscall.SOCK_STREAM, &net.TCPAddr{Port: 7}, nil)
		if err != nil {
			t.Fatalf("listen error = %v", err)
		}
		listener := l.(net.Listener)
		defer listener.Close()

		evs, _ := startDHCP(t, client)
		time.Sleep(5 * time.Minute)
		all := evs.take()
		if last := all[len(all)-1]; last.Change != LeaseRenewed || last.Lease.Addr != addr("10.0.0.2") {
			t.Fatalf("last event = %+v, want a renewal of 10.0.0.2", last)
		}

		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			_, _ = conn.Write(buf[:n])
		}()
		server.Netstack().StackAsync().SetGatewayHardwareAddr(macB)
		c, err := server.Socket(t.Context(), "tcp", syscall.AF_INET, syscall.SOCK_STREAM, nil, &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 7})
		if err != nil {
			t.Fatalf("dial the leased address: %v", err)
		}
		conn := c.(net.Conn)
		defer conn.Close()
		checkEcho(t, conn)
	})
}
