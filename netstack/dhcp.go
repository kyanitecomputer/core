// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/ethernet"
	"github.com/soypat/lneto/x/xnet"
)

const (
	// minExtendRetry is the shortest pause between two requests to extend a
	// lease, RFC 2131 section 4.4.5.
	minExtendRetry = time.Minute

	// minRenew is the shortest time from one renewal to the next.
	minRenew = 30 * time.Second

	// A gateway is asked for every gatewayAsk during gatewayWait, and if it
	// does not answer again after gatewayRetry.
	gatewayWait  = 2 * time.Second
	gatewayAsk   = 500 * time.Millisecond
	gatewayPoll  = 5 * time.Millisecond
	gatewayRetry = 30 * time.Second

	// noEnd is the time of a lease that does not end.
	noEnd = time.Duration(math.MaxInt64 / 2)
)

// Reasons for a [LeaseLost].
var (
	ErrLeaseExpired = errors.New("netstack: DHCP lease expired")
	ErrLeaseRefused = errors.New("netstack: DHCP server refused the lease")
)

// ErrLeaseUnusable is the reason for a [LeaseFailed] if the server gave a lease
// without a time, or with the network or the broadcast address of its subnet.
var ErrLeaseUnusable = errors.New("netstack: unusable DHCP lease")

// Lease is the address configuration a DHCP server assigned.
type Lease struct {
	Addr       netip.Addr
	SubnetBits int
	// Gateway is invalid and DNS is empty if the server named none that a host
	// can use.
	Gateway netip.Addr
	DNS     []netip.Addr

	// Server is who gave the lease or last extended it.
	Server netip.Addr
	// Start is when the lease was asked for, and Time how long it lasts from
	// then on, zero if it does not end.
	Start time.Time
	Time  time.Duration

	// renew and rebind are T1 and T2.
	renew, rebind time.Duration
}

func (l *Lease) end() time.Time {
	if l.Time == 0 {
		return l.Start.Add(noEnd)
	}
	return l.Start.Add(l.Time)
}

// LeaseChange says what a [LeaseEvent] is about.
type LeaseChange uint8

// Changes that [Stack.DHCP] reports.
const (
	// LeaseAcquired means that the stack has a new lease and its address.
	LeaseAcquired LeaseChange = iota
	// LeaseRenewed means that the lease was extended. Any of its parameters
	// may differ from before, the address included.
	LeaseRenewed
	// LeaseFailed means that an attempt to get or to extend a lease failed.
	// DHCP goes on, and a lease that has not ended stays.
	LeaseFailed
	// LeaseLost means that the lease ended or was refused, and that the stack
	// has no address any more. DHCP asks for a new one.
	LeaseLost
)

// LeaseEvent is a change of the lease.
type LeaseEvent struct {
	Change LeaseChange
	// Lease is the current lease, the lost one for [LeaseLost], and zero for
	// a [LeaseFailed] without one.
	Lease Lease
	// Err is the reason for [LeaseFailed] and [LeaseLost].
	Err error
}

// DHCP gets a lease and keeps it until ctx ends, whose error it returns. It
// renews the lease at T1, asks any server at T2, and starts over when the lease
// ends or is refused. notify is called for each change, from the goroutine of
// the caller.
//
// T1 and T2 are those of the server if 0 < T1 < T2 < lease time, and 1/2 and 7/8
// of the lease time otherwise. Whatever the server says, renewals are at least
// 30 s apart, so a lease of up to 30 s ends without one, and requests for a new
// lease start at least DHCPRetry apart.
//
// The stack keeps the address it has until there is a lease, so a static one
// set with [Stack.SetAddr] serves meanwhile, and notify may set it. The address
// also stays when ctx ends, but a lease that notify was not told of is undone.
// [Stack.Run] must be serving a device.
func (s *Stack) DHCP(ctx context.Context, notify func(LeaseEvent)) error {
	defer s.ns.StackAsync().DHCPv4Abort()
	for ctx.Err() == nil {
		start := time.Now()
		lease, resolved, err := s.acquireLease(ctx)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			notify(LeaseEvent{Change: LeaseFailed, Err: err})
			pause(ctx, s.cfg.DHCPRetry-time.Since(start))
			continue
		}
		notify(LeaseEvent{Change: LeaseAcquired, Lease: lease})
		lease, err = s.keepLease(ctx, lease, resolved, notify)
		if ctx.Err() != nil {
			break
		}
		if clearErr := s.SetAddr(netip.Prefix{}); clearErr != nil {
			err = errors.Join(err, clearErr)
		}
		notify(LeaseEvent{Change: LeaseLost, Lease: lease, Err: err})
		pause(ctx, s.cfg.DHCPRetry-time.Since(start))
	}
	return ctx.Err()
}

// acquireLease gets a lease, gives it to the stack, and reports whether the
// gateway is resolved. If ctx ends meanwhile, the stack has the address from
// before again.
func (s *Stack) acquireLease(ctx context.Context) (lease Lease, resolved bool, err error) {
	lease, err = s.requestLease(ctx)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return Lease{}, false, err
	}
	before := s.prefix
	if err := s.applyLease(lease); err != nil {
		return Lease{}, false, err
	}
	// Now and not after notify: a lookup of the gateway by the caller at the
	// same time would fail, as the first of two to finish drops the answer.
	resolved = s.resolveGateway(ctx, lease)
	if err := ctx.Err(); err != nil {
		return Lease{}, false, errors.Join(err, s.SetAddr(before))
	}
	return lease, resolved, nil
}

// keepLease extends the lease until it is lost or ctx ends, and returns it as
// it was then with the reason. It looks for the gateway if that is not resolved.
func (s *Stack) keepLease(ctx context.Context, lease Lease, resolved bool, notify func(LeaseEvent)) (Lease, error) {
	var asked time.Duration
	for {
		due := lease.nextRequest(asked)
		wait := time.Until(lease.Start.Add(due))
		if !resolved && wait > gatewayRetry+gatewayWait {
			if !pause(ctx, gatewayRetry) {
				return lease, ctx.Err()
			}
			resolved = s.resolveGateway(ctx, lease)
			continue
		}
		if !pause(ctx, wait) {
			return lease, ctx.Err()
		}
		asked = max(time.Since(lease.Start), due)
		if asked >= lease.Time {
			return lease, ErrLeaseExpired
		}
		next, err := s.extendLease(ctx, asked >= lease.rebind, min(s.cfg.DHCPWait, lease.Time-asked))
		switch {
		case ctx.Err() != nil:
			return lease, ctx.Err()
		case errors.Is(err, ErrLeaseRefused):
			return lease, err
		case err == nil:
			err = s.applyLease(next)
		}
		if err != nil {
			notify(LeaseEvent{Change: LeaseFailed, Lease: lease, Err: err})
			continue
		}
		lease, asked = next, 0
		notify(LeaseEvent{Change: LeaseRenewed, Lease: lease})
		// The same address may be another router by now.
		resolved = s.resolveGateway(ctx, lease)
	}
}

// nextRequest returns when to ask for more time, counted from the start of the
// lease: at T1, and after a request at asked that failed, at half of the time
// left to T2 or then to the end.
func (l *Lease) nextRequest(asked time.Duration) time.Duration {
	if l.Time == 0 {
		return noEnd
	}
	if asked == 0 {
		return l.renew
	}
	end := l.rebind
	if asked >= end {
		end = l.Time
	}
	return asked + min(max((end-asked)/2, minExtendRetry), end-asked)
}

// applyLease gives the stack the address, the subnet and the DNS server of the
// lease.
func (s *Stack) applyLease(l Lease) error {
	if l.Gateway != s.gateway {
		s.setGateway(l.Gateway, ethernet.BroadcastAddr())
	}
	return s.assimilate(netip.PrefixFrom(l.Addr, l.SubnetBits), l.DNS)
}

// SetAddr gives the stack an address without a lease and without a gateway. The
// zero prefix takes the address away. While [Stack.DHCP] runs, only its notify may
// call SetAddr.
func (s *Stack) SetAddr(prefix netip.Prefix) error {
	if prefix != (netip.Prefix{}) && (!prefix.IsValid() || !prefix.Addr().Is4()) {
		return fmt.Errorf("netstack: %w: %s is not an IPv4 prefix", lneto.ErrInvalidAddr, prefix)
	}
	s.setGateway(netip.Addr{}, ethernet.BroadcastAddr())
	return s.assimilate(prefix, nil)
}

func (s *Stack) setGateway(addr netip.Addr, mac [6]byte) {
	s.gateway = addr
	s.hosts.setGateway(addr, mac)
	s.ns.StackAsync().SetGatewayHardwareAddr(mac)
}

// resolveGateway asks for the hardware address of the gateway, and keeps the one
// it had if there is no answer. Until one is known, packets for other networks go
// to the broadcast address, which most routers do not forward. It reports whether
// nothing is left to do.
func (s *Stack) resolveGateway(ctx context.Context, l Lease) bool {
	if !l.Gateway.IsValid() {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, min(gatewayWait, time.Until(l.end())))
	defer cancel()
	as := s.ns.StackAsync()
	// An answer to an earlier lookup, such as that of a dial, may be outdated.
	if _, err := as.ResultResolveHardwareAddress6(l.Gateway); err == nil {
		_ = as.DiscardResolveHardwareAddress6(l.Gateway)
	}
	defer func() { _ = as.DiscardResolveHardwareAddress6(l.Gateway) }()
	var asked time.Time
	for {
		// Asking again also helps if another lookup dropped the answer.
		if time.Since(asked) >= gatewayAsk {
			if err := as.StartResolveHardwareAddress6(l.Gateway); err != nil {
				return false
			}
			asked = time.Now()
		}
		if !pause(ctx, gatewayPoll) {
			return false
		}
		if mac, err := as.ResultResolveHardwareAddress6(l.Gateway); err == nil {
			s.setGateway(l.Gateway, mac)
			return true
		}
	}
}

// The functions from here on are all there is to lneto's DHCP API, which is
// about to change (soypat/lneto#421).

func (s *Stack) blocking() xnet.StackBlocking {
	return s.ns.StackAsync().StackBlocking(s.cfg.Backoff)
}

// requestLease asks for a new lease for up to DHCPWait.
func (s *Stack) requestLease(ctx context.Context) (Lease, error) {
	s.requesting.Store(true)
	defer s.requesting.Store(false)
	start := time.Now()
	var res xnet.DHCPResults
	if err := s.blocking().DoDHCPv4(ctx, &res, xnet.DHCPv4Config{}, s.cfg.DHCPWait); err != nil {
		return Lease{}, leaseError(err)
	}
	return newLease(&res, start)
}

// extendLease asks for more time for up to wait: the server that gave the
// lease, or any with rebind.
func (s *Stack) extendLease(ctx context.Context, rebind bool, wait time.Duration) (Lease, error) {
	extend := s.blocking().DoDHCPv4Renew
	if rebind {
		extend = s.blocking().DoDHCPv4Rebind
	}
	start := time.Now()
	var res xnet.DHCPResults
	if err := extend(ctx, &res, wait); err != nil {
		return Lease{}, leaseError(err)
	}
	return newLease(&res, start)
}

// leaseError marks the errors that end a lease. A refusal that arrives after
// the wait shows as ErrBadState at the next request.
func leaseError(err error) error {
	if errors.Is(err, dhcpv4.ErrNAK) || errors.Is(err, lneto.ErrBadState) {
		return fmt.Errorf("%w: %w", ErrLeaseRefused, err)
	}
	return fmt.Errorf("netstack: DHCP: %w", err)
}

func newLease(res *xnet.DHCPResults, start time.Time) (Lease, error) {
	l := Lease{
		Addr:       netip.AddrFrom4(res.AssignedAddr4),
		SubnetBits: res.Subnet.Bits(),
		DNS:        res.DNSServers,
		Server:     res.ServerAddr,
		Start:      start,
		renew:      time.Duration(res.TRenewal) * time.Second,
		rebind:     time.Duration(res.TRebind) * time.Second,
	}
	if !res.Subnet.IsValid() {
		// Without a mask the class of the address decides, as in other clients.
		l.SubnetBits, _ = net.IP(res.AssignedAddr4[:]).DefaultMask().Size()
	}
	if !isHost(l.Addr, l.SubnetBits) {
		return Lease{}, fmt.Errorf("%w: address %s/%d", ErrLeaseUnusable, l.Addr, l.SubnetBits)
	}
	if res.Router != l.Addr && isHost(res.Router, 32) && (!l.subnet().Contains(res.Router) || isHost(res.Router, l.SubnetBits)) {
		l.Gateway = res.Router
	}
	switch res.TLease {
	case 0:
		return Lease{}, fmt.Errorf("%w: no lease time", ErrLeaseUnusable)
	case math.MaxUint32:
		return l, nil
	}
	l.Time = time.Duration(res.TLease) * time.Second
	if l.renew <= 0 || l.renew >= l.rebind || l.rebind >= l.Time {
		l.renew, l.rebind = l.Time/2, l.Time/8*7
	}
	l.renew = min(max(l.renew, minRenew), l.Time)
	return l, nil
}

func (l *Lease) subnet() netip.Prefix {
	return netip.PrefixFrom(l.Addr, l.SubnetBits).Masked()
}

// isHost reports whether addr can be the address of a host in a subnet with a
// mask of bits. Those of 31 and 32 bits have neither a network nor a broadcast
// address, RFC 3021.
func isHost(addr netip.Addr, bits int) bool {
	if !addr.Is4() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if bits >= 31 {
		return true
	}
	a := addr.As4()
	host := uint32(math.MaxUint32) >> bits
	n := binary.BigEndian.Uint32(a[:]) & host
	return n != 0 && n != host
}

// assimilate sets the address, the subnet and the DNS server.
func (s *Stack) assimilate(prefix netip.Prefix, dns []netip.Addr) error {
	as := s.ns.StackAsync()
	if len(dns) == 0 {
		// lneto keeps the earlier server if it gets none.
		dns = []netip.Addr{netip.IPv4Unspecified()}
	}
	res := xnet.DHCPResults{Subnet: prefix, DNSServers: dns}
	if !prefix.IsValid() {
		if err := as.SetAddr4([4]byte{}); err != nil {
			return fmt.Errorf("netstack: clear address: %w", err)
		}
	} else {
		res.AssignedAddr4 = prefix.Addr().As4()
	}
	if err := as.AssimilateDHCPResults(&res); err != nil {
		return fmt.Errorf("netstack: set address: %w", err)
	}
	s.prefix = prefix
	s.hosts.setPrefix(prefix)
	return nil
}

// frames is the stack as the runner sees it. It addresses the frames to hosts on
// the link, see [neighbors]. While a lease is requested, it makes broadcasts of
// the replies that a server addresses to the address it offers: lneto drops
// those if the stack has another address. It asks for broadcasts then, which RFC
// 2131 section 4.1 leaves to the server.
type frames struct {
	*xnet.Netstack
	s *Stack
}

// IngressPackets implements [netdev.Stack].
func (f frames) IngressPackets(bufs [][]byte, offset int) error {
	requesting := f.s.requesting.Load()
	for _, buf := range bufs {
		if requesting {
			broadcastReply(buf[offset:])
		}
		f.s.hosts.learn(buf[offset:])
	}
	return f.Netstack.IngressPackets(bufs, offset)
}

// EgressPackets implements [netdev.Stack].
func (f frames) EgressPackets(bufs [][]byte, sizes []int, offset int) error {
	if len(bufs) == 0 {
		return nil
	}
	if sizes[0] = f.s.hosts.release(bufs[0][offset:]); sizes[0] > 0 {
		clear(sizes[1:])
		return nil
	}
	err := f.Netstack.EgressPackets(bufs, sizes, offset)
	for i := range bufs {
		if sizes[i] == 0 { // The stack did not touch the rest.
			break
		}
		sizes[i] = f.s.hosts.direct(bufs[i][offset:], sizes[i])
	}
	return err
}

// broadcastReply sets the destination address of an Ethernet frame to the
// broadcast address if it holds a datagram for a DHCP client.
func broadcastReply(frame []byte) {
	const udpLen = 8
	if len(frame) < ethLen+minIP+udpLen || binary.BigEndian.Uint16(frame[12:]) != uint16(ethernet.TypeIPv4) {
		return
	}
	ip := frame[ethLen:]
	ihl := int(ip[0]&0xf) * 4
	if ip[0]>>4 != 4 || ip[9] != protoUDP || ihl < minIP || len(ip) < ihl+udpLen {
		return
	}
	if binary.BigEndian.Uint16(ip[6:])&0x1fff != 0 { // A later fragment has no ports.
		return
	}
	udp := ip[ihl:]
	if binary.BigEndian.Uint16(udp[2:]) != dhcpv4.DefaultClientPort {
		return
	}
	old := binary.BigEndian.Uint32(ip[16:])
	binary.BigEndian.PutUint32(ip[16:], math.MaxUint32)
	binary.BigEndian.PutUint16(ip[10:], adjustChecksum(binary.BigEndian.Uint16(ip[10:]), old, math.MaxUint32))
	if sum := binary.BigEndian.Uint16(udp[6:]); sum != 0 { // Zero means that there is none.
		if sum = adjustChecksum(sum, old, math.MaxUint32); sum == 0 {
			sum = math.MaxUint16
		}
		binary.BigEndian.PutUint16(udp[6:], sum)
	}
}

// adjustChecksum returns the Internet checksum sum after the data it covers
// changed from before to after, RFC 1624.
func adjustChecksum(sum uint16, before, after uint32) uint16 {
	acc := uint32(^sum) + (^before >> 16) + (^before & 0xffff) + after>>16 + after&0xffff
	acc = acc>>16 + acc&0xffff
	acc = acc>>16 + acc&0xffff
	return ^uint16(acc)
}

// pause waits for d and reports true, or false once ctx ended.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return ctx.Err() == nil
	}
}
