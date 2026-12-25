// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/soypat/lneto/dhcp/dhcpv4"
	"github.com/soypat/lneto/ethernet"
)

const (
	// maxNeighbors is above the number of sockets, so that connected hosts fit.
	maxNeighbors = 64

	// maxHeld frames wait for an ARP answer, each for holdTime, and maxHeldPerHost
	// of them for the same host, so that a silent one leaves room for others.
	maxHeld        = 8
	maxHeldPerHost = 2
	holdTime       = time.Second

	ethLen  = 14
	minIP   = 20
	arpLen  = 28
	minSize = 60 // of an Ethernet frame without its checksum

	protoUDP = 17
)

// neighbors addresses the frames to hosts on the link. lneto sends what answers
// a host it does not know to the hardware address of the gateway, which is the
// broadcast address without one, and Linux drops TCP in broadcast frames. It
// also never forgets a host, so that its table is full after a few.
//
// The host heard of longest ago makes room for a new one. A frame for a host that
// is not in the table waits for the answer to an ARP request, as lneto does not
// send it again without a policy. If there is none, it goes out as lneto
// addressed it.
type neighbors struct {
	mu     sync.Mutex
	mac    [6]byte
	prefix netip.Prefix // of the stack, invalid without an address
	// gateway is invalid if there is none, and then every host is on the link.
	gateway    netip.Addr
	gatewayMAC [6]byte

	hosts [maxNeighbors]neighbor
	clock uint64
	held  []heldFrame
}

type neighbor struct {
	addr  netip.Addr
	mac   [6]byte
	heard uint64 // clock at the last frame
}

type heldFrame struct {
	to    netip.Addr
	since time.Time
	frame []byte
}

func (n *neighbors) setPrefix(prefix netip.Prefix) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if prefix.Addr() != n.prefix.Addr() {
		n.held = nil // They have the old address.
	}
	n.prefix = prefix
}

func (n *neighbors) setGateway(addr netip.Addr, mac [6]byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.gateway, n.gatewayMAC = addr, mac
}

// onLink reports whether addr is a host that packets go to directly.
func (n *neighbors) onLink(addr netip.Addr) bool {
	if !n.prefix.IsValid() || addr == n.prefix.Addr() {
		return false
	}
	if n.prefix.Contains(addr) {
		return isHost(addr, n.prefix.Bits())
	}
	return !n.gateway.IsValid() && isHost(addr, 32)
}

// learn takes the sender of a frame that was meant for the stack. As with ARP
// anywhere, a host on the link can claim the address of another.
func (n *neighbors) learn(frame []byte) {
	if len(frame) < ethLen+arpLen {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if dst := [6]byte(frame); dst != n.mac && dst != ethernet.BroadcastAddr() {
		return
	}
	mac := [6]byte(frame[6:])
	var from, to netip.Addr
	switch ethernet.Type(binary.BigEndian.Uint16(frame[12:])) {
	case ethernet.TypeIPv4:
		if !validHeader(frame[ethLen:]) {
			return
		}
		from, to = netip.AddrFrom4([4]byte(frame[26:])), netip.AddrFrom4([4]byte(frame[30:]))
	case ethernet.TypeARP:
		// Ethernet, IPv4, their lengths, and the operation: request or answer.
		if arp := frame[ethLen:]; [6]byte(arp) != [6]byte{0, 1, 8, 0, 6, 4} || arp[6] != 0 || arp[7] != 1 && arp[7] != 2 {
			return
		}
		mac = [6]byte(frame[22:])
		from, to = netip.AddrFrom4([4]byte(frame[28:])), netip.AddrFrom4([4]byte(frame[38:]))
	default:
		return
	}
	if mac[0]&1 != 0 || mac == [6]byte{} || !n.onLink(from) || to != n.prefix.Addr() {
		return
	}
	n.clock++
	h := n.find(from)
	if h == nil {
		h = &n.hosts[0]
		for i := range n.hosts {
			if n.hosts[i].heard < h.heard {
				h = &n.hosts[i]
			}
		}
	}
	*h = neighbor{addr: from, mac: mac, heard: n.clock}
}

func (n *neighbors) find(addr netip.Addr) *neighbor {
	for i := range n.hosts {
		if n.hosts[i].addr == addr {
			return &n.hosts[i]
		}
	}
	return nil
}

// direct sets the destination of an outgoing frame of size bytes if it is for a
// host on the link, or keeps it and makes an ARP request of it. It returns the
// size of what to send. Multicasts and what goes through the gateway stay as they
// are.
func (n *neighbors) direct(frame []byte, size int) int {
	if size < ethLen+minIP || ethernet.Type(binary.BigEndian.Uint16(frame[12:])) != ethernet.TypeIPv4 {
		return size
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	to := netip.AddrFrom4([4]byte(frame[30:]))
	if n.prefix.Contains(to) && !isHost(to, n.prefix.Bits()) { // The broadcast address of the subnet.
		broadcast := ethernet.BroadcastAddr()
		copy(frame, broadcast[:])
		return size
	}
	if !n.onLink(to) || toDHCPClient(frame[:size]) {
		return size
	}
	if h := n.find(to); h != nil {
		copy(frame, h.mac[:])
		return size
	}
	mac := [6]byte(frame)
	resolved := mac != ethernet.BroadcastAddr() && (!n.gateway.IsValid() || to == n.gateway || mac != n.gatewayMAC)
	waiting := 0
	for _, held := range n.held {
		if held.to == to {
			waiting++
		}
	}
	if resolved || len(n.held) == maxHeld || waiting == maxHeldPerHost || len(frame) < minSize {
		return size
	}
	n.held = append(n.held, heldFrame{to: to, since: time.Now(), frame: slices.Clone(frame[:size])})
	n.ask(frame, to)
	return minSize
}

// ask writes an ARP request for addr to frame.
func (n *neighbors) ask(frame []byte, addr netip.Addr) {
	clear(frame[:minSize])
	broadcast, own, target := ethernet.BroadcastAddr(), n.prefix.Addr().As4(), addr.As4()
	copy(frame, broadcast[:])
	copy(frame[6:], n.mac[:])
	binary.BigEndian.PutUint16(frame[12:], uint16(ethernet.TypeARP))
	copy(frame[14:], []byte{0, 1, 8, 0, 6, 4, 0, 1}) // Ethernet, IPv4, request.
	copy(frame[22:], n.mac[:])
	copy(frame[28:], own[:])
	copy(frame[38:], target[:])
}

// release writes the first held frame that is due to frame, and returns its size
// or zero.
func (n *neighbors) release(frame []byte) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, held := range n.held {
		h := n.find(held.to)
		if h == nil && time.Since(held.since) < holdTime || len(frame) < len(held.frame) {
			continue
		}
		size := copy(frame, held.frame)
		if h != nil {
			copy(frame, h.mac[:])
		}
		n.held = slices.Delete(n.held, i, i+1)
		return size
	}
	return 0
}

// validHeader reports whether ip starts with an IPv4 header with a correct
// checksum.
func validHeader(ip []byte) bool {
	size := int(ip[0]&0xf) * 4
	if ip[0]>>4 != 4 || size < minIP || len(ip) < size {
		return false
	}
	var sum uint32
	for i := 0; i < size; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	return sum>>16+sum&0xffff == 0xffff
}

// toDHCPClient reports whether an IPv4 frame is the reply of a DHCP server. The
// client does not have the address yet and would not answer ARP for it.
func toDHCPClient(frame []byte) bool {
	udp := ethLen + int(frame[14]&0xf)*4
	return frame[23] == protoUDP && len(frame) >= udp+4 && binary.BigEndian.Uint16(frame[udp+2:]) == dhcpv4.DefaultClientPort
}
