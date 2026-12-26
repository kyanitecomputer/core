// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package netstack

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/soypat/lneto/tcp"
	"github.com/soypat/lneto/x/xnet"
)

// socketReserve is the share of the sockets, one in so many, that is kept free
// by ending connections that the application closed. That takes until the next
// frame goes out, too late for the connection that found no socket.
const socketReserve = 8

// lingerWait is how long a peer that is only slow may take for what is left when
// the application closes a connection, at most tcpBufferSize, before the socket
// can go to another one.
const lingerWait = time.Minute

// sockets lends the TCP sockets. A connection holds its socket until both sides
// closed it and everything arrived, which a peer that has no room or keeps its
// side open can delay for as long as it likes. So when few sockets are free,
// those that the application closed are ended, with a RST if data is left. That
// takes a peer that has everything, took nothing for closingWait, or needed more
// than lingerWait. The host with the most connections that wait gives up one
// first, that which waits longest, so that one host cannot push out the others. A
// connection that the application did not close is never ended.
type sockets struct {
	*xnet.TCPPool
	reserve int
	clock   func() int64

	mu    sync.Mutex
	all   []*socket
	short bool // too few were free, and no more could be ended
	// closed counts the connections of each host that wait to end.
	closed map[netip.Addr]int
}

// socket is what the pool knows about a connection.
type socket struct {
	// waiting is 0 while the application has the connection open. After that it
	// is the time of the peer's last progress, closingWait less if it has
	// everything, and negative once the connection has to end. The resender of
	// the connection sets it, and ends the connection.
	waiting atomic.Int64

	conn     *tcp.Conn // nil until it is lent for the first time
	remote   netip.Addr
	returned bool // to the pool, which lends it again once it ended
}

func newSockets(stack *xnet.StackAsync, cfg xnet.TCPPoolConfig) (*sockets, error) {
	start := time.Now()
	p := &sockets{
		reserve: int(cfg.PoolSize) / socketReserve,
		clock:   func() int64 { return int64(time.Since(start)+closingWait) + 1 },
		closed:  make(map[netip.Addr]int, cfg.PoolSize),
	}
	// The pool calls both for one connection after the other.
	cfg.NewPolicy = func() tcp.Policy {
		p.all = append(p.all, &socket{})
		return newResender(p.clock, p.all[len(p.all)-1])
	}
	cfg.NewUserData = func() any { return p.all[len(p.all)-1] }
	var err error
	p.TCPPool, err = stack.NewTCPPool(cfg)
	return p, err
}

// GetTCP implements [tcp.Pool].
func (p *sockets) GetTCP(local, remote netip.AddrPort, active bool) (*tcp.Conn, any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	conn, data, err := p.TCPPool.GetTCP(local, remote, active)
	if err != nil {
		p.makeRoom(max(p.reserve, 1))
		return nil, nil, err
	}
	s, _ := data.(*socket) // NewUserData made it.
	s.conn, s.remote, s.returned = conn, remote.Addr(), false
	s.waiting.Store(0)
	p.makeRoom(p.reserve)
	return conn, data, nil
}

// PutTCP implements [tcp.Pool].
func (p *sockets) PutTCP(conn *tcp.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.all {
		if s.conn == conn {
			s.returned = true
		}
	}
	p.TCPPool.PutTCP(conn)
}

// CheckTimeouts implements [tcp.Pool].
func (p *sockets) CheckTimeouts() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.TCPPool.CheckTimeouts()
	if p.short {
		p.makeRoom(max(p.reserve, 1))
	}
}

// makeRoom ends connections until want sockets are free or about to be.
func (p *sockets) makeRoom(want int) {
	free := 0
	clear(p.closed)
	for _, s := range p.all {
		switch at := s.waiting.Load(); {
		case at < 0 || s.free():
			free++
		case at > 0:
			p.closed[s.remote]++
		}
	}
	for free < want {
		s, since := p.next()
		if s == nil {
			break
		}
		if s.waiting.CompareAndSwap(since, -since) { // Else its peer made progress just now.
			free++
			p.closed[s.remote]--
		}
	}
	p.short = free < want
}

// next returns the connection to end first, and since when it waits, or nil.
func (p *sockets) next() (next *socket, since int64) {
	due, most := p.clock()-int64(closingWait), 0
	for _, s := range p.all {
		at := s.waiting.Load()
		if at <= 0 || at > due {
			continue
		}
		if n := p.closed[s.remote]; (next == nil || n > most || n == most && at < since) && !s.free() {
			next, since, most = s, at, n
		}
	}
	return next, since
}

// free reports whether the pool can lend the socket.
func (s *socket) free() bool {
	return s.conn == nil || s.returned && s.conn.IsRecyclable()
}
