// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package sshd

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// stream is one direction of a connection in memory. Unlike [net.Pipe] it has a
// buffer, as both SSH peers send before they read.
type stream struct {
	mu       sync.Mutex
	changed  *sync.Cond
	buf      []byte
	closed   bool
	lost     bool // what is written stays in the buffer
	full     bool // no room for more
	deadline [2]time.Time
}

const reading, writing = 0, 1

func newStream() *stream {
	s := &stream{}
	s.changed = sync.NewCond(&s.mu)
	return s
}

// wait blocks until ready, called with mu held, or the deadline of the side.
func (s *stream) wait(side int, ready func() bool) error {
	for !ready() {
		if d := s.deadline[side]; !d.IsZero() && !time.Now().Before(d) {
			return os.ErrDeadlineExceeded
		}
		s.changed.Wait()
	}
	return nil
}

func (s *stream) setDeadline(side int, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadline[side] = at
	s.changed.Broadcast()
	if !at.IsZero() {
		time.AfterFunc(time.Until(at), s.changed.Broadcast)
	}
}

func (s *stream) update(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
	s.changed.Broadcast()
}

// memConn is one end of a connection in memory.
type memConn struct {
	in, out *stream
	write   chan struct{} // Close waits for a Write, as with lneto
}

func memPipe() (client, server *memConn) {
	a, b := newStream(), newStream()
	return &memConn{in: a, out: b, write: make(chan struct{}, 1)}, &memConn{in: b, out: a, write: make(chan struct{}, 1)}
}

func (c *memConn) Read(b []byte) (n int, err error) {
	s := c.in
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.wait(reading, func() bool { return s.closed || len(s.buf) > 0 && !s.lost }); err != nil {
		return 0, err
	}
	if len(s.buf) == 0 || s.lost {
		return 0, io.EOF
	}
	n = copy(b, s.buf)
	s.buf = s.buf[n:]
	s.changed.Broadcast()
	return n, nil
}

func (c *memConn) Write(b []byte) (n int, err error) {
	const size = 4096
	c.write <- struct{}{}
	defer func() { <-c.write }()
	s := c.out
	s.mu.Lock()
	defer s.mu.Unlock()
	for n < len(b) {
		if err := s.wait(writing, func() bool { return s.closed || !s.full && len(s.buf) < size }); err != nil {
			return n, err
		}
		if s.closed {
			return n, net.ErrClosed
		}
		m := min(len(b)-n, size-len(s.buf))
		s.buf = append(s.buf, b[n:n+m]...)
		n += m
		s.changed.Broadcast()
	}
	return n, nil
}

func (c *memConn) Close() error {
	c.write <- struct{}{}
	defer func() { <-c.write }()
	c.in.update(func() { c.in.closed = true })
	c.out.update(func() { c.out.closed = true })
	return nil
}

func (c *memConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
func (c *memConn) SetReadDeadline(t time.Time) error  { c.in.setDeadline(reading, t); return nil }
func (c *memConn) SetWriteDeadline(t time.Time) error { c.out.setDeadline(writing, t); return nil }
func (c *memConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *memConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }

// vanish has the client neither get nor send anything any more. If full is set,
// the server cannot write to it either.
func (c *memConn) vanish(full bool) {
	c.in.update(func() { c.in.lost, c.in.full = true, full })
	c.out.update(func() { c.out.lost = true })
}

// waitClosed returns how long the server took to close c.
func (c *memConn) waitClosed() time.Duration {
	start := time.Now()
	c.in.mu.Lock()
	defer c.in.mu.Unlock()
	for !c.in.closed {
		c.in.changed.Wait()
	}
	return time.Since(start)
}

type memListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *memListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *memListener) dial(t *testing.T) *memConn {
	client, server := memPipe()
	t.Cleanup(func() { _ = client.Close() })
	l.conns <- server
	return client
}

// login logs in on c and opens a shell.
func login(t *testing.T, c net.Conn) gossh.Channel {
	t.Helper()
	conn, chans, reqs, err := gossh.NewClientConn(c, "bmc", &gossh.ClientConfig{
		User: "admin", Auth: []gossh.AuthMethod{gossh.Password(password)}, HostKeyCallback: gossh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	go gossh.DiscardRequests(reqs)
	go func() {
		for range chans {
		}
	}()
	ch, chReqs, err := conn.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	go gossh.DiscardRequests(chReqs)
	if ok, err := ch.SendRequest("shell", true, nil); err != nil || !ok {
		t.Fatalf("shell = %v, %v", ok, err)
	}
	return ch
}

func checkEcho(t *testing.T, ch gossh.Channel) {
	t.Helper()
	if _, err := ch.Write([]byte("ping")); err != nil {
		t.Fatalf("write to the session: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(ch, got); err != nil || string(got) != "ping" {
		t.Fatalf("session answered %q, %v", got, err)
	}
}

// testServer runs f in a bubble with a server that has shell for its sessions.
func testServer(t *testing.T, cfg Config, shell ShellFunc, f func(t *testing.T, l *memListener)) {
	t.Helper()
	srv, err := NewWithConfig(memStore{}, newAccounts(t), shell, cfg)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		l := &memListener{conns: make(chan net.Conn), done: make(chan struct{})}
		t.Cleanup(func() {
			_ = l.Close()
			time.Sleep(time.Minute) // For the shells to notice that their client is gone.
		})
		go srv.serve(l)
		f(t, l)
	})
}

func echo(rw io.ReadWriter) { _, _ = io.Copy(rw, rw) }

func TestLoginTimeout(t *testing.T) {
	tests := []struct {
		name string
		talk func(c net.Conn)
	}{
		{name: "silent", talk: func(net.Conn) {}},
		{name: "a byte now and then", talk: func(c net.Conn) {
			for {
				if _, err := c.Write([]byte("S")); err != nil {
					return
				}
				time.Sleep(3 * time.Second)
			}
		}},
		{name: "stops after the version", talk: func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-x\r\n")) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testServer(t, DefaultConfig(), echo, func(t *testing.T, l *memListener) {
				c := l.dial(t)
				go tt.talk(c)
				if took := c.waitClosed(); took != DefaultLoginTimeout {
					t.Errorf("closed after %v, want %v", took, DefaultLoginTimeout)
				}
			})
		})
	}
}

// TestIdleSessionStays checks that the login timeout ends with the login, and
// that a client which only answers keeps its session.
func TestIdleSessionStays(t *testing.T) {
	cfg := DefaultConfig()
	cfg.KeepAliveMax = 1
	testServer(t, cfg, echo, func(t *testing.T, l *memListener) {
		ch := login(t, l.dial(t))
		for range 3 {
			time.Sleep(8 * time.Hour)
			checkEcho(t, ch)
		}
	})
}

// TestVanishedClient checks that the connection of a client that is gone ends
// and makes room for the next one, also when the server cannot write to it.
func TestVanishedClient(t *testing.T) {
	const limit = (1 + DefaultKeepAliveMax) * DefaultKeepAlive
	for name, full := range map[string]bool{"room for the question": false, "no room": true} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.MaxConns = 1
			testServer(t, cfg, echo, func(t *testing.T, l *memListener) {
				c := l.dial(t)
				login(t, c)
				time.Sleep(time.Hour)
				c.vanish(full)
				if took := c.waitClosed(); took > limit {
					t.Errorf("closed after %v, want at most %v", took, limit)
				}
				synctest.Wait()
				login(t, l.dial(t))
			})
		})
	}
}

// TestClientLeavesDuringOutput has a session that writes until there is no room.
// It runs on the real clock: the SSH package waits for a mutex then, which stops
// the clock of synctest.
func TestClientLeavesDuringOutput(t *testing.T) {
	tests := []struct {
		name  string
		leave func(c *memConn)
	}{
		{name: "vanishes", leave: func(c *memConn) { c.vanish(true) }},
		{name: "ends its side only", leave: func(c *memConn) {
			c.in.update(func() { c.in.lost, c.in.full = true, true })
			c.out.update(func() { c.out.closed = true })
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ended := make(chan struct{})
			srv, err := NewWithConfig(memStore{}, newAccounts(t), func(rw io.ReadWriter) {
				defer close(ended)
				for {
					if _, err := rw.Write(make([]byte, 100)); err != nil {
						return
					}
				}
			}, Config{KeepAlive: 100 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			l := &memListener{conns: make(chan net.Conn), done: make(chan struct{})}
			defer l.Close()
			go srv.serve(l)
			c := l.dial(t)
			ch := login(t, c)
			go func() { _, _ = io.Copy(io.Discard, ch) }()
			tt.leave(c)
			c.waitClosed()
			<-ended
		})
	}
}

func TestMaxLogins(t *testing.T) {
	testServer(t, DefaultConfig(), echo, func(t *testing.T, l *memListener) {
		first := login(t, l.dial(t)) // Does not count any more.
		for range DefaultMaxLogins {
			l.dial(t)
		}
		if took := l.dial(t).waitClosed(); took != 0 {
			t.Errorf("one more was closed after %v, want at once", took)
		}
		checkEcho(t, first)
		time.Sleep(DefaultLoginTimeout)
		synctest.Wait()
		login(t, l.dial(t))
	})
}

func TestMaxConns(t *testing.T) {
	testServer(t, DefaultConfig(), echo, func(t *testing.T, l *memListener) {
		var last *memConn
		var sessions []gossh.Channel
		for range DefaultMaxConns {
			last = l.dial(t)
			sessions = append(sessions, login(t, last))
		}
		if took := l.dial(t).waitClosed(); took != 0 {
			t.Errorf("one more was closed after %v, want at once", took)
		}
		for _, ch := range sessions {
			checkEcho(t, ch)
		}
		_ = last.Close()
		synctest.Wait()
		login(t, l.dial(t))
	})
}

// TestSessionUser checks that a shell can tell whose session it is.
func TestSessionUser(t *testing.T) {
	who := make(chan string, 1)
	shell := func(rw io.ReadWriter) {
		who <- rw.(*Session).User
		echo(rw)
	}
	testServer(t, DefaultConfig(), shell, func(t *testing.T, l *memListener) {
		checkEcho(t, login(t, l.dial(t)))
		if got := <-who; got != "admin" {
			t.Errorf("user = %q, want admin", got)
		}
	})
}
