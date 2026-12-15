// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package natstest starts an in-process NATS server for a test.
//
// The server is the one the device runs ([natscore.Start] with
// [natscore.Options]) with everything a test does not need switched off:
// no client listener unless asked, no websocket, no monitoring port and no
// signal handling. JetStream stores its files under t.TempDir. Timeouts are
// short, so a stuck connection fails the test within seconds instead of
// minutes. Nothing here depends on a fixed port, so tests may run in
// parallel and in several processes at once.
//
//	srv := natstest.Start(t, natstest.Config{})
//	nc := srv.Connect(t)
//
// The server is shut down and the connections made with Connect are closed
// when the test ends.
package natstest

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"

	"src.kyanite.computer/core/natscore"
)

// Default timeouts of [Config]. They are far above what a healthy in-process
// server needs, and far below the production defaults.
const (
	defaultAuthTimeout   = 2 * time.Second
	defaultWriteDeadline = 2 * time.Second
	screeSize            = 8 * 1024 * 1024
	connectTimeout       = 2 * time.Second
)

// Config selects what the test server does. The zero value is a plain server
// reachable in process only, with no authentication.
type Config struct {
	// Callout, when set, enables the auth callout and the five-account layout
	// with [natscore.EnableAuthCallout]. Clients other than the callout
	// service's own are then denied until a service answers the callout.
	Callout *natscore.AuthCallout

	// TCP also listens for clients on 127.0.0.1 with a port the system picks;
	// [server.Server.ClientURL] returns the address. Set it only for tests of
	// the network transport.
	TCP bool

	// Scree registers the RAM-backed Scree JetStream store, so streams with
	// storage "scree" work. The registration is process-wide and happens once;
	// the store is shared by every server of the test binary.
	Scree bool

	// AuthTimeout bounds how long the server waits for a client to
	// authenticate, including the answer of the auth callout. Zero means two
	// seconds.
	AuthTimeout time.Duration

	// WriteDeadline bounds how long the server waits for a client to take
	// data before it drops the client as a slow consumer. Zero means two
	// seconds. The device default is ten.
	WriteDeadline time.Duration
}

func (c *Config) normalize() {
	if c.AuthTimeout <= 0 {
		c.AuthTimeout = defaultAuthTimeout
	}
	if c.WriteDeadline <= 0 {
		c.WriteDeadline = defaultWriteDeadline
	}
}

// Server is a running test server. It embeds [*server.Server], so it can be
// passed where a nats.InProcessConnProvider is wanted, for example as
// bus.Options.InProcess.
type Server struct {
	*server.Server
	logs *logBuffer
}

// Start starts a server as described by cfg and fails the test if it does not
// come up. The server is shut down, and its files are removed, when the test
// ends. If the test fails, the server's log is written to the test log.
func Start(t testing.TB, cfg Config) *Server {
	t.Helper()
	opts, err := options(t.TempDir(), cfg)
	if err != nil {
		t.Fatalf("natstest: %v", err)
	}
	if cfg.Scree {
		if _, err := natscore.RegisterRAMStore(screeSize); err != nil {
			t.Fatalf("natstest: register scree store: %v", err)
		}
	}
	srv, err := natscore.Start(opts)
	if err != nil {
		t.Fatalf("natstest: start server: %v", err)
	}

	logs := &logBuffer{}
	srv.SetLoggerV2(logs, false, false, false)
	// Cleanups run last in, first out: shut the server down, then print its
	// log, then let the testing package remove the store directory.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("natstest: server log:\n%s", logs.String())
		}
	})
	t.Cleanup(func() {
		srv.Shutdown()
		srv.WaitForShutdown()
	})
	return &Server{Server: srv, logs: logs}
}

// options returns the server options for cfg with the store in storeDir.
func options(storeDir string, cfg Config) (*server.Options, error) {
	cfg.normalize()
	opts := natscore.Options(storeDir)
	opts.NoLog = true
	opts.AuthTimeout = cfg.AuthTimeout.Seconds()
	opts.WriteDeadline = cfg.WriteDeadline
	opts.Websocket.Port = 0 // disabled
	opts.HTTPPort = 0
	opts.HTTPSPort = 0
	if cfg.TCP {
		opts.Host = "127.0.0.1"
		opts.Port = server.RANDOM_PORT
	} else {
		opts.DontListen = true
	}
	if cfg.Callout != nil {
		if err := natscore.EnableAuthCallout(opts, *cfg.Callout); err != nil {
			return nil, fmt.Errorf("enable auth callout: %w", err)
		}
	}
	return opts, nil
}

// TryConnect opens an in-process connection and returns the error of a
// refused one. The connection does not reconnect and is not closed
// automatically; use [Server.Connect] when a refusal is a test failure.
func (s *Server) TryConnect(opts ...nats.Option) (*nats.Conn, error) {
	all := append([]nats.Option{
		nats.InProcessServer(s.Server),
		nats.Timeout(connectTimeout),
		nats.NoReconnect(),
	}, opts...)
	return nats.Connect("", all...)
}

// Connect opens an in-process connection, authenticated as opts say, and
// closes it when the test ends. It fails the test if the server refuses it.
func (s *Server) Connect(t testing.TB, opts ...nats.Option) *nats.Conn {
	t.Helper()
	nc, err := s.TryConnect(opts...)
	if err != nil {
		t.Fatalf("natstest: connect: %v", err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// Logs returns what the server has logged since Start returned, at notice
// level and above, one entry per line.
func (s *Server) Logs() string { return s.logs.String() }

// logBuffer is a [server.Logger] that keeps the server's log in memory. It
// never calls into the test, which may have finished when a late line
// arrives.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

var _ server.Logger = (*logBuffer)(nil)

func (l *logBuffer) add(level, format string, v ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, "[%s] ", level)
	fmt.Fprintf(&l.b, format, v...)
	l.b.WriteByte('\n')
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logBuffer) Noticef(format string, v ...any) { l.add("INF", format, v...) }
func (l *logBuffer) Warnf(format string, v ...any)   { l.add("WRN", format, v...) }
func (l *logBuffer) Fatalf(format string, v ...any)  { l.add("FTL", format, v...) }
func (l *logBuffer) Errorf(format string, v ...any)  { l.add("ERR", format, v...) }
func (l *logBuffer) Debugf(format string, v ...any)  { l.add("DBG", format, v...) }
func (l *logBuffer) Tracef(format string, v ...any)  { l.add("TRC", format, v...) }
