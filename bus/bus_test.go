// SPDX-License-Identifier: Apache-2.0 OR MIT

package bus_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nats-io/nats.go"

	"src.kyanite.computer/core/bus"
	"src.kyanite.computer/core/testkit/natstest"
)

func TestOptionsNormalizeDefaults(t *testing.T) {
	var o bus.Options
	o.URL = "nats://x"
	o.Normalize()
	if o.Name == "" || o.InboxPrefix == "" {
		t.Fatalf("Normalize left name/inbox empty: %+v", o)
	}
	if o.MaxReconnects != -1 || o.ReconnectWait != 2*time.Second || o.Timeout != 5*time.Second {
		t.Fatalf("Normalize defaults wrong: %+v", o)
	}
}

func TestConnectTransportValidation(t *testing.T) {
	if _, err := bus.Connect(bus.Options{}); !errors.Is(err, bus.ErrNoTransport) {
		t.Fatalf("no transport err = %v, want ErrNoTransport", err)
	}
	srv := natstest.Start(t, natstest.Config{TCP: true})
	if _, err := bus.Connect(bus.Options{URL: srv.ClientURL(), InProcess: srv}); !errors.Is(err, bus.ErrBothTransports) {
		t.Fatalf("both transports err = %v, want ErrBothTransports", err)
	}
}

func TestConnectInProcessRequestReply(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{})
	c, err := bus.Connect(bus.Options{Name: "test-local", InProcess: srv})
	if err != nil {
		t.Fatalf("Connect in-process: %v", err)
	}
	t.Cleanup(c.Close)
	if !c.Connected() {
		t.Fatal("not connected")
	}

	sub, err := c.Subscribe("echo", func(m *nats.Msg) { _ = m.Respond(m.Data) })
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := c.Request(ctx, "echo", []byte("ping"))
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if string(resp.Data) != "ping" {
		t.Fatalf("reply = %q, want ping", resp.Data)
	}
}

func TestConnectNetworkAndJetStream(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{TCP: true, Scree: true})
	c, err := bus.Connect(bus.Options{Name: "test-net", URL: srv.ClientURL()})
	if err != nil {
		t.Fatalf("Connect network: %v", err)
	}
	t.Cleanup(c.Close)

	if _, err := c.JetStream(); err != nil {
		t.Fatalf("JetStream: %v", err)
	}
}

// flakyServer hands out one connection to a server, then refuses the
// credentials of the next refusals clients, then lets them in again.
type flakyServer struct {
	nats.InProcessConnProvider
	refusals int32
	calls    atomic.Int32
	first    net.Conn
}

func (s *flakyServer) InProcessConn() (net.Conn, error) {
	n := s.calls.Add(1)
	if n > 1 && n <= 1+s.refusals {
		client, srv := net.Pipe()
		go func() {
			defer srv.Close()
			_, _ = io.WriteString(srv, "INFO {\"max_payload\":1024}\r\n")
			for in := bufio.NewScanner(srv); in.Scan(); {
				if in.Text() == "PING" {
					break
				}
			}
			_, _ = io.WriteString(srv, "-ERR 'Authorization Violation'\r\n")
		}()
		return client, nil
	}
	c, err := s.InProcessConnProvider.InProcessConn()
	if n == 1 {
		s.first = c
	}
	return c, err
}

func TestReconnectAfterRefusals(t *testing.T) {
	srv := &flakyServer{InProcessConnProvider: natstest.Start(t, natstest.Config{}), refusals: 3}
	c, err := bus.Connect(bus.Options{InProcess: srv, ReconnectWait: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	reconnected, closed := make(chan struct{}), make(chan struct{})
	c.NATS().SetReconnectHandler(func(*nats.Conn) { close(reconnected) })
	c.NATS().SetClosedHandler(func(*nats.Conn) { close(closed) })

	_ = srv.first.Close()
	select {
	case <-reconnected:
	case <-closed:
		t.Fatalf("connection given up after %d attempts: %v", srv.calls.Load()-1, c.NATS().LastError())
	case <-time.After(10 * time.Second):
		t.Fatal("no reconnect")
	}
}

// scriptedServer accepts one client, sends it last and then hangs up, or waits
// for the client to do so. Later clients are refused.
type scriptedServer struct {
	last   string
	hangUp bool
	dialed atomic.Bool
}

func (s *scriptedServer) InProcessConn() (net.Conn, error) {
	if s.dialed.Swap(true) {
		return nil, errors.New("server is gone")
	}
	client, srv := net.Pipe()
	go func() {
		defer srv.Close()
		_, _ = io.WriteString(srv, "INFO {\"max_payload\":1024}\r\n")
		for in := bufio.NewScanner(srv); in.Scan(); {
			if in.Text() == "PING" {
				_, _ = io.WriteString(srv, "PONG\r\n"+s.last)
				if s.hangUp {
					return
				}
			}
		}
	}()
	return client, nil
}

func TestLogsAConnectionThatClosesByItself(t *testing.T) {
	tests := []struct {
		name string
		srv  *scriptedServer
		want bool
	}{
		{"reconnects run out", &scriptedServer{hangUp: true}, true},
		{"closed by its owner after an error", &scriptedServer{last: "-ERR 'Permissions Violation for Publish to \"x\"'\r\n"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, out, flags := slog.Default(), log.Writer(), log.Flags()
			defer func() { slog.SetDefault(logger); log.SetOutput(out); log.SetFlags(flags) }()
			var buf bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			synctest.Test(t, func(t *testing.T) {
				c, err := bus.Connect(bus.Options{InProcess: tt.srv, MaxReconnects: 1})
				if err != nil {
					t.Fatal(err)
				}
				synctest.Sleep(time.Minute)
				if c.NATS().LastError() == nil {
					t.Error("the connection saw no error")
				}
				if c.NATS().IsClosed() != tt.want {
					t.Errorf("closed by itself = %v, want %v", !tt.want, tt.want)
				}
				c.Close()
				synctest.Wait()
			})
			if got := strings.Contains(buf.String(), "connection closed"); got != tt.want {
				t.Errorf("logged = %v, want %v:\n%s", got, tt.want, buf.String())
			}
		})
	}
}

func TestCustomInboxPrefixIsolation(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{})
	c, err := bus.Connect(bus.Options{Name: "prefixed", InboxPrefix: "_INBOX_alice", InProcess: srv})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(c.Close)

	// A reply subject minted by this connection must live under its prefix.
	inbox := c.NATS().NewRespInbox()
	if len(inbox) < len("_INBOX_alice") || inbox[:len("_INBOX_alice")] != "_INBOX_alice" {
		t.Fatalf("inbox %q not under custom prefix", inbox)
	}
}
