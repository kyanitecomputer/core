// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package natstest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"src.kyanite.computer/core/natscore"
)

func TestOptions(t *testing.T) {
	callout := &natscore.AuthCallout{IssuerPublicKey: "issuer", ServicePublicKey: "service"}
	tests := []struct {
		name    string
		cfg     Config
		check   func(t *testing.T, o *server.Options)
		wantErr bool
	}{
		{
			name: "zero value listens nowhere",
			cfg:  Config{},
			check: func(t *testing.T, o *server.Options) {
				if !o.DontListen {
					t.Error("DontListen = false, want true")
				}
				if o.AuthCallout != nil {
					t.Error("auth callout enabled without being asked")
				}
			},
		},
		{
			name: "tcp listens on loopback with a system-chosen port",
			cfg:  Config{TCP: true},
			check: func(t *testing.T, o *server.Options) {
				if o.DontListen || o.Host != "127.0.0.1" || o.Port != -1 {
					t.Errorf("DontListen=%v Host=%q Port=%d, want a loopback listener on a random port", o.DontListen, o.Host, o.Port)
				}
			},
		},
		{
			name: "callout is enabled with the account layout",
			cfg:  Config{Callout: callout},
			check: func(t *testing.T, o *server.Options) {
				if o.AuthCallout == nil || o.AuthCallout.Issuer != "issuer" {
					t.Errorf("AuthCallout = %+v, want issuer set", o.AuthCallout)
				}
				if o.SystemAccount != natscore.AccountSystem {
					t.Errorf("SystemAccount = %q, want %q", o.SystemAccount, natscore.AccountSystem)
				}
			},
		},
		{
			name:    "incomplete callout is refused",
			cfg:     Config{Callout: &natscore.AuthCallout{}},
			wantErr: true,
		},
		{
			name: "default timeouts",
			cfg:  Config{},
			check: func(t *testing.T, o *server.Options) {
				if o.AuthTimeout != 2 || o.WriteDeadline != 2*time.Second {
					t.Errorf("AuthTimeout=%v WriteDeadline=%v, want 2 and 2s", o.AuthTimeout, o.WriteDeadline)
				}
			},
		},
		{
			name: "timeouts from the config",
			cfg:  Config{AuthTimeout: 250 * time.Millisecond, WriteDeadline: 100 * time.Millisecond},
			check: func(t *testing.T, o *server.Options) {
				if o.AuthTimeout != 0.25 || o.WriteDeadline != 100*time.Millisecond {
					t.Errorf("AuthTimeout=%v WriteDeadline=%v, want 0.25 and 100ms", o.AuthTimeout, o.WriteDeadline)
				}
			},
		},
		{
			name: "negative timeouts fall back to the defaults",
			cfg:  Config{AuthTimeout: -1, WriteDeadline: -1},
			check: func(t *testing.T, o *server.Options) {
				if o.AuthTimeout != 2 || o.WriteDeadline != 2*time.Second {
					t.Errorf("AuthTimeout=%v WriteDeadline=%v, want the defaults", o.AuthTimeout, o.WriteDeadline)
				}
			},
		},
		{
			name: "no websocket, monitoring or signal handling; jetstream in the given directory",
			cfg:  Config{TCP: true},
			check: func(t *testing.T, o *server.Options) {
				if o.Websocket.Port != 0 || o.HTTPPort != 0 || o.HTTPSPort != 0 {
					t.Errorf("websocket=%d http=%d https=%d, want all disabled", o.Websocket.Port, o.HTTPPort, o.HTTPSPort)
				}
				if !o.NoSigs || !o.NoLog {
					t.Errorf("NoSigs=%v NoLog=%v, want both set", o.NoSigs, o.NoLog)
				}
				if !o.JetStream || o.StoreDir != "/store" {
					t.Errorf("JetStream=%v StoreDir=%q, want on and /store", o.JetStream, o.StoreDir)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := options("/store", tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil {
				tt.check(t, got)
			}
		})
	}
}

func TestStartTransports(t *testing.T) {
	tests := []struct {
		name       string
		cfg        Config
		wantListen bool
	}{
		{name: "in process only", cfg: Config{}, wantListen: false},
		{name: "tcp as well", cfg: Config{TCP: true}, wantListen: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := Start(t, tt.cfg)
			if listening := srv.Addr() != nil; listening != tt.wantListen {
				t.Fatalf("listening = %v, want %v", listening, tt.wantListen)
			}

			echo(t, srv.Connect(t))
			if tt.wantListen {
				nc, err := nats.Connect(srv.ClientURL(), nats.NoReconnect())
				if err != nil {
					t.Fatalf("connect %s: %v", srv.ClientURL(), err)
				}
				t.Cleanup(nc.Close)
				echo(t, nc)
				if !strings.HasPrefix(srv.ClientURL(), "nats://127.0.0.1:") {
					t.Errorf("ClientURL = %q, want a loopback address", srv.ClientURL())
				}
			}
		})
	}
}

// echo checks that nc can subscribe and get a reply to a request.
func echo(t *testing.T, nc *nats.Conn) {
	t.Helper()
	sub, err := nc.Subscribe("echo", func(m *nats.Msg) { _ = m.Respond(m.Data) })
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	resp, err := nc.Request("echo", []byte("ping"), 2*time.Second)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if string(resp.Data) != "ping" {
		t.Fatalf("reply = %q, want ping", resp.Data)
	}
}

func TestStartTwoServersDoNotClash(t *testing.T) {
	a := Start(t, Config{TCP: true})
	b := Start(t, Config{TCP: true})
	if a.ClientURL() == b.ClientURL() {
		t.Fatalf("both servers listen on %s", a.ClientURL())
	}
}

func TestJetStreamStoresUnderTempDir(t *testing.T) {
	srv := Start(t, Config{})
	nc := srv.Connect(t)
	js, err := nc.JetStream()
	if err != nil {
		t.Fatalf("JetStream: %v", err)
	}
	if _, err := js.AddStream(&nats.StreamConfig{Name: "S", Subjects: []string{"s"}, Storage: nats.FileStorage}); err != nil {
		t.Fatalf("AddStream: %v", err)
	}
	if _, err := js.Publish("s", []byte("x")); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	// t.TempDir returns siblings of the directory the server was given.
	store := srv.JetStreamConfig().StoreDir
	root := filepath.Dir(t.TempDir())
	if !strings.HasPrefix(store, root+string(filepath.Separator)) {
		t.Fatalf("store %q is not under this test's temporary directory %q", store, root)
	}
	entries, err := os.ReadDir(store)
	if err != nil || len(entries) == 0 {
		t.Fatalf("store %q holds %d entries, err %v; want the stream's files", store, len(entries), err)
	}
}

func TestScreeStore(t *testing.T) {
	srv := Start(t, Config{Scree: true})
	nc := srv.Connect(t)
	js, err := nc.JetStream()
	if err != nil {
		t.Fatalf("JetStream: %v", err)
	}
	resp, err := nc.Request("$JS.API.STREAM.CREATE.T", []byte(`{"name":"T","subjects":["t"],"storage":"scree"}`), 2*time.Second)
	if err != nil {
		t.Fatalf("create stream: %v", err)
	}
	if strings.Contains(string(resp.Data), `"error"`) {
		t.Fatalf("create stream: %s", resp.Data)
	}
	if _, err := js.Publish("t", []byte("x")); err != nil {
		t.Fatalf("Publish: %v", err)
	}
}

func TestCallout(t *testing.T) {
	svc, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	svcPub, _ := svc.PublicKey()
	issuer, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, _ := issuer.PublicKey()
	stranger, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	strangerPub, _ := stranger.PublicKey()

	srv := Start(t, Config{
		Callout:     &natscore.AuthCallout{IssuerPublicKey: issuerPub, ServicePublicKey: svcPub},
		TCP:         true,
		AuthTimeout: 100 * time.Millisecond,
	})

	tests := []struct {
		name    string
		connect func() (*nats.Conn, error)
		wantErr error
	}{
		{
			name:    "service key bypasses the callout",
			connect: func() (*nats.Conn, error) { return srv.TryConnect(nats.Nkey(svcPub, svc.Sign)) },
		},
		{
			name: "other keys wait for a callout service that is not there",
			connect: func() (*nats.Conn, error) {
				return nats.Connect(srv.ClientURL(), nats.Nkey(strangerPub, stranger.Sign), nats.NoReconnect())
			},
			wantErr: nats.ErrAuthorization,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc, err := tt.connect()
			if err == nil {
				t.Cleanup(nc.Close)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("connect error = %v, want %v", err, tt.wantErr)
			}
		})
	}
	if !strings.Contains(srv.Logs(), "authentication error") {
		t.Errorf("server log does not mention the refused connection:\n%s", srv.Logs())
	}
}

// fatalTB turns Fatalf into a panic so a test can see Start give up.
type fatalTB struct {
	testing.TB
	msg string
}

type fatal struct{}

func (f *fatalTB) Fatalf(format string, args ...any) {
	f.msg = fmt.Sprintf(format, args...)
	panic(fatal{})
}

func TestStartFailsFast(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string // in the failure message
	}{
		{
			name: "incomplete callout",
			cfg:  Config{Callout: &natscore.AuthCallout{}},
			want: "enable auth callout",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &fatalTB{TB: t}
			func() {
				defer func() {
					if r := recover(); r != nil {
						if _, ok := r.(fatal); !ok {
							panic(r)
						}
					}
				}()
				Start(rec, tt.cfg)
				t.Fatal("Start returned for an invalid config")
			}()
			if !strings.HasPrefix(rec.msg, "natstest: ") || !strings.Contains(rec.msg, tt.want) {
				t.Fatalf("failure message = %q, want natstest: and %q", rec.msg, tt.want)
			}
		})
	}
}

func TestCleanup(t *testing.T) {
	var srv *Server
	var nc *nats.Conn
	t.Run("test that starts a server", func(t *testing.T) {
		srv = Start(t, Config{})
		nc = srv.Connect(t)
		if !srv.Running() || !nc.IsConnected() {
			t.Fatal("server or connection is not up")
		}
	})
	if srv.Running() {
		t.Error("server still running after its test ended")
	}
	if !nc.IsClosed() {
		t.Error("connection still open after its test ended")
	}
}
