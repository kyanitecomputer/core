// SPDX-License-Identifier: Apache-2.0 OR MIT

package auth_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"src.kyanite.computer/core/auth"
	"src.kyanite.computer/core/bus"
	"src.kyanite.computer/core/natscore"
	"src.kyanite.computer/core/testkit/natstest"
)

// buildPlaneAndServer starts a server with the auth callout enabled and a plane
// answering it. cfg selects the transports and timeouts; its Callout is set here.
func buildPlaneAndServer(t *testing.T, cfg natstest.Config) (*auth.Plane, *natstest.Server) {
	t.Helper()
	pb := auth.NewPolicy().DenySystem()
	pb.Capability("beat.publish").Publish("kyanite.{domain}.{device}.beat")
	pb.Capability("beat.collect").Subscribe("kyanite.{domain}.{device}.beat")
	policy, err := pb.Build()
	if err != nil {
		t.Fatalf("policy build: %v", err)
	}
	plane, err := auth.NewPlane(auth.PlaneConfig{Policy: policy, Domain: "r1", Device: "n1"})
	if err != nil {
		t.Fatalf("NewPlane: %v", err)
	}
	issPub, err := plane.IssuerPublicKey()
	if err != nil {
		t.Fatalf("IssuerPublicKey: %v", err)
	}

	cfg.Callout = &natscore.AuthCallout{
		IssuerPublicKey:  issPub,
		ServicePublicKey: plane.ServicePublicKey(),
	}
	srv := natstest.Start(t, cfg)

	svcConn, err := plane.DialService(srv)
	if err != nil {
		t.Fatalf("DialService: %v", err)
	}
	t.Cleanup(svcConn.Close)
	sub, err := plane.Attach(svcConn)
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })

	return plane, srv
}

func TestPlaneLocalActorsAuthorizedAndDelivered(t *testing.T) {
	plane, srv := buildPlaneAndServer(t, natstest.Config{})

	collector, err := plane.ConnectLocal(srv, "collector", "beat.collect")
	if err != nil {
		t.Fatalf("ConnectLocal collector: %v", err)
	}
	t.Cleanup(collector.Close)

	got := make(chan []byte, 1)
	if _, err := collector.Subscribe("kyanite.r1.n1.beat", func(m *nats.Msg) {
		got <- m.Data
	}); err != nil {
		t.Fatalf("collector subscribe: %v", err)
	}

	sensor, err := plane.ConnectLocal(srv, "sensor", "beat.publish")
	if err != nil {
		t.Fatalf("ConnectLocal sensor: %v", err)
	}
	t.Cleanup(sensor.Close)

	if err := sensor.Publish("kyanite.r1.n1.beat", []byte("tick")); err != nil {
		t.Fatalf("publish: %v", err)
	}

	select {
	case data := <-got:
		if string(data) != "tick" {
			t.Fatalf("received %q, want tick", data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("collector did not receive the authorized publish")
	}
}

// TestPlaneDeniesUnregisteredActor checks that a connection whose NKey is not
// registered is denied by the callout, so the connect fails rather than
// succeeding with no permissions.
//
// Over TCP the client gets the server's "Authorization Violation" at once. Over
// the in-process transport it does not. nats.go sends CONNECT and PING in two
// writes, and the server answers a refused CONNECT with an error before it has
// read the PING. A net.Pipe has no buffer, so both sides block in a write until
// the server's write deadline closes the pipe, and the client sees a closed pipe
// instead of the authorization error. The row for it accepts any error and
// shortens the write deadline, so the test stays fast; it should expect
// nats.ErrAuthorization once nats-server or nats.go stops blocking on the pipe.
func TestPlaneDeniesUnregisteredActor(t *testing.T) {
	tests := []struct {
		name      string
		cfg       natstest.Config
		inProcess bool
		wantErr   error // matched with errors.Is; nil means any error
	}{
		{
			name:    "tcp",
			cfg:     natstest.Config{TCP: true},
			wantErr: nats.ErrAuthorization,
		},
		{
			name:      "in process",
			cfg:       natstest.Config{WriteDeadline: 100 * time.Millisecond},
			inProcess: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, srv := buildPlaneAndServer(t, tt.cfg)

			seed, _, err := auth.GenerateUserKey()
			if err != nil {
				t.Fatalf("GenerateUserKey: %v", err)
			}
			opts := bus.Options{Name: "stranger", NKeySeed: seed, InboxPrefix: "_INBOX_stranger"}
			if tt.inProcess {
				opts.InProcess = srv
			} else {
				opts.URL = srv.ClientURL()
			}
			conn, err := bus.Connect(opts)
			if err == nil {
				conn.Close()
				t.Fatal("unregistered actor was allowed to connect")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("connect error = %v, want %v", err, tt.wantErr)
			}

			// A refusal for any other reason, such as a callout that never
			// answered, must not pass. Shutdown waits for the server's
			// goroutines, so the log is complete when it returns.
			srv.Shutdown()
			srv.WaitForShutdown()
			if !strings.Contains(srv.Logs(), "unknown principal") {
				t.Errorf("the callout did not deny the actor as unknown; server log:\n%s", srv.Logs())
			}
		})
	}
}
