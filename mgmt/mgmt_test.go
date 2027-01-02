// SPDX-License-Identifier: Apache-2.0 OR MIT

package mgmt_test

import (
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"src.kyanite.computer/core/auth"
	"src.kyanite.computer/core/bus"
	"src.kyanite.computer/core/mgmt"
)

func TestPlaneBootstrapAndLocalMessaging(t *testing.T) {
	t.Run("with a RAM store", func(t *testing.T) {
		testLocalMessaging(t, mgmt.Config{StoreDir: t.TempDir(), RAMStoreSize: 8 * 1024 * 1024}, true)
	})
	t.Run("without JetStream", func(t *testing.T) { testLocalMessaging(t, mgmt.Config{}, false) })
}

func testLocalMessaging(t *testing.T, cfg mgmt.Config, jetStream bool) {
	t.Helper()
	pb := auth.NewPolicy().DenySystem()
	pb.Capability("beat.publish").Publish("kyanite.{domain}.{device}.beat")
	pb.Capability("beat.collect").Subscribe("kyanite.{domain}.{device}.beat")
	policy, err := pb.Build()
	if err != nil {
		t.Fatalf("policy build: %v", err)
	}

	cfg.Domain, cfg.Device, cfg.Policy = "r1", "n1", policy
	plane, err := mgmt.Start(cfg)
	if err != nil {
		t.Fatalf("mgmt.Start: %v", err)
	}
	t.Cleanup(func() { plane.Server().Shutdown() })
	if got := plane.Server().JetStreamEnabled(); got != jetStream {
		t.Errorf("JetStreamEnabled = %v, want %v", got, jetStream)
	}

	collector, err := plane.ConnectLocal("collector", "beat.collect")
	if err != nil {
		t.Fatalf("ConnectLocal collector: %v", err)
	}
	t.Cleanup(collector.Close)

	got := make(chan []byte, 1)
	if _, err := collector.Subscribe("kyanite.r1.n1.beat", func(m *nats.Msg) { got <- m.Data }); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	sensor, err := plane.ConnectLocal("sensor", "beat.publish")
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
		t.Fatal("authorized message not delivered through the management plane")
	}
}

// TestNoCapability: an actor that only listens, or has no capability at all, may
// publish nothing.
func TestNoCapability(t *testing.T) {
	pb := auth.NewPolicy().DenySystem()
	pb.Capability("listen").Subscribe("kyanite.{domain}.{device}.>")
	policy, err := pb.Build()
	if err != nil {
		t.Fatal(err)
	}
	plane, err := mgmt.Start(mgmt.Config{Domain: "r1", Device: "n1", Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { plane.Server().Shutdown() })
	listener, err := plane.ConnectLocal("listener", "listen")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(listener.Close)
	got := make(chan string, 3)
	if _, err := listener.Subscribe("kyanite.r1.n1.>", func(m *nats.Msg) { got <- m.Subject }); err != nil {
		t.Fatal(err)
	}
	if err := listener.NATS().Flush(); err != nil {
		t.Fatal(err)
	}
	nobody, err := plane.ConnectLocal("nobody")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nobody.Close)
	for _, c := range []*bus.Conn{listener, nobody} {
		if err := c.Publish("kyanite.r1.n1.beat", nil); err != nil {
			t.Fatal(err)
		}
		// What was sent before the answer to a flush has been delivered.
		if err := errors.Join(c.NATS().Flush(), listener.NATS().Flush()); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case s := <-got:
		t.Errorf("a message on %s got through", s)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestStartRequiresPolicy(t *testing.T) {
	if _, err := mgmt.Start(mgmt.Config{}); err == nil {
		t.Fatal("expected error without policy")
	}
}

func TestStartRejectsStoreWithoutDirectory(t *testing.T) {
	policy, err := auth.NewPolicy().DenySystem().Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgmt.Start(mgmt.Config{Policy: policy, RAMStoreSize: 1 << 20}); err == nil {
		t.Fatal("expected error for a RAM store without a directory")
	}
}

func TestStartDeniesUnregisteredActor(t *testing.T) {
	pb := auth.NewPolicy().DenySystem()
	policy, err := pb.Build()
	if err != nil {
		t.Fatalf("policy build: %v", err)
	}
	plane, err := mgmt.Start(mgmt.Config{Policy: policy, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("mgmt.Start: %v", err)
	}
	t.Cleanup(func() { plane.Server().Shutdown() })

	// A key the plane never registered is refused with an authorization
	// error, and promptly: the server's write deadline is two seconds, so a
	// refusal that waited for it would show as a pipe error instead.
	seed, _, err := auth.GenerateUserKey()
	if err != nil {
		t.Fatalf("GenerateUserKey: %v", err)
	}
	conn, err := bus.Connect(bus.Options{Name: "stranger", InProcess: plane.Server(), NKeySeed: seed})
	if err == nil {
		conn.Close()
		t.Fatal("unregistered actor was allowed to connect")
	}
	if !errors.Is(err, nats.ErrAuthorization) {
		t.Fatalf("connect error = %v, want %v", err, nats.ErrAuthorization)
	}
}
