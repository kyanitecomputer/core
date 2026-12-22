// SPDX-License-Identifier: Apache-2.0 OR MIT

package bus_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"src.kyanite.computer/core/bus"
	"src.kyanite.computer/core/testkit/natstest"
)

func TestServiceEndpointRequestReply(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{})
	c, err := bus.Connect(bus.Options{Name: "svc-host", InProcess: srv})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(c.Close)

	svc, err := c.AddService(bus.ServiceConfig{Name: "greeter", Version: "1.2.3", Description: "greets"})
	if err != nil {
		t.Fatalf("AddService: %v", err)
	}
	t.Cleanup(func() { _ = svc.Stop() })

	err = svc.AddEndpoint(bus.EndpointConfig{
		Name:    "hello",
		Subject: "greeter.hello",
		Handler: func(_ context.Context, req bus.Request) {
			_ = req.Respond(append([]byte("hello "), req.Data()...))
		},
	})
	if err != nil {
		t.Fatalf("AddEndpoint: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := c.Request(ctx, "greeter.hello", []byte("world"))
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if string(resp.Data) != "hello world" {
		t.Fatalf("reply = %q, want %q", resp.Data, "hello world")
	}
}

func TestServiceGroupsAndDiscovery(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{})
	c, err := bus.Connect(bus.Options{Name: "svc-host2", InProcess: srv})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(c.Close)

	svc, err := c.AddService(bus.ServiceConfig{Name: "sensors", Version: "0.1.0"})
	if err != nil {
		t.Fatalf("AddService: %v", err)
	}
	t.Cleanup(func() { _ = svc.Stop() })

	g := svc.Group("sensors")
	if err := g.AddEndpoint(bus.EndpointConfig{
		Name:    "temperature",
		Handler: func(_ context.Context, req bus.Request) { _ = req.Respond([]byte("42")) },
	}); err != nil {
		t.Fatalf("group AddEndpoint: %v", err)
	}

	// The endpoint subject is the group prefix + endpoint name.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := c.Request(ctx, "sensors.temperature", nil)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if string(resp.Data) != "42" {
		t.Fatalf("reply = %q, want 42", resp.Data)
	}

	// Discovery: PING the service on the standard $SRV subject.
	pingResp, err := c.Request(ctx, "$SRV.PING.sensors", nil)
	if err != nil {
		t.Fatalf("PING: %v", err)
	}
	var ping struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal(pingResp.Data, &ping); err != nil {
		t.Fatalf("decode ping: %v", err)
	}
	if ping.Name != "sensors" {
		t.Fatalf("ping name = %q, want sensors", ping.Name)
	}

	// Stats reflect the handled requests.
	stats := svc.Stats()
	if len(stats.Endpoints) == 0 {
		t.Fatal("expected at least one endpoint in stats")
	}
}

func TestServiceValidation(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{})
	c, err := bus.Connect(bus.Options{Name: "svc-host3", InProcess: srv})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(c.Close)

	if _, err := c.AddService(bus.ServiceConfig{}); !errors.Is(err, bus.ErrNoServiceName) {
		t.Fatalf("empty name err = %v, want ErrNoServiceName", err)
	}
	svc, err := c.AddService(bus.ServiceConfig{Name: "v"})
	if err != nil {
		t.Fatalf("AddService: %v", err)
	}
	t.Cleanup(func() { _ = svc.Stop() })

	if err := svc.AddEndpoint(bus.EndpointConfig{Handler: func(context.Context, bus.Request) {}}); !errors.Is(err, bus.ErrNoEndpointName) {
		t.Fatalf("no-name endpoint err = %v, want ErrNoEndpointName", err)
	}
	if err := svc.AddEndpoint(bus.EndpointConfig{Name: "x"}); !errors.Is(err, bus.ErrNoHandler) {
		t.Fatalf("no-handler endpoint err = %v, want ErrNoHandler", err)
	}
}

func TestServiceStopsWithItsConnection(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{})
	for name, end := range map[string]func(*bus.Conn){
		"close": (*bus.Conn).Close,
		"drain": func(c *bus.Conn) { _ = c.Drain() },
	} {
		t.Run(name, func(t *testing.T) {
			c, err := bus.Connect(bus.Options{InProcess: srv})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.Close)
			// The service stops itself before it calls the handler it replaced.
			closed := make(chan struct{})
			c.NATS().SetClosedHandler(func(*nats.Conn) { close(closed) })
			svc, err := c.AddService(bus.ServiceConfig{Name: "greeter"})
			if err != nil {
				t.Fatal(err)
			}
			end(c)
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatal("closed handler not called")
			}
			if !svc.Stopped() {
				t.Error("service still runs")
			}
		})
	}
}
