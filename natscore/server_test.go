package natscore_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"src.kyanite.computer/core/natscore"
	"src.kyanite.computer/core/testkit/natstest"
)

// TestStartAcceptsClient tests Start itself, so it starts the server by hand
// instead of with natstest.
func TestStartAcceptsClient(t *testing.T) {
	opts := natscore.Options(t.TempDir())
	opts.Host = "127.0.0.1"
	opts.Port = -1
	opts.Websocket.Port = 0
	opts.NoLog = true

	srv, err := natscore.Start(opts)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(srv.Shutdown)

	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatalf("nats.Connect() error = %v", err)
	}
	nc.Close()
}

// TestOptionsLimits checks that a client may use the limits the server
// advertises.
func TestOptionsLimits(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{})
	t.Run("message of the maximum size", func(t *testing.T) {
		nc := srv.Connect(t)
		sub, err := nc.SubscribeSync("big")
		if err != nil {
			t.Fatal(err)
		}
		if err := nc.Flush(); err != nil {
			t.Fatal(err)
		}
		pub := srv.Connect(t)
		if err := pub.Publish("big", make([]byte, pub.MaxPayload())); err != nil {
			t.Fatal(err)
		}
		if _, err := sub.NextMsg(5 * time.Second); err != nil {
			t.Errorf("message not delivered: %v", err)
		}
	})
	t.Run("long token", func(t *testing.T) {
		srv.Connect(t, nats.Token(strings.Repeat("a", 2048)))
	})
}

func TestScreeJetStreamStore(t *testing.T) {
	srv := natstest.Start(t, natstest.Config{Scree: true})
	nc := srv.Connect(t)

	js, err := nc.JetStream()
	if err != nil {
		t.Fatalf("JetStream() error = %v", err)
	}
	resp, err := nc.Request("$JS.API.STREAM.CREATE.TEST", []byte(`{"name":"TEST","subjects":["test"],"storage":"scree"}`), time.Second)
	if err != nil {
		t.Fatalf("create stream request error = %v", err)
	}
	var createResp struct {
		Error *struct {
			Code        int    `json:"code"`
			Description string `json:"description"`
		} `json:"error"`
	}
	if err := json.Unmarshal(resp.Data, &createResp); err != nil {
		t.Fatalf("decode create stream response: %v", err)
	}
	if createResp.Error != nil {
		t.Fatalf("create stream error = %d %s", createResp.Error.Code, createResp.Error.Description)
	}
	if _, err := js.Publish("test", []byte("hello")); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}
	msg, err := js.GetMsg("TEST", 1)
	if err != nil {
		t.Fatalf("GetMsg() error = %v", err)
	}
	if string(msg.Data) != "hello" {
		t.Fatalf("GetMsg() data = %q, want %q", string(msg.Data), "hello")
	}
}
