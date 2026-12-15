package webui

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// blockingAuth parks Login until the call context ends.
type blockingAuth struct {
	schemav1connect.UnimplementedAuthServiceHandler
}

func (blockingAuth) Login(ctx context.Context, _ *v1.LoginRequest) (*v1.LoginResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestCallTimeout(t *testing.T) {
	tests := []struct {
		name       string
		callCap    time.Duration
		clientWait time.Duration
	}{
		{name: "server cap ends a call without a client deadline", callCap: 50 * time.Millisecond, clientWait: 0},
		{name: "server cap shortens a longer client deadline", callCap: 50 * time.Millisecond, clientWait: time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := defaultLimits
			l.callTimeout = tt.callCap
			srv := httptest.NewServer(newHandler(blockingAuth{}, nil, l))
			t.Cleanup(srv.Close)
			client := schemav1connect.NewAuthServiceClient(connect.NewClient(
				connecthttp.NewTransport(srv.Client(), srv.URL+connectBase),
			))

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if tt.clientWait > 0 {
				var cancelClient context.CancelFunc
				ctx, cancelClient = context.WithTimeout(ctx, tt.clientWait)
				defer cancelClient()
			}
			start := time.Now()
			_, err := client.Login(ctx, &v1.LoginRequest{Username: "admin", Password: "admin"})
			if got := connect.CodeOf(err); got != connect.CodeDeadlineExceeded {
				t.Fatalf("code = %v (err %v), want DeadlineExceeded", got, err)
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Fatalf("call took %v, want about the %v cap", took, tt.callCap)
			}
		})
	}
}
