package webui_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"

	"src.kyanite.computer/core/webui"
)

// stubAuth is a placeholder AuthService used to prove the ConnectRPC transport
// end to end. The real implementation (NATS JWT/NKey auth callout) replaces it
// in core/auth.
type stubAuth struct {
	schemav1connect.UnimplementedAuthServiceHandler
}

func (stubAuth) Login(_ context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	if req.GetUsername() != "admin" || req.GetPassword() != "admin" {
		return nil, connect.NewError(connect.CodeUnauthenticated, "invalid credentials")
	}
	return &v1.LoginResponse{
		AccessToken: "spike-token",
		ExpiresAt:   timestamppb.New(time.Now().Add(time.Hour)),
		Username:    "admin",
		Role:        v1.UserRole_USER_ROLE_ADMIN,
	}, nil
}

// TestAuthLoginOverHTTP proves a real ConnectRPC AuthService round-trip through
// the webui mux served over net/http (the same path that runs over lneto on
// bare metal).
func TestAuthLoginOverHTTP(t *testing.T) {
	srv := httptest.NewServer(webui.Mux(stubAuth{}))
	t.Cleanup(srv.Close)

	client := schemav1connect.NewAuthServiceClient(connect.NewClient(
		connecthttp.NewTransport(srv.Client(), srv.URL),
	))

	tests := []struct {
		name     string
		password string
		wantCode connect.Code
	}{
		{name: "valid credentials", password: "admin"},
		{name: "wrong password", password: "wrong", wantCode: connect.CodeUnauthenticated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := client.Login(context.Background(), &v1.LoginRequest{
				Username: "admin",
				Password: tt.password,
			})
			if tt.wantCode != 0 {
				if got := connect.CodeOf(err); got != tt.wantCode {
					t.Fatalf("Login() code = %v (err %v), want %v", got, err, tt.wantCode)
				}
				return
			}
			if err != nil {
				t.Fatalf("Login() error = %v", err)
			}
			if got := resp.GetUsername(); got != "admin" {
				t.Fatalf("Login() username = %q, want admin", got)
			}
			if resp.GetAccessToken() == "" {
				t.Fatal("Login() returned empty access token")
			}
			if got := resp.GetRole(); got != v1.UserRole_USER_ROLE_ADMIN {
				t.Fatalf("Login() role = %v, want ADMIN", got)
			}
		})
	}
}
