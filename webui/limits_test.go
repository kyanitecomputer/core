package webui_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"

	"src.kyanite.computer/core/webui"
)

// echoAuth returns the requested username unchanged, so a request chooses how
// large its response is.
type echoAuth struct {
	schemav1connect.UnimplementedAuthServiceHandler
}

func (echoAuth) Login(_ context.Context, req *v1.LoginRequest) (*v1.LoginResponse, error) {
	return &v1.LoginResponse{Username: req.GetUsername()}, nil
}

// TestRPCLimits drives the Connect JSON protocol by hand to pin the limits the
// handler sets explicitly: request size, protocol header, call timeout header
// and the response compression threshold.
func TestRPCLimits(t *testing.T) {
	srv := httptest.NewServer(webui.Handler(echoAuth{}, nil))
	t.Cleanup(srv.Close)

	login := func(username string) string {
		b, err := protojson.Marshal(&v1.LoginRequest{Username: username, Password: "x"})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	tests := []struct {
		name         string
		body         string
		header       map[string]string
		wantStatus   int
		wantInBody   string
		wantEncoding string
	}{
		{
			name:       "plain call",
			body:       login("admin"),
			header:     map[string]string{"Connect-Protocol-Version": "1"},
			wantStatus: http.StatusOK,
			wantInBody: `"username":"admin"`,
		},
		{
			name:       "missing protocol version header",
			body:       login("admin"),
			wantStatus: http.StatusBadRequest,
			wantInBody: `"code":"invalid_argument"`,
		},
		{
			name:       "request over the read limit",
			body:       login(strings.Repeat("a", 70<<10)),
			header:     map[string]string{"Connect-Protocol-Version": "1"},
			wantStatus: http.StatusTooManyRequests,
			wantInBody: `"code":"resource_exhausted"`,
		},
		{
			// 10 digits overflows a 32-bit millisecond count; it must not wrap
			// into a past deadline on 386/arm.
			name:       "ten digit timeout does not wrap",
			body:       login("admin"),
			header:     map[string]string{"Connect-Protocol-Version": "1", "Connect-Timeout-Ms": "9999999999"},
			wantStatus: http.StatusOK,
			wantInBody: `"username":"admin"`,
		},
		{
			name:       "small response stays uncompressed",
			body:       login("admin"),
			header:     map[string]string{"Connect-Protocol-Version": "1", "Accept-Encoding": "gzip"},
			wantStatus: http.StatusOK,
		},
		{
			name:         "large response is compressed",
			body:         login(strings.Repeat("a", 4<<10)),
			header:       map[string]string{"Connect-Protocol-Version": "1", "Accept-Encoding": "gzip"},
			wantStatus:   http.StatusOK,
			wantEncoding: "gzip",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/connect/schema.v1.AuthService/Login", strings.NewReader(tt.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			for k, v := range tt.header {
				req.Header.Set(k, v)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body %.200s)", resp.StatusCode, tt.wantStatus, body)
			}
			if got := resp.Header.Get("Content-Encoding"); got != tt.wantEncoding {
				t.Fatalf("Content-Encoding = %q, want %q", got, tt.wantEncoding)
			}
			if tt.wantInBody != "" && !strings.Contains(string(body), tt.wantInBody) {
				t.Fatalf("body %.200s does not contain %s", body, tt.wantInBody)
			}
		})
	}
}
