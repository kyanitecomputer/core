// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package static

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func redirect(method, host string, target *url.URL, local net.Addr) *httptest.ResponseRecorder {
	r := &http.Request{Method: method, Host: host, URL: target, Header: http.Header{}}
	if local != nil {
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, local))
	}
	w := httptest.NewRecorder()
	Redirect().ServeHTTP(w, r)
	return w
}

func TestRedirect(t *testing.T) {
	local := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 80}
	for _, tt := range []struct{ host, target, want string }{
		{"bmc.example.org", "/nodes?x=1", "https://bmc.example.org/nodes?x=1"},
		{"bmc:80", "/", "https://bmc/"},
		{"bmc_1.", "/a%2Fb", "https://bmc_1./a%2Fb"},
		{"[2001:db8::1]:80", "/", "https://[2001:db8::1]/"},
		{"[2001:db8::1]", "/", "https://[2001:db8::1]/"},
		{"192.0.2.7:8080", "/", "https://192.0.2.7/"},
		{"", "/", "https://192.0.2.1/"},
		{`a\b`, "/", "https://192.0.2.1/"},
		{"user@evil.example", "/", "https://192.0.2.1/"},
		{"a..b", "/", "https://192.0.2.1/"},
		{strings.Repeat("a", 64), "/", "https://192.0.2.1/"},
		{strings.Repeat("a.", 127), "/", "https://" + strings.Repeat("a.", 127) + "/"},
		{strings.Repeat("a.", 127) + "a", "/", "https://192.0.2.1/"},
		{"bmc", "/nodes?", "https://bmc/nodes?"},
		{"bmc", "/?a=#%", "https://bmc/?a=%23%"},
		{"bmc", "//evil.example/x", "https://bmc//evil.example/x"},
		{"bmc", "http://evil.example/x", "https://bmc/x"},
		{"bmc", "http:evil.example", "https://bmc/"},
	} {
		t.Run(tt.host+" "+tt.target, func(t *testing.T) {
			u, err := url.ParseRequestURI(tt.target)
			if err != nil {
				t.Fatal(err)
			}
			w := redirect("GET", tt.host, u, local)
			if got := w.Header().Get("Location"); w.Code != http.StatusTemporaryRedirect || got != tt.want {
				t.Errorf("status %d, Location %q, want %q", w.Code, got, tt.want)
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q", got)
			}
		})
	}

	root := &url.URL{Path: "/"}
	v6 := &net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 80, Zone: "eth0"}
	if got := redirect("GET", "", root, v6).Header().Get("Location"); got != "https://[fe80::1]/" {
		t.Errorf("over IPv6: Location %q", got)
	}
	if w := redirect("GET", "", root, nil); w.Code != http.StatusBadRequest {
		t.Errorf("no host at all: status %d", w.Code)
	}
}

func TestRedirectOnlyReads(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT"} {
		w := redirect(method, "bmc", &url.URL{Path: "/redfish/v1/SessionService/Sessions"}, nil)
		if w.Code != http.StatusForbidden || w.Header().Get("Location") != "" {
			t.Errorf("%s: status %d, Location %q", method, w.Code, w.Header().Get("Location"))
		}
	}
	if w := redirect("HEAD", "bmc", &url.URL{Path: "/"}, nil); w.Code != http.StatusTemporaryRedirect {
		t.Errorf("HEAD: status %d", w.Code)
	}
}

// FuzzRedirect checks that a redirect leads to the host of the request or to the
// address of the connection, whatever the request says.
func FuzzRedirect(f *testing.F) {
	f.Add("bmc:80", "/a?b=c")
	f.Add("[fe80::1%25eth0]:80", "//x")
	f.Add("a@b", "http:x")
	f.Add("a\r\nb", "*")
	f.Add("0", "/?#%")
	f.Fuzz(func(t *testing.T, host, target string) {
		u, err := url.ParseRequestURI(target)
		if err != nil {
			t.Skip()
		}
		w := redirect("GET", host, u, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 80})
		to, err := url.Parse(w.Header().Get("Location"))
		if err != nil || strings.ContainsAny(w.Header().Get("Location"), "\r\n") {
			t.Fatalf("Location %q: %v", w.Header().Get("Location"), err)
		}
		if to.Scheme != "https" || to.User != nil || to.Port() != "" || !strings.HasPrefix(to.Path, "/") {
			t.Fatalf("Location %q", to)
		}
		name := to.Hostname()
		if name != "192.0.2.1" && net.ParseIP(name) == nil && !strings.HasPrefix(host, name) && !strings.HasPrefix(host, "["+name) {
			t.Fatalf("host %q leads to %q", host, name)
		}
	})
}
