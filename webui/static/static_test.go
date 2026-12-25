// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package static

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"testing/fstest"
)

const (
	page   = `<!doctype html><meta http-equiv="content-security-policy" content="default-src &#39;none&#39;; script-src 'self'"><p>app`
	asHTML = "text/html,application/xhtml+xml,*/*;q=0.8" // what a browser sends to open a page
)

func pack(t *testing.T, s string) *fstest.MapFile {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return &fstest.MapFile{Data: b.Bytes()}
}

func testAssets(t *testing.T) fstest.MapFS {
	return fstest.MapFS{
		"index.html.gz":                  pack(t, page),
		"theme.js":                       {Data: []byte("theme")},
		"theme.js.br":                    {Data: []byte("BR")},
		"theme.js.gz":                    pack(t, "theme"),
		"logo.png":                       {Data: []byte("png")},
		"_app/immutable/bundle.a1.js.gz": pack(t, "bundle"),
	}
}

func newHandler(t *testing.T) *Handler {
	t.Helper()
	h, err := New(testAssets(t))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, method, target string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPaths(t *testing.T) {
	h := newHandler(t)
	for _, tt := range []struct {
		name, method, path, accept string
		status                     int
		body                       string // of a 200
	}{
		{"root", "GET", "/", "", 200, page},
		{"index by name", "GET", "/index.html", "", 200, page},
		{"file", "GET", "/logo.png", "image/*", 200, "png"},
		{"page of the app", "GET", "/nodes/abc", asHTML, 200, page},
		{"page with a dot in its name", "GET", "/nodes/bmc.example.org", asHTML, 200, page},
		{"path outside the root", "GET", "/../theme.js", "", 200, "theme"},
		{"fetch of an unknown path", "GET", "/nodes/abc", "*/*", 404, ""},
		{"no Accept", "GET", "/nodes/abc", "", 404, ""},
		{"script of an older build", "GET", "/_app/immutable/bundle.b2.js", "*/*", 404, ""},
		{"the same, opened as a page", "GET", "/_app/immutable/bundle.b2.js", asHTML, 404, ""},
		{"compressed form by name", "GET", "/theme.js.gz", "*/*", 404, ""},
		{"directory", "GET", "/_app", "*/*", 404, ""},
		{"POST", "POST", "/", asHTML, 405, ""},
		{"OPTIONS", "OPTIONS", "/", "", 405, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var header []string
			if tt.accept != "" {
				header = []string{"Accept", tt.accept}
			}
			w := do(h, tt.method, tt.path, header...)
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d", w.Code, tt.status)
			}
			if tt.status == http.StatusOK && w.Body.String() != tt.body {
				t.Errorf("body = %q, want %q", w.Body, tt.body)
			}
			if tt.status == http.StatusMethodNotAllowed && w.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("Allow = %q", w.Header().Get("Allow"))
			}
		})
	}
}

func TestEncodings(t *testing.T) {
	h := newHandler(t)
	for _, tt := range []struct{ path, accept, want string }{
		{"/theme.js", "gzip, deflate, br, zstd", "br"},
		{"/theme.js", "gzip", "gzip"},
		{"/theme.js", "br;q=0, gzip;q=0.5", "gzip"},
		{"/theme.js", "br; q=0.0, *", "gzip"},
		{"/theme.js", "*", "br"},
		{"/theme.js", "*;q=0", ""},
		{"/theme.js", "brotli", ""},
		{"/theme.js", "", ""},
		{"/", "br", ""},
		{"/", "GZIP", "gzip"},
		{"/", "gzip;q=0", ""},
		{"/logo.png", "gzip, br", ""},
		{"/_app/immutable/bundle.a1.js", "", ""},
	} {
		t.Run(tt.path+" "+tt.accept, func(t *testing.T) {
			w := do(h, "GET", tt.path, "Accept-Encoding", tt.accept)
			if got := w.Header().Get("Content-Encoding"); w.Code != 200 || got != tt.want {
				t.Fatalf("status %d, encoding %q, want %q", w.Code, got, tt.want)
			}
			if got := w.Header().Get("Vary"); got != "Accept-Encoding" {
				t.Errorf("Vary = %q", got)
			}
			if got := w.Header().Get("Content-Length"); got != strconv.Itoa(w.Body.Len()) {
				t.Errorf("Content-Length = %s of %d bytes", got, w.Body.Len())
			}
			head := do(h, "HEAD", tt.path, "Accept-Encoding", tt.accept)
			if head.Body.Len() != 0 {
				t.Errorf("HEAD has a body")
			}
			for k := range w.Header() {
				if head.Header().Get(k) != w.Header().Get(k) {
					t.Errorf("HEAD: %s = %q, GET has %q", k, head.Header().Get(k), w.Header().Get(k))
				}
			}
		})
	}
}

func TestCaching(t *testing.T) {
	h := newHandler(t)
	w := do(h, "GET", "/_app/immutable/bundle.a1.js")
	if got := w.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("hashed file: Cache-Control = %q", got)
	}
	if got := w.Header().Get("ETag"); got != "" {
		t.Errorf("hashed file: ETag = %q", got)
	}

	seen := map[string]string{}
	for _, enc := range []string{"", "gzip", "br"} {
		w := do(h, "GET", "/theme.js", "Accept-Encoding", enc)
		tag := w.Header().Get("ETag")
		if got := w.Header().Get("Cache-Control"); got != "no-cache" || tag == "" {
			t.Fatalf("Cache-Control = %q, ETag = %q", got, tag)
		}
		if other, ok := seen[tag]; ok {
			t.Errorf("%q and %q have the same ETag", enc, other)
		}
		seen[tag] = enc
		for _, match := range []string{tag, "W/" + tag, `"x", ` + tag, "*"} {
			w := do(h, "GET", "/theme.js", "Accept-Encoding", enc, "If-None-Match", match)
			if w.Code != http.StatusNotModified || w.Body.Len() != 0 || w.Header().Get("ETag") != tag {
				t.Errorf("If-None-Match %s: status %d, %d bytes", match, w.Code, w.Body.Len())
			}
		}
		if w := do(h, "GET", "/theme.js", "Accept-Encoding", enc, "If-None-Match", `"x"`); w.Code != 200 {
			t.Errorf("another ETag: status %d", w.Code)
		}
	}
	if a, b := do(h, "GET", "/").Header().Get("ETag"), do(h, "GET", "/theme.js").Header().Get("ETag"); a == b {
		t.Error("two files have the same ETag")
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := newHandler(t)
	for _, target := range []string{"/", "/theme.js", "/gone"} {
		w := do(h, "GET", target)
		for k, want := range map[string]string{
			"Content-Security-Policy":    "default-src 'none'; script-src 'self'; frame-ancestors 'none'",
			"X-Content-Type-Options":     "nosniff",
			"Referrer-Policy":            "no-referrer",
			"Cross-Origin-Opener-Policy": "same-origin",
		} {
			if got := w.Header().Get(k); got != want {
				t.Errorf("%s: %s = %q, want %q", target, k, got, want)
			}
		}
	}

	// A build without a policy is still not shown in a frame.
	h, err := New(fstest.MapFS{"index.html": {Data: []byte("<p>app")}})
	if err != nil {
		t.Fatal(err)
	}
	if got := do(h, "GET", "/").Header().Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
		t.Errorf("without a policy: %q", got)
	}
}

func TestNewRefusesBrokenBuilds(t *testing.T) {
	for name, assets := range map[string]fstest.MapFS{
		"empty":        {},
		"no index":     {"theme.js": {Data: []byte("x")}},
		"no real gzip": {"index.html.gz": {Data: []byte("not gzip")}},
		"cut short":    {"index.html": {Data: []byte("x")}, "a.js.gz": {Data: []byte("x")}},
		"only brotli":  {"index.html": {Data: []byte("x")}, "a.js.br": {Data: []byte("x")}},
	} {
		if _, err := New(assets); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
