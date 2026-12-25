// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package static serves the files of a single-page app such as facet, and the
// redirect from HTTP to HTTPS that belongs to it. It needs only the standard
// library: a device that has no use for ConnectRPC and protobuf, which package
// webui brings along, saves megabytes of image.
package static

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
)

const (
	index = "index.html"
	// appDir holds what the build made; the pages of the app are never there.
	appDir = "_app/"
	// immutableDir holds files with a hash of their content in the name.
	immutableDir = appDir + "immutable/"
)

// encodings are the compressed forms of a file that a build may have next to
// it, the best one first.
var encodings = []struct{ name, ext string }{{"br", ".br"}, {"gzip", ".gz"}}

// Handler serves the build of a single-page app, see [New].
type Handler struct {
	assets fs.FS
	files  map[string]*file
	policy string
}

// file is one file of the build, which may be there in several forms.
type file struct {
	name  string
	forms map[string]string // the path by encoding, "" for the plain form
	hash  string            // of the content, for the ETag; "" if immutable
	size  int64             // unpacked, if there is a gzip form
}

// New returns a handler for the files in assets, the output of SvelteKit's
// adapter-static. It fails if there is no index.html.
//
// A path without a file gets index.html if the client asks for a page, as the
// app has pages the server does not know, and 404 otherwise. Files under
// _app/immutable are cached for good, others are checked with their ETag.
//
// A file may be there plain, as .gz and as .br, but not only as .br: a client
// that does not accept gzip gets a file that is only there as .gz unpacked. Such
// a .gz has one member, as build tools write it. The compressed forms have no
// path of their own.
//
// The Content-Security-Policy is the one in the <meta> element of index.html,
// if it has one, with frame-ancestors 'none' added.
func New(assets fs.FS) (*Handler, error) {
	h := &Handler{assets: assets, files: make(map[string]*file)}
	err := fs.WalkDir(assets, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, enc := p, ""
		for _, e := range encodings {
			if plain, ok := strings.CutSuffix(p, e.ext); ok {
				name, enc = plain, e.name
			}
		}
		f := h.files[name]
		if f == nil {
			f = &file{name: name, forms: make(map[string]string)}
			h.files[name] = f
		}
		f.forms[enc] = p
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("static: %w", err)
	}
	for _, f := range h.files {
		if err := h.scan(f); err != nil {
			return nil, fmt.Errorf("static: %s: %w", f.name, err)
		}
	}
	f := h.files[index]
	if f == nil {
		return nil, errors.New("static: no " + index)
	}
	page, err := h.read(f)
	if err != nil {
		return nil, fmt.Errorf("static: %s: %w", index, err)
	}
	h.policy = "frame-ancestors 'none'"
	if p := Policy(page); p != "" {
		h.policy = p + "; " + h.policy
	}
	return h, nil
}

// scan fills in the hash and the size of f.
func (h *Handler) scan(f *file) error {
	_, plain := f.forms[""]
	if _, packed := f.forms["gzip"]; !plain && !packed {
		return errors.New("neither plain nor as gzip")
	}
	for _, enc := range []string{"gzip", "br", ""} {
		p, ok := f.forms[enc]
		if !ok {
			continue
		}
		data, err := fs.ReadFile(h.assets, p)
		if err != nil {
			return err
		}
		if enc == "gzip" {
			// The last 4 bytes of a gzip file are the size of its content.
			if len(data) < 4 {
				return io.ErrUnexpectedEOF
			}
			f.size = int64(binary.LittleEndian.Uint32(data[len(data)-4:]))
		}
		// All forms have the same content, so the hash of one does for all.
		if f.hash == "" && !strings.HasPrefix(f.name, immutableDir) {
			sum := sha256.Sum256(data)
			f.hash = base64.RawURLEncoding.EncodeToString(sum[:16])
		}
	}
	return nil
}

// Policy returns the Content-Security-Policy that page has in a <meta> element,
// in the form that SvelteKit writes it, and "" if there is none.
func Policy(page []byte) string {
	// Packages regexp and html would do this for 0.2 MB of image.
	_, rest, ok := bytes.Cut(page, []byte(`<meta http-equiv="content-security-policy" content="`))
	if !ok {
		return ""
	}
	value, _, _ := bytes.Cut(rest, []byte(`"`))
	unescape := strings.NewReplacer("&quot;", `"`, "&#39;", "'", "&amp;", "&")
	return strings.TrimRight(unescape.Replace(string(value)), "; ")
}

// read returns the plain content of f.
func (h *Handler) read(f *file) ([]byte, error) {
	if p, ok := f.forms[""]; ok {
		return fs.ReadFile(h.assets, p)
	}
	data, err := fs.ReadFile(h.assets, f.forms["gzip"])
	if err != nil {
		return nil, err
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(z)
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("Content-Security-Policy", h.policy)
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("Cross-Origin-Opener-Policy", "same-origin")
	hdr.Set("Cache-Control", "no-cache")

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		hdr.Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	f := h.find(r)
	if f == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.serve(w, r, f); err != nil {
		http.Error(w, "could not read the file", http.StatusInternalServerError)
	}
}

// find returns the file for the path of r, nil if there is none.
func (h *Handler) find(r *http.Request) *file {
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = index
	}
	if f := h.files[name]; f != nil {
		return f
	}
	// Browsers name text/html when they open a page, not for a script, an image
	// or a fetch. The path tells nothing: a page may have a dot in its name.
	page := strings.Contains(strings.Join(r.Header.Values("Accept"), ","), "text/html")
	if !page || strings.HasPrefix(name, appDir) {
		return nil
	}
	return h.files[index]
}

// serve sends f in the best form that r accepts. It fails only as long as
// nothing is sent.
func (h *Handler) serve(w http.ResponseWriter, r *http.Request, f *file) error {
	enc, unpack := f.choose(strings.Join(r.Header.Values("Accept-Encoding"), ","))
	src, err := h.assets.Open(f.forms[enc])
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	var body io.Reader = src
	size := info.Size()
	if unpack {
		size = f.size
		if body, err = gzip.NewReader(src); err != nil {
			return err
		}
		enc = ""
	}

	hdr := w.Header()
	hdr.Add("Vary", "Accept-Encoding")
	if f.hash == "" {
		hdr.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		tag := f.tag(enc)
		hdr.Set("ETag", tag)
		if matches(r.Header.Values("If-None-Match"), tag) {
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
	}
	hdr.Set("Content-Type", contentType(f.name))
	hdr.Set("Content-Length", strconv.FormatInt(size, 10))
	if enc != "" {
		hdr.Set("Content-Encoding", enc)
	}
	if r.Method == http.MethodHead {
		return nil
	}
	_, _ = io.Copy(w, body) // the client went away
	return nil
}

// choose returns the encoding of the form to send to a client with the
// Accept-Encoding header accept, and whether to unpack it first.
func (f *file) choose(accept string) (enc string, unpack bool) {
	for _, e := range encodings {
		if _, ok := f.forms[e.name]; ok && accepts(accept, e.name) {
			return e.name, false
		}
	}
	if _, ok := f.forms[""]; ok {
		return "", false
	}
	return "gzip", true
}

// accepts reports whether an Accept-Encoding header allows the encoding enc.
func accepts(header, enc string) bool {
	star := false
	for part := range strings.SplitSeq(header, ",") {
		name, params, _ := strings.Cut(part, ";")
		ok := true
		if q, found := strings.CutPrefix(strings.ToLower(strings.TrimSpace(params)), "q="); found {
			v, err := strconv.ParseFloat(q, 64)
			ok = err == nil && v > 0
		}
		switch name = strings.TrimSpace(name); {
		case strings.EqualFold(name, enc):
			return ok
		case name == "*":
			star = ok
		}
	}
	return star
}

// tag returns the ETag of f in the encoding enc.
func (f *file) tag(enc string) string {
	if enc != "" {
		return `"` + f.hash + "-" + enc + `"`
	}
	return `"` + f.hash + `"`
}

// matches reports whether one of the If-None-Match headers has tag.
func matches(headers []string, tag string) bool {
	for _, header := range headers {
		for t := range strings.SplitSeq(header, ",") {
			t = strings.TrimSpace(t)
			if t == "*" || strings.TrimPrefix(t, "W/") == tag {
				return true
			}
		}
	}
	return false
}

// contentTypes are spelled out, as package mime reads the files of a system
// that a device does not have.
var contentTypes = map[string]string{
	".css":   "text/css; charset=utf-8",
	".html":  "text/html; charset=utf-8",
	".ico":   "image/x-icon",
	".js":    "text/javascript; charset=utf-8",
	".json":  "application/json",
	".png":   "image/png",
	".svg":   "image/svg+xml",
	".txt":   "text/plain; charset=utf-8",
	".wasm":  "application/wasm",
	".woff2": "font/woff2",
}

func contentType(name string) string {
	if t, ok := contentTypes[path.Ext(name)]; ok {
		return t
	}
	return "application/octet-stream"
}
