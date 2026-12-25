// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package static

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// Redirect returns a handler for port 80 that sends GET and HEAD requests to the
// same path over HTTPS on port 443. Anything else gets 403: a client that sent a
// password in clear text should fail and not be helped along.
//
// The redirect is temporary and not stored, or browsers would keep it after the
// web UI is turned off. It goes to the host that the client asked for, or to the
// address of the connection if that is not a valid name or address.
func Redirect() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "use https", http.StatusForbidden)
			return
		}
		host := validHost(r.Host)
		if host == "" {
			host = localHost(r)
		}
		if host == "" {
			http.Error(w, "use https", http.StatusBadRequest)
			return
		}
		// A "#" is part of the query here, but would end it in the Location.
		query := strings.ReplaceAll(r.URL.RawQuery, "#", "%23")
		to := url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: query, ForceQuery: r.URL.ForceQuery}
		if !strings.HasPrefix(to.Path, "/") { // "GET *" and "GET http:x"
			to.Path, to.RawPath = "/", ""
		}
		w.Header().Set("Location", to.String())
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
}

// validHost returns the host of a Host header for a URL, without the port, and
// "" if it is neither a host name nor an address.
func validHost(header string) string {
	host := header
	if h, _, err := net.SplitHostPort(header); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return addrHost(a)
	}
	name := strings.TrimSuffix(host, ".")
	if len(name) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || strings.Trim(label, hostChars) != "" {
			return ""
		}
	}
	return host
}

const hostChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

// localHost returns the address that the connection of r came in on.
func localHost(r *http.Request) string {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return ""
	}
	a, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return ""
	}
	return addrHost(a.Addr())
}

// addrHost returns a as the host of a URL. A zone means nothing to others.
func addrHost(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		return "[" + a.String() + "]"
	}
	return a.String()
}
