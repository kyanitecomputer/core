package webui

import (
	"io/fs"
	"log/slog"
	"net/http"

	"src.kyanite.computer/core/webui/static"
)

// SPAHandler serves the build of a single-page app from assets, see
// [static.New]. If the files cannot be served, every request gets 500 and the
// log has the reason.
func SPAHandler(assets fs.FS) http.Handler {
	h, err := static.New(assets)
	if err != nil {
		slog.Error("web UI files unusable", "err", err)
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "the web UI is not available", http.StatusInternalServerError)
		})
	}
	return h
}

// RedirectHandler returns the handler for port 80 while TLS is on 443, see
// [static.Redirect].
func RedirectHandler() http.Handler { return static.Redirect() }
