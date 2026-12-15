// Package webui serves the management HTTP surface shared by the Kyanite device
// runtimes (vein, cairn): the ConnectRPC services (auth, users, …) and, in time,
// the embedded facet single-page app.
//
// Transport note: serving currently uses the standard library net/http server
// on top of TamaGo's net.SocketFunc, which routes through the lneto TCP/IP
// stack on bare metal. The ConnectRPC services (connect-go v2) are mounted on
// the mux with connecthttp.Mount and the auth/user RPCs are unary, so HTTP/1.1
// is sufficient.
//
// TODO(lneto): migrate the HTTP serving layer from net/http to lneto-native
// (httpraw) once the ConnectRPC-over-lneto path is hardened, so the whole
// networking stack is lneto end to end.
package webui

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// connectBase is the same-origin base path the facet SPA calls ConnectRPC on
// (facet-backend-contract §3.1: /api/connect/schema.v1.<Service>/<Method>).
const connectBase = "/api/connect"

// limits bounds what one RPC may cost the device. The defaults suit a BMC: the
// auth messages are tiny, so a small read limit stops a client from making the
// device buffer megabytes, and an ARM core without caches should not gzip
// responses that fit in one packet.
type limits struct {
	// maxRequestBytes is the largest request message a handler accepts
	// (connecthttp's own default is 4 MiB); larger ones fail with
	// ResourceExhausted before any handler runs.
	maxRequestBytes int
	// compressMinBytes is the smallest response message that is compressed.
	compressMinBytes int
	// callTimeout caps every call. A client deadline (Connect-Timeout-Ms)
	// only shortens it.
	callTimeout time.Duration
}

var defaultLimits = limits{
	maxRequestBytes:  64 << 10,
	compressMinBytes: 1 << 10,
	callTimeout:      30 * time.Second,
}

// HTTP server timeouts shared by every listener. They also cover the SPA
// assets, so WriteTimeout leaves room for a slow link to fetch them.
const (
	serverReadTimeout  = 30 * time.Second
	serverWriteTimeout = 2 * time.Minute
	serverIdleTimeout  = 2 * time.Minute
)

// newHTTPServer returns a server for h with the shared timeouts.
func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
	}
}

// capCallTimeout is a server interceptor that cancels the call context after d.
func capCallTimeout(d time.Duration) connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			ctx, cancel := context.WithTimeout(ctx, d)
			defer cancel()
			return next(ctx, spec, stream)
		}
	}
}

// prefixMux mounts connecthttp routes under prefix, stripping it again before
// the request reaches the Connect handler.
type prefixMux struct {
	mux    *http.ServeMux
	prefix string
}

func (m prefixMux) Handle(pattern string, h http.Handler) {
	m.mux.Handle(m.prefix+pattern, http.StripPrefix(m.prefix, h))
}

// mountConnect registers the ConnectRPC services on mux under prefix.
func mountConnect(mux *http.ServeMux, prefix string, auth schemav1connect.AuthServiceHandler, l limits) {
	server := connect.NewServer(capCallTimeout(l.callTimeout))
	if auth != nil {
		schemav1connect.RegisterAuthServiceHandler(server, auth)
	}
	connecthttp.Mount(prefixMux{mux: mux, prefix: prefix}, server,
		connecthttp.WithReadMaxBytes(l.maxRequestBytes),
		connecthttp.WithCompressMinBytes(l.compressMinBytes),
		connecthttp.WithRequireConnectProtocolHeader(),
	)
}

// Mux builds the management HTTP handler. It mounts the provided ConnectRPC
// service handlers; the embedded SPA and additional services are added as the
// core grows.
func Mux(auth schemav1connect.AuthServiceHandler) *http.ServeMux {
	mux := http.NewServeMux()
	mountConnect(mux, "", auth, defaultLimits)
	return mux
}

// Handler builds the full same-origin management surface: the ConnectRPC
// AuthService under /api/connect and the facet SPA (when assets is non-nil) for
// everything else. Either argument may be nil (no auth mounted / no SPA, in
// which case unmatched paths 404). This is the handler cairn and vein serve
// over TLS on :443.
func Handler(auth schemav1connect.AuthServiceHandler, assets fs.FS) http.Handler {
	return newHandler(auth, assets, defaultLimits)
}

func newHandler(auth schemav1connect.AuthServiceHandler, assets fs.FS, l limits) http.Handler {
	mux := http.NewServeMux()
	mountConnect(mux, connectBase, auth, l)
	if assets != nil {
		mux.Handle("/", SPAHandler(assets))
	}
	return mux
}

// ListenAndServe serves h on the given TCP port until ctx is cancelled. On bare
// metal the listener is provided by the lneto stack via net.SocketFunc; on a
// host it is an ordinary kernel socket.
func ListenAndServe(ctx context.Context, port uint16, h http.Handler) error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("webui: listen :%d: %w", port, err)
	}

	srv := newHTTPServer(h)
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("webui: serve: %w", err)
	}
	return nil
}
