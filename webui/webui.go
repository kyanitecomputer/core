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
// TODO(#27): migrate the HTTP serving layer from net/http to lneto-native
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

	"src.kyanite.computer/core/rpc"
	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// connectBase is the same-origin base path the facet SPA calls ConnectRPC on
// (facet-backend-contract §3.1: /api/connect/schema.v1.<Service>/<Method>).
const connectBase = "/api/connect"

// Limits on what one RPC may cost the device, applied where the server is
// mounted on HTTP. The auth messages are tiny, so a small read limit stops a
// client from making the device buffer megabytes, and an ARM core without
// caches should not gzip responses that fit in one packet. The call timeout cap
// is a property of the call, not of HTTP, and lives in rpc.Config.
const (
	// maxRequestBytes is the largest request message a handler accepts
	// (connecthttp's own default is 4 MiB); larger ones fail with
	// ResourceExhausted before any handler runs. The NATS transport uses the
	// same limit.
	maxRequestBytes = rpc.DefaultMaxRequestBytes
	// compressMinBytes is the smallest response message that is compressed.
	compressMinBytes = 1 << 10
)

// HTTP server timeouts shared by every listener. They also cover the SPA
// assets, so WriteTimeout leaves room for a slow link to fetch them.
const (
	serverReadTimeout  = 30 * time.Second
	serverWriteTimeout = 2 * time.Minute
	serverIdleTimeout  = 2 * time.Minute
)

// newHTTPServer returns a server for h with the shared timeouts.
func newHTTPServer(h http.Handler) *http.Server {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
	}
	if !http2Compiled {
		// Until golang/go#84268: the server offers h2 in ALPN even when
		// the build left HTTP/2 out, and h2 clients then hang.
		srv.Protocols = new(http.Protocols)
		srv.Protocols.SetHTTP1(true)
	}
	return srv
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

// mountRPC serves server's procedures on mux under prefix over the Connect
// protocol, with the HTTP limits above.
func mountRPC(mux *http.ServeMux, prefix string, server *connect.Server) {
	connecthttp.Mount(prefixMux{mux: mux, prefix: prefix}, server,
		connecthttp.WithReadMaxBytes(maxRequestBytes),
		connecthttp.WithCompressMinBytes(compressMinBytes),
		connecthttp.WithRequireConnectProtocolHeader(),
	)
}

// newServer returns the RPC server for the AuthService implementation auth; a
// nil auth registers no service.
func newServer(auth schemav1connect.AuthServiceHandler) *connect.Server {
	return rpc.NewServer(rpc.Config{}, rpc.Register(schemav1connect.RegisterAuthServiceHandler, auth))
}

// Mux builds the management HTTP handler for the AuthService implementation
// auth, mounted at the root. The embedded SPA and additional services are added
// as the core grows.
func Mux(auth schemav1connect.AuthServiceHandler) *http.ServeMux {
	mux := http.NewServeMux()
	mountRPC(mux, "", newServer(auth))
	return mux
}

// Handler builds the full same-origin management surface for the AuthService
// implementation auth (nil mounts no service): see [NewHandler]. This is the
// handler cairn and vein serve over TLS on :443.
func Handler(auth schemav1connect.AuthServiceHandler, assets fs.FS) http.Handler {
	return NewHandler(newServer(auth), assets)
}

// NewHandler serves server over the Connect protocol under /api/connect and the
// facet SPA (when assets is non-nil) for everything outside /api/; unmatched
// paths 404 without assets. Build server with [rpc.NewServer]; the same server can be
// served on other transports at the same time.
func NewHandler(server *connect.Server, assets fs.FS) http.Handler {
	mux := http.NewServeMux()
	mountRPC(mux, connectBase, server)
	if assets != nil {
		mux.Handle("/", SPAHandler(assets))
		mux.HandleFunc("/api/", http.NotFound)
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
