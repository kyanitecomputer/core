// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package natsrpc carries unary ConnectRPC calls over NATS, so the services a
// node registers on its [connect.Server] (see core/rpc) are reachable for
// internal callers without HTTP: the same handlers, the same interceptors, the
// same errors. [New] serves a server on a [bus.Conn]; [NewTransport] is the
// [connect.Transport] that lets generated clients call it.
//
//	srv, err := natsrpc.New(conn, rpcServer, natsrpc.DefaultConfig())
//	// run srv under supervision, e.g. operator.Permanent(srv)
//
//	client := schemav1connect.NewAuthServiceClient(
//		connect.NewClient(natsrpc.NewTransport(conn.NATS(), natsrpc.DefaultConfig())))
//
// Only unary procedures are served. A streaming procedure answers
// Unimplemented; streams belong on plain publish/subscribe subjects.
//
// # Wire format
//
// A procedure "/pkg.Service/Method" is the NATS request subject
// "<Prefix>.pkg.Service.Method"; the server subscribes once per service, on
// "<Prefix>.pkg.Service.*", so a call to an unknown method of a known service
// answers Unimplemented as it does over HTTP, while a call to an unknown
// service has no responder and fails with Unavailable. Access control can be
// granted per procedure with a publish permission on its subject.
//
// The request body is one message in the codec named by the Content-Type
// header: "application/proto" (the default when the header is absent) or
// "application/json". Request headers other than the reserved ones below are
// the call's metadata (connect.CallInfo.RequestHeader). The reserved headers
// are Content-Type, Content-Encoding (only "identity" is accepted; nothing is
// compressed), Connect-Timeout-Ms (the client's remaining time in
// milliseconds, at most ten digits, with the meaning it has over HTTP) and
// every header that starts with Nats- or Connect-.
//
// A success reply carries the response message in the codec of the request,
// the response headers, and the response trailers as headers prefixed
// "Trailer-", as the Connect protocol does for unary calls over HTTP. A failure
// carries the Connect error JSON ({"code", "message", "details"}) as the body,
// the code in the Nats-Service-Error-Code header and the message in
// Nats-Service-Error (the nats micro error headers), plus the same headers and
// trailers. As over HTTP, only an error a handler
// built with connect.NewError keeps its code, message and details; any other
// error becomes Unknown with no message, and a cause is never sent.
//
// # Limits
//
// A request larger than [Config.MaxRequestBytes] fails with ResourceExhausted
// before it is queued or decoded. A reply that does not fit in the NATS
// max_payload fails with ResourceExhausted. Every call runs under the cap of
// rpc.Config.CallTimeout, shortened by the client's deadline; a call that
// waits in the queue for longer than its deadline is not run. The transport
// never retries: core NATS is at-most-once, and a handler that has started
// cannot be recalled when its client gives up.
//
// # Identity
//
// A header a client publishes can be forged, so the transport never takes
// identity from request headers. The one trusted source is the Nats-Request-Info
// header that nats-server adds to requests that cross a service import with
// "share: true" (it overwrites any client-supplied value there). Where it is
// present, [ServerInfo.RequestInfo] holds it; an interceptor reads it with
// [InfoFromContext]. The header never appears in the call's request metadata.
package natsrpc

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectproto"

	"src.kyanite.computer/core/rpc"
)

// Defaults of [Config].
const (
	// DefaultPrefix is the subject prefix of the procedures.
	DefaultPrefix = "rpc"
	// DefaultServiceName is the name the server reports on $SRV discovery.
	DefaultServiceName = "rpc"
	// DefaultWorkers is the number of calls a server runs at once.
	DefaultWorkers = 4
	// DefaultQueueSize is the number of requests that may wait for a worker.
	DefaultQueueSize = 16
)

// Errors reported for a malformed [Config] or procedure.
var (
	// ErrBadPrefix is returned when Config.Prefix is not a plain subject.
	ErrBadPrefix = errors.New("natsrpc: prefix must be dot-separated tokens without wildcards or spaces")
	// ErrBadProcedure is returned when a procedure cannot be a subject.
	ErrBadProcedure = errors.New(`natsrpc: procedure must look like "/package.Service/Method" with plain tokens`)
	// ErrClosed is returned by Start after the server has been closed.
	ErrClosed = errors.New("natsrpc: server closed")
)

// Config configures a [Server] and a [Transport]; each reads the fields it
// needs. Start from [DefaultConfig]; [New] and [NewTransport] normalize it.
type Config struct {
	// Prefix is the subject prefix of every procedure: the procedure
	// "/pkg.Service/Method" is "<Prefix>.pkg.Service.Method". A node sets one
	// that identifies it, for example "kyanite.<node>.rpc". Server and client
	// must agree. Empty means DefaultPrefix.
	Prefix string

	// ServiceName is the name of the nats micro service that carries the
	// endpoints, as $SRV.INFO reports it (server). It must consist of letters,
	// digits, '-' and '_'. Empty means DefaultServiceName.
	ServiceName string
	// Version is the micro service version (server). Empty means "0.0.0".
	Version string
	// QueueGroup is the queue group of the endpoints (server), so instances
	// that serve the same prefix share the calls. Empty keeps the micro
	// default.
	QueueGroup string
	// Workers is the number of calls the server runs at once (server). Each is
	// a supervised child, so a call that blocks holds one worker, not the
	// subscription. Zero means DefaultWorkers.
	Workers int
	// QueueSize is the number of requests that may wait for a worker (server).
	// A request that finds the queue full fails with Unavailable. Zero means
	// DefaultQueueSize.
	QueueSize int
	// MaxRequestBytes is the largest request body the server accepts (server).
	// Zero means rpc.DefaultMaxRequestBytes, the limit of the HTTP mount.
	MaxRequestBytes int
	// Logger receives the panics of handlers and the supervisor's events
	// (server). Nil means slog.Default().
	Logger *slog.Logger
	// Codecs are the codecs the server accepts, by Content-Type
	// "application/<name>" (server). The first is the default for a request
	// without a Content-Type, and the client's default codec. Empty means the
	// binary protobuf codec and the JSON codec.
	Codecs []connect.Codec

	// Codec encodes the requests of the client (client). Nil means the first of
	// Codecs.
	Codec connect.Codec
	// CallTimeout bounds a call whose context has no deadline (client), so a
	// request that no server answers cannot wait forever. Zero means
	// rpc.DefaultCallTimeout.
	CallTimeout time.Duration
}

// DefaultConfig returns the default configuration.
func DefaultConfig() Config {
	var c Config
	c.Normalize()
	return c
}

// Normalize fills unset fields with defaults. It is idempotent.
func (c *Config) Normalize() {
	if c.Prefix == "" {
		c.Prefix = DefaultPrefix
	}
	if c.ServiceName == "" {
		c.ServiceName = DefaultServiceName
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Workers <= 0 {
		c.Workers = DefaultWorkers
	}
	if c.QueueSize <= 0 {
		c.QueueSize = DefaultQueueSize
	}
	if c.MaxRequestBytes <= 0 {
		c.MaxRequestBytes = rpc.DefaultMaxRequestBytes
	}
	if len(c.Codecs) == 0 {
		c.Codecs = []connect.Codec{connectproto.NewBinaryCodec(), connectproto.NewJSONCodec()}
	}
	if c.Codec == nil {
		c.Codec = c.Codecs[0]
	}
	if c.CallTimeout <= 0 {
		c.CallTimeout = rpc.DefaultCallTimeout
	}
}

// validate reports a prefix that is not a subject.
func (c Config) validate() error {
	if !validTokens(c.Prefix) {
		return fmt.Errorf("%w: %q", ErrBadPrefix, c.Prefix)
	}
	return nil
}

// validTokens reports whether s is one or more dot-separated, non-empty tokens
// of printable characters that carry no meaning in a subject.
func validTokens(s string) bool {
	if s == "" {
		return false
	}
	for tok := range strings.SplitSeq(s, ".") {
		if tok == "" || tok == "*" || tok == ">" {
			return false
		}
		for _, r := range tok {
			if r <= ' ' || r == '*' || r == '>' || r == 0x7f {
				return false
			}
		}
	}
	return true
}

// splitProcedure splits "/pkg.Service/Method" into "pkg.Service" and "Method".
// Both must be valid subject tokens.
func splitProcedure(procedure string) (service, method string, err error) {
	rest, ok := strings.CutPrefix(procedure, "/")
	if ok {
		service, method, ok = strings.Cut(rest, "/")
	}
	if !ok || !validTokens(service) || !validTokens(method) || strings.ContainsAny(method, "./") {
		return "", "", fmt.Errorf("%w: %q", ErrBadProcedure, procedure)
	}
	return service, method, nil
}

// subject returns the request subject of procedure.
func (c Config) subject(procedure string) (string, error) {
	service, method, err := splitProcedure(procedure)
	if err != nil {
		return "", err
	}
	return c.Prefix + "." + service + "." + method, nil
}

// serviceSubject returns the subject the server subscribes to for service.
func (c Config) serviceSubject(service string) string {
	return c.Prefix + "." + service + ".*"
}

// procedure returns the procedure a request subject stands for.
func (c Config) procedure(subject string) (string, bool) {
	rest, ok := strings.CutPrefix(subject, c.Prefix+".")
	if !ok {
		return "", false
	}
	i := strings.LastIndexByte(rest, '.')
	if i <= 0 || i == len(rest)-1 {
		return "", false
	}
	return "/" + rest[:i] + "/" + rest[i+1:], true
}
