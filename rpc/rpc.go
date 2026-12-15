// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package rpc builds the node's ConnectRPC server: the generated services and
// the interceptor chain that wraps every call, independent of how the server is
// reached.
//
// A *connect.Server is transport-agnostic. The same value can be mounted on
// HTTP (webui.NewHandler), called in-process (connectinprocess, used by the
// tests) and, later, served over NATS, so limits and policy that belong to the
// call rather than to a wire live here and not in the transport.
package rpc

import (
	"context"
	"time"

	"connectrpc.com/connect/v2"

	"src.kyanite.computer/schema/gen/go/schema/v1/schemav1connect"
)

// DefaultCallTimeout is the longest any call may run unless Config says
// otherwise.
const DefaultCallTimeout = 30 * time.Second

// Config configures NewServer. The zero value is valid.
type Config struct {
	// CallTimeout caps every call's context. A client deadline only shortens
	// it. Zero means DefaultCallTimeout.
	CallTimeout time.Duration

	// Interceptors wrap every call after the timeout cap, outermost first.
	// They run before the request is decompressed or unmarshaled, so they can
	// reject a call from its headers alone; this is where a per-procedure
	// principal check belongs.
	Interceptors []connect.ServerInterceptor
}

func (c Config) normalize() Config {
	if c.CallTimeout <= 0 {
		c.CallTimeout = DefaultCallTimeout
	}
	return c
}

// Services are the service implementations a node exposes. A nil field leaves
// that service unregistered, so its procedures answer Unimplemented.
type Services struct {
	Auth schemav1connect.AuthServiceHandler
}

// NewServer returns a connect.Server with the interceptors from cfg and the
// services in svc registered.
func NewServer(cfg Config, svc Services) *connect.Server {
	cfg = cfg.normalize()
	interceptors := make([]connect.ServerInterceptor, 0, 1+len(cfg.Interceptors))
	interceptors = append(interceptors, capCallTimeout(cfg.CallTimeout))
	interceptors = append(interceptors, cfg.Interceptors...)

	server := connect.NewServer(interceptors...)
	if svc.Auth != nil {
		schemav1connect.RegisterAuthServiceHandler(server, svc.Auth)
	}
	return server
}

// capCallTimeout cancels the call context after d.
func capCallTimeout(d time.Duration) connect.ServerInterceptor {
	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			ctx, cancel := context.WithTimeout(ctx, d)
			defer cancel()
			return next(ctx, spec, stream)
		}
	}
}
