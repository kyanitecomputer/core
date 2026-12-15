// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package rpc builds the node's ConnectRPC server: the services registered on
// it and the interceptor chain that wraps every call, independent of how the
// server is reached.
//
// A *connect.Server is transport-agnostic. The same value can be mounted on
// HTTP (webui.NewHandler), served over NATS (bus/natsrpc) and called
// in-process (connectinprocess, used by the tests), so limits and policy that
// belong to the call rather than to a wire live here and not in the transport.
// The package does not know the services: the caller passes a [Registrar] for
// each, so it does not link the generated code of those it leaves out.
package rpc

import (
	"context"
	"time"

	"connectrpc.com/connect/v2"
)

// DefaultCallTimeout is the longest any call may run unless Config says
// otherwise.
const DefaultCallTimeout = 30 * time.Second

// DefaultMaxRequestBytes is the largest request message the transports accept
// unless they are told otherwise. The messages of the node's services are
// small, and a limit keeps a client from making the device buffer megabytes.
const DefaultMaxRequestBytes = 64 << 10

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

// Registrar adds the procedures of one service to a server. Build one with
// [Register] from the Register<Service>Handler function that the generated
// code provides for each service.
type Registrar func(*connect.Server)

// Register returns the Registrar that serves svc with the generated function
// register:
//
//	rpc.NewServer(cfg, rpc.Register(schemav1connect.RegisterAuthServiceHandler, auth))
//
// A nil svc leaves the service unregistered, so its procedures answer
// Unimplemented. Go infers H from register only when svc already has that
// type; for a concrete implementation, name the type or write the Registrar as
// a function literal:
//
//	rpc.Register[schemav1connect.AuthServiceHandler](schemav1connect.RegisterAuthServiceHandler, impl)
func Register[H any](register func(*connect.Server, H), svc H) Registrar {
	return func(server *connect.Server) {
		if any(svc) == nil {
			return
		}
		register(server, svc)
	}
}

// NewServer returns a connect.Server with the interceptors from cfg and the
// services of the registrars registered, in order. A nil Registrar is skipped.
// Registering the same procedure twice panics, as connect.Server.Register does.
func NewServer(cfg Config, registrars ...Registrar) *connect.Server {
	cfg = cfg.normalize()
	interceptors := make([]connect.ServerInterceptor, 0, 1+len(cfg.Interceptors))
	interceptors = append(interceptors, capCallTimeout(cfg.CallTimeout))
	interceptors = append(interceptors, cfg.Interceptors...)

	server := connect.NewServer(interceptors...)
	for _, register := range registrars {
		if register != nil {
			register(server)
		}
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
