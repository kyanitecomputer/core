// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package natsrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/micro"

	"src.kyanite.computer/core/bus"
	"src.kyanite.computer/core/service"
	"src.kyanite.computer/core/supervise"
)

// Server serves the unary procedures of a connect.Server over NATS. Construct
// one with [New], then run it with Start, usually under supervision: it is a
// [service.Service].
type Server struct {
	cfg    Config
	conn   *bus.Conn
	rpc    *connect.Server
	specs  map[string]connect.Spec
	codecs []connect.Codec
	svc    *bus.Service
	queue  chan *call

	// mu orders closing against queueing, so a request is either answered by a
	// worker, or refused, or drained by Start when it stops.
	mu     sync.Mutex
	closed bool
}

var _ service.Service = (*Server)(nil)

// call is one accepted request waiting for, or held by, a worker.
type call struct {
	req       bus.Request
	procedure string
	spec      connect.Spec
	codec     connect.Codec
	info      *connect.CallInfo
	deadline  time.Time // zero when the client sent no timeout
}

// New registers the unary procedures of server on conn as a nats micro
// service, with one endpoint per service, so they show up in $SRV.INFO. The
// subscriptions are live when New returns; calls queue until Start runs the
// workers. A server without procedures is valid.
//
// Build server with rpc.NewServer, so every call runs under its call timeout
// cap and interceptors.
func New(conn *bus.Conn, server *connect.Server, cfg Config) (*Server, error) {
	cfg.Normalize()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	s := &Server{
		cfg:    cfg,
		conn:   conn,
		rpc:    server,
		specs:  map[string]connect.Spec{},
		codecs: slices.Clone(cfg.Codecs),
		queue:  make(chan *call, cfg.QueueSize),
	}

	methods := map[string][]string{} // service -> methods, in registration order
	var order []string
	for spec := range server.Specs() {
		service, method, err := splitProcedure(spec.Procedure)
		if err != nil {
			return nil, err
		}
		s.specs[spec.Procedure] = spec
		if _, ok := methods[service]; !ok {
			order = append(order, service)
		}
		methods[service] = append(methods[service], method)
	}

	svc, err := conn.AddService(bus.ServiceConfig{
		Name:        cfg.ServiceName,
		Version:     cfg.Version,
		Description: "ConnectRPC over NATS",
		QueueGroup:  cfg.QueueGroup,
	})
	if err != nil {
		return nil, err
	}
	s.svc = svc
	codecNames := make([]string, len(s.codecs))
	for i, c := range s.codecs {
		codecNames[i] = c.Name()
	}
	for _, name := range order {
		err := svc.AddEndpoint(bus.EndpointConfig{
			Name:    strings.ReplaceAll(name, ".", "_"),
			Subject: cfg.serviceSubject(name),
			Metadata: map[string]string{
				"codecs":  strings.Join(codecNames, ","),
				"methods": strings.Join(methods[name], ","),
			},
			Handler: s.accept,
		})
		if err != nil {
			_ = svc.Stop()
			return nil, err
		}
	}
	if err := conn.NATS().Flush(); err != nil { // the server has the subscriptions before callers look for them
		_ = svc.Stop()
		return nil, fmt.Errorf("natsrpc: flush: %w", err)
	}
	return s, nil
}

// Name returns the supervision name of the server.
func (s *Server) Name() string { return "natsrpc" }

// Service returns the micro service that carries the endpoints, for its Info
// and Stats. Calls count in its statistics only until they are queued; the
// result of a queued call is not seen by it.
func (s *Server) Service() *bus.Service { return s.svc }

// Start runs the workers, each a supervised child, until ctx is cancelled, then
// closes the server: no new request is accepted, and those still waiting are
// answered with Unavailable. It returns nil on cancellation, ErrClosed if the
// server was closed before, and the supervisor's error if the workers fail
// for good, in which case the server stays open and Start may run again.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return ErrClosed
	}

	supCfg := supervise.DefaultConfig()
	supCfg.Logger = s.cfg.Logger
	sup, err := supervise.New(s.Name(), supCfg)
	if err != nil {
		return err
	}
	for i := range s.cfg.Workers {
		err := sup.Add(supervise.Spec{
			Name:    fmt.Sprintf("worker-%d", i),
			Start:   s.work,
			Restart: supervise.Permanent,
		})
		if err != nil {
			return err
		}
	}
	err = sup.Run(ctx)
	if ctx.Err() == nil {
		return err
	}
	return s.Close()
}

// Close stops accepting requests, answers those that wait for a worker with
// Unavailable and stops the micro service. It is idempotent.
func (s *Server) Close() error {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.mu.Unlock()
	if already {
		return nil
	}
	err := s.svc.Stop()
	for {
		select {
		case c := <-s.queue:
			s.fail(c, connect.NewError(connect.CodeUnavailable, "server is shutting down"))
		default:
			return err
		}
	}
}

// work runs calls from the queue until ctx is cancelled.
func (s *Server) work(ctx context.Context) error {
	for ctx.Err() == nil { // not a select: a stopping worker must leave what is queued to Close
		select {
		case <-ctx.Done():
		case c := <-s.queue:
			s.run(ctx, c)
		}
	}
	return nil
}

// accept validates a request on the subscription's goroutine, which is not
// free to wait, and queues it for a worker. A request that cannot be served is
// refused here, through the micro request, so $SRV.STATS counts it.
func (s *Server) accept(_ context.Context, req bus.Request) {
	received := time.Now()
	if req.Reply() == "" {
		return // nobody to answer, and a call nobody can learn the result of is not run
	}
	procedure, ok := s.cfg.procedure(req.Subject())
	if !ok {
		s.refuse(req, connect.Errorf(connect.CodeUnimplemented, "subject %q is not a procedure", req.Subject()))
		return
	}
	if len(req.Data()) > s.cfg.MaxRequestBytes {
		s.refuse(req, connect.Errorf(connect.CodeResourceExhausted, "request message is larger than the limit of %d bytes", s.cfg.MaxRequestBytes))
		return
	}

	info := &connect.CallInfo{
		Protocol:         connect.ProtocolNameConnect,
		RequestEncoding:  encodingIdentity,
		ResponseEncoding: encodingIdentity,
	}
	meta := readRequestHeader(info.RequestHeader(), nats.Header(req.Headers()))
	if meta.encoding != "" && meta.encoding != encodingIdentity {
		s.refuse(req, connect.Errorf(connect.CodeUnimplemented, "unknown compression %q: supported encodings are %s", meta.encoding, encodingIdentity))
		return
	}
	codec, ok := codecFor(s.codecs, meta.contentType)
	if !ok {
		s.refuse(req, connect.Errorf(connect.CodeInvalidArgument, "unsupported content type %q", meta.contentType))
		return
	}
	info.Codec = codec.Name()

	c := &call{req: req, procedure: procedure, codec: codec, info: info}
	if meta.timeout != "" {
		d, err := parseTimeout(meta.timeout)
		if err != nil {
			s.refuse(req, err)
			return
		}
		c.deadline = received.Add(d)
	}
	if spec, ok := s.specs[procedure]; ok {
		if spec.StreamType != connect.StreamTypeUnary {
			s.refuse(req, connect.Errorf(connect.CodeUnimplemented, "%s is a %s procedure and NATS carries unary calls only", procedure, spec.StreamType))
			return
		}
		c.spec = spec
	} else {
		// Let the server answer for a procedure it does not know: it may have
		// an unknown-procedure handler.
		c.spec = connect.Spec{Procedure: procedure, StreamType: connect.StreamTypeUnary}
	}
	info.Spec = c.spec
	info.TransportInfo = newServerInfo(req.Subject(), meta.requestInfo)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		s.refuse(req, connect.NewError(connect.CodeUnavailable, "server is shutting down"))
		return
	}
	select {
	case s.queue <- c:
	default:
		s.refuse(req, connect.NewError(connect.CodeUnavailable, "server is busy"))
	}
}

// refuse answers req with err without running it.
func (s *Server) refuse(req bus.Request, err *connect.Error) {
	h, body := errorMessage(err)
	_ = req.Error(h.Get(headerErrorCode), h.Get(headerError), body, micro.WithHeaders(micro.Headers(h)))
}

// fail answers a queued call with err without running it.
func (s *Server) fail(c *call, err *connect.Error) {
	h, body := errorMessage(err)
	_ = s.publish(c.req.Reply(), h, body)
}

// publish sends a reply. A failure to send, a closed connection, has nobody to
// be reported to.
func (s *Server) publish(reply string, h nats.Header, body []byte) error {
	return s.conn.NATS().PublishMsg(&nats.Msg{Subject: reply, Header: h, Data: body})
}

// run executes c and answers it.
func (s *Server) run(ctx context.Context, c *call) {
	if !c.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, c.deadline)
		defer cancel()
	}
	stream := &serverStream{ctx: ctx, codec: c.codec, request: c.req.Data(), info: c.info}
	var err error
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = ctxErr // out of time while queued, or the server is stopping
	} else {
		err = s.dispatch(ctx, c, stream)
	}
	if err == nil && !stream.sent {
		err = connect.NewError(connect.CodeInternal, "handler returned no response")
	}

	h := nats.Header{}
	writeResponseHeader(h, c.info)
	if err != nil {
		eh, body := errorMessage(scrub(ctx, err))
		maps.Copy(h, eh)
		_ = s.publish(c.req.Reply(), h, body)
		return
	}
	h.Set(headerContentType, contentTypePrefix+c.codec.Name())
	if perr := s.publish(c.req.Reply(), h, stream.response.Bytes()); perr != nil {
		s.publishFailed(c, perr)
	}
}

// publishFailed answers a call whose response could not be sent.
func (s *Server) publishFailed(c *call, err error) {
	switch {
	case errors.Is(err, nats.ErrMaxPayload):
		s.fail(c, connect.NewError(connect.CodeResourceExhausted, "response message is larger than the NATS message size limit"))
	case errors.Is(err, nats.ErrBadHeaderMsg):
		s.fail(c, connect.NewError(connect.CodeInternal, "response header is not valid"))
	}
}

// dispatch calls the connect.Server, turning a panic in a handler into an
// Internal error so one bug answers one caller and does not stop the worker.
func (s *Server) dispatch(ctx context.Context, c *call, stream *serverStream) (err error) {
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Logger.Error("natsrpc: panic in handler", "procedure", c.procedure, "panic", r, "stack", string(debug.Stack()))
			err = connect.NewError(connect.CodeInternal, "")
		}
	}()
	return s.rpc.Call(ctx, c.procedure, c.info, stream)
}

// serverStream is the connect.ServerStream of a unary call: one request that
// is decoded on the first Receive, one response encoded on Send.
type serverStream struct {
	ctx      context.Context
	codec    connect.Codec
	request  []byte
	info     *connect.CallInfo
	received bool
	sent     bool
	response bytes.Buffer
}

func (s *serverStream) Receive(dst any) error {
	if s.received {
		return io.EOF
	}
	s.received = true
	if err := s.codec.UnmarshalRead(s.ctx, bytes.NewReader(s.request), dst); err != nil {
		return codecError(connect.CodeInvalidArgument, "unmarshal request", err)
	}
	s.info.ReceiveStats = connect.MessageStats{Size: len(s.request)}
	return nil
}

// SendHeaders does nothing: the headers go out with the single response.
func (s *serverStream) SendHeaders() error { return nil }

func (s *serverStream) Send(msg any) error {
	if s.sent {
		return connect.NewError(connect.CodeInternal, "a unary procedure sent more than one response")
	}
	s.sent = true
	if err := s.codec.MarshalWrite(s.ctx, &s.response, msg); err != nil {
		return codecError(connect.CodeInternal, "marshal response", err)
	}
	s.info.SendStats = connect.MessageStats{Size: s.response.Len()}
	return nil
}

// ServerInfo is the connect.CallInfo.TransportInfo of a call that arrived over
// NATS. Read it from an interceptor or handler with [InfoFromContext].
type ServerInfo struct {
	// Subject is the subject the request was published on.
	Subject string
	// RequestInfo is the identity nats-server vouches for, or nil when the
	// request carried none (see the package documentation). Nil is not
	// "anonymous": it means nothing is known, and a policy that needs an
	// identity must deny the call.
	RequestInfo *RequestInfo
}

// RequestInfo is the part of nats-server's Nats-Request-Info header an
// authorizer needs: who the server says sent the request. With the auth
// callout, Name and Tags are the principal and the role and session the callout
// put in the user's claims.
type RequestInfo struct {
	Account string   `json:"acc,omitempty"`
	User    string   `json:"user,omitempty"`
	Name    string   `json:"name,omitempty"`
	NameTag string   `json:"name_tag,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	Kind    string   `json:"kind,omitempty"`
	ID      uint64   `json:"id,omitempty"`
}

func newServerInfo(subject, requestInfo string) *ServerInfo {
	info := &ServerInfo{Subject: subject}
	if requestInfo != "" {
		var ri RequestInfo
		if err := json.Unmarshal([]byte(requestInfo), &ri); err == nil {
			info.RequestInfo = &ri
		}
	}
	return info
}

// InfoFromContext returns the NATS details of the call whose context ctx is. It
// reports false for a call that did not arrive over NATS.
func InfoFromContext(ctx context.Context) (*ServerInfo, bool) {
	call, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return nil, false
	}
	info, ok := call.TransportInfo.(*ServerInfo)
	return info, ok
}
