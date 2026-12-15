// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package natsrpc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/nats-io/nats.go"
)

// Transport is a connect.Transport that sends unary calls over NATS, so a
// generated client works against a [Server] unchanged. It keeps no state per
// call and is safe for concurrent use.
type Transport struct {
	nc  *nats.Conn
	cfg Config
}

var _ connect.Transport = (*Transport)(nil)

// NewTransport returns a transport that calls over nc, which a bus.Conn
// provides with its NATS method. A streaming procedure fails with
// Unimplemented.
func NewTransport(nc *nats.Conn, cfg Config) *Transport {
	cfg.Normalize()
	return &Transport{nc: nc, cfg: cfg}
}

// NewClientStream implements [connect.Transport].
func (t *Transport) NewClientStream(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
	if spec.StreamType != connect.StreamTypeUnary {
		return nil, connect.Errorf(connect.CodeUnimplemented, "%s is a %s procedure and NATS carries unary calls only", spec.Procedure, spec.StreamType).WithRemote()
	}
	subject, err := t.cfg.subject(spec.Procedure)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err.Error()).WithRemote()
	}
	info, ok := connect.CallInfoForClientContext(ctx)
	if !ok {
		_, info = connect.NewClientContext(ctx) // not reachable through connect.Client, which attaches one
	}
	info.Spec = spec
	info.Protocol = connect.ProtocolNameConnect
	info.Codec = t.cfg.Codec.Name()
	info.RequestEncoding = encodingIdentity
	info.ResponseEncoding = encodingIdentity
	return &clientStream{t: t, ctx: ctx, subject: subject, info: info}, nil
}

// clientStream is the connect.ClientStream of a unary call. Send encodes the
// request; the round trip happens on the first Receive.
type clientStream struct {
	t       *Transport
	ctx     context.Context
	subject string
	info    *connect.CallInfo

	request  []byte
	sent     bool
	finished bool
	end      error // what Receive reports from then on: the call's error, or io.EOF
}

// SendHeaders does nothing: the headers go out with the request.
func (s *clientStream) SendHeaders() error { return nil }

func (s *clientStream) Send(msg any) error {
	if s.sent {
		return connect.NewError(connect.CodeInternal, "a unary procedure sent more than one request").WithRemote()
	}
	s.sent = true
	var buf bytes.Buffer
	if err := s.t.cfg.Codec.MarshalWrite(s.ctx, &buf, msg); err != nil {
		return codecError(connect.CodeInternal, "marshal request", err).WithRemote()
	}
	s.request = buf.Bytes()
	s.info.SendStats = connect.MessageStats{Size: len(s.request)}
	return nil
}

func (s *clientStream) CloseSend() error { return nil }

// Close ends the call. A request in flight is not recalled: NATS has no way to
// cancel it, so the server finishes it and its reply is dropped.
func (s *clientStream) Close() error { return nil }

// Receive performs the call on its first use and reads the response into dst;
// the next call reports io.EOF, the end of the stream.
func (s *clientStream) Receive(dst any) error {
	if s.finished {
		return s.end
	}
	s.finished = true
	s.end = io.EOF
	if !s.sent {
		s.end = connect.NewError(connect.CodeInternal, "a unary procedure received before it sent its request").WithRemote()
		return s.end
	}
	if err := s.roundTrip(dst); err != nil {
		s.end = err
		return err
	}
	return nil
}

func (s *clientStream) roundTrip(dst any) error {
	ctx := s.ctx
	deadline, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.t.cfg.CallTimeout)
		defer cancel()
		deadline, _ = ctx.Deadline()
	}

	msg := &nats.Msg{Subject: s.subject, Header: nats.Header{}, Data: s.request}
	writeRequestHeader(msg.Header, s.info.RequestHeader())
	msg.Header.Set(headerContentType, contentTypePrefix+s.t.cfg.Codec.Name())
	if timeout := formatTimeout(time.Until(deadline)); timeout != "" {
		msg.Header.Set(headerTimeout, timeout)
	}

	reply, err := s.t.nc.RequestMsgWithContext(ctx, msg)
	if err != nil {
		return s.requestError(err)
	}
	readResponseHeader(s.info, reply.Header)
	if reply.Header.Get(headerErrorCode) != "" {
		return decodeError(reply.Header, reply.Data)
	}
	if ct := reply.Header.Get(headerContentType); ct != "" {
		if _, ok := codecFor([]connect.Codec{s.t.cfg.Codec}, ct); !ok {
			return connect.Errorf(connect.CodeInternal, "unexpected response content type %q", ct).WithRemote()
		}
	}
	if err := s.t.cfg.Codec.UnmarshalRead(ctx, bytes.NewReader(reply.Data), dst); err != nil {
		return codecError(connect.CodeInternal, "unmarshal response", err).WithRemote()
	}
	s.info.ReceiveStats = connect.MessageStats{Size: len(reply.Data)}
	return nil
}

// requestError maps the failure of the NATS request to a Connect error. All of
// them are the client's own outcome of the call, so they are marked remote.
func (s *clientStream) requestError(err error) error {
	var code connect.Code
	var msg string
	switch {
	case errors.Is(err, context.Canceled):
		code, msg = connect.CodeCanceled, err.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, nats.ErrTimeout):
		code, msg = connect.CodeDeadlineExceeded, err.Error()
	case errors.Is(err, nats.ErrNoResponders):
		code, msg = connect.CodeUnavailable, "no server answers "+s.subject
	case errors.Is(err, nats.ErrMaxPayload):
		code, msg = connect.CodeResourceExhausted, "request is larger than the NATS message size limit"
	case errors.Is(err, nats.ErrBadHeaderMsg):
		code, msg = connect.CodeInvalidArgument, "request header is not valid"
	case errors.Is(err, nats.ErrConnectionClosed), errors.Is(err, nats.ErrDisconnected), errors.Is(err, nats.ErrConnectionDraining):
		code, msg = connect.CodeUnavailable, err.Error()
	default:
		code, msg = connect.CodeUnknown, err.Error()
	}
	return connect.NewError(code, msg).WithCause(err).WithRemote()
}
