// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package natsrpc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/micro"
)

// Header names of the wire format, in canonical form.
const (
	headerContentType     = "Content-Type"
	headerContentEncoding = "Content-Encoding"
	headerTimeout         = "Connect-Timeout-Ms"
	headerRequestInfo     = "Nats-Request-Info"
	headerErrorCode       = micro.ErrorCodeHeader
	headerError           = micro.ErrorHeader
	trailerPrefix         = "Trailer-"
	contentTypePrefix     = "application/"
	contentTypeJSON       = contentTypePrefix + connect.CodecNameJSON
	encodingIdentity      = connect.CompressionNameIdentity
)

// maxTimeoutDigits is the longest Connect-Timeout-Ms value, as in the Connect
// protocol. Ten digits do not fit a 32-bit int.
const maxTimeoutDigits = 10

// reserved reports whether key (canonical) belongs to the transport and is not
// call metadata.
func reserved(key string) bool {
	switch key {
	case headerContentType, headerContentEncoding:
		return true
	}
	return strings.HasPrefix(key, "Nats-") || strings.HasPrefix(key, "Connect-") || strings.HasPrefix(key, trailerPrefix)
}

// requestMeta is what the headers of a request say.
type requestMeta struct {
	contentType string
	encoding    string
	timeout     string
	requestInfo string
}

// readRequestHeader copies the metadata of src into dst, dropping the reserved
// headers, and returns the values of those the server acts on. NATS header
// keys are case sensitive and connect.Header's are not, so keys are
// canonicalized here: a client may be the nats CLI.
func readRequestHeader(dst *connect.Header, src nats.Header) requestMeta {
	var m requestMeta
	for k, vs := range src {
		key := textproto.CanonicalMIMEHeaderKey(k)
		var first string
		if len(vs) > 0 {
			first = vs[0]
		}
		switch key {
		case headerContentType:
			m.contentType = first
		case headerContentEncoding:
			m.encoding = first
		case headerTimeout:
			m.timeout = first
		case headerRequestInfo:
			m.requestInfo = first
		default:
			if reserved(key) {
				continue
			}
			for _, v := range vs {
				dst.Add(key, v)
			}
		}
	}
	return m
}

// writeRequestHeader copies the metadata of src into dst, skipping the
// reserved headers.
func writeRequestHeader(dst nats.Header, src *connect.Header) {
	for k, vs := range src.All() {
		if !reserved(k) {
			dst[k] = vs
		}
	}
}

// writeResponseHeader writes the response headers and trailers of info into
// dst, skipping the reserved headers.
func writeResponseHeader(dst nats.Header, info *connect.CallInfo) {
	writeRequestHeader(dst, info.ResponseHeader())
	for k, vs := range info.ResponseTrailer().All() {
		dst[trailerPrefix+k] = vs
	}
}

// readResponseHeader splits the headers of a reply into the response headers
// and the trailers of info.
func readResponseHeader(info *connect.CallInfo, src nats.Header) {
	for k, vs := range src {
		key := textproto.CanonicalMIMEHeaderKey(k)
		if trailer, ok := strings.CutPrefix(key, trailerPrefix); ok {
			for _, v := range vs {
				info.ResponseTrailer().Add(trailer, v)
			}
			continue
		}
		if reserved(key) {
			continue
		}
		for _, v := range vs {
			info.ResponseHeader().Add(key, v)
		}
	}
}

// parseTimeout parses a Connect-Timeout-Ms value: milliseconds, at most ten
// digits.
func parseTimeout(s string) (time.Duration, *connect.Error) {
	if len(s) == 0 || len(s) > maxTimeoutDigits {
		return 0, connect.Errorf(connect.CodeInvalidArgument, "parse timeout: %q is not 1 to %d digits", s, maxTimeoutDigits)
	}
	var ms int64 // an int64, since ten digits overflow a 32-bit int
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, connect.Errorf(connect.CodeInvalidArgument, "parse timeout: %q has non-digit characters", s)
		}
		ms = ms*10 + int64(r-'0')
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// formatTimeout encodes d as a Connect-Timeout-Ms value, or "" when it needs
// more than ten digits.
func formatTimeout(d time.Duration) string {
	s := strconv.FormatInt(max(int64(d/time.Millisecond), 1), 10)
	if len(s) > maxTimeoutDigits {
		return ""
	}
	return s
}

// codecFor returns the codec a Content-Type names: the first of codecs when
// the header is absent.
func codecFor(codecs []connect.Codec, contentType string) (connect.Codec, bool) {
	if contentType == "" {
		return codecs[0], true
	}
	mediaType, _, _ := strings.Cut(contentType, ";")
	name, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(mediaType)), contentTypePrefix)
	if !ok {
		return nil, false
	}
	for _, c := range codecs {
		if c.Name() == name {
			return c, true
		}
	}
	return nil, false
}

// errorJSON is the body of a failed reply: the Connect error JSON.
type errorJSON struct {
	Code    string       `json:"code,omitempty"`
	Message string       `json:"message,omitempty"`
	Details []detailJSON `json:"details,omitempty"`
}

type detailJSON struct {
	Type  string          `json:"type"`
	Value string          `json:"value"`
	Debug json.RawMessage `json:"debug,omitempty"`
}

// errorMessage encodes err as a failed reply: its headers (the error headers
// only; the caller adds the rest) and body. The message is the one a handler
// wrote on purpose; the cause is never encoded.
func errorMessage(err *connect.Error) (nats.Header, []byte) {
	body := errorJSON{Code: err.Code().String(), Message: err.Message()}
	for _, d := range err.Details() {
		body.Details = append(body.Details, detailJSON{
			Type:  d.Type,
			Value: connect.EncodeBinaryHeader(d.Value),
			Debug: d.Debug,
		})
	}
	data, merr := json.Marshal(body)
	if merr != nil {
		// A detail's Debug was not JSON. The code and message still go out.
		body.Details = nil
		data, _ = json.Marshal(body)
	}
	desc := err.Message()
	if desc == "" {
		desc = body.Code // micro requires a description
	}
	return nats.Header{
		headerContentType: {contentTypeJSON},
		headerErrorCode:   {body.Code},
		headerError:       {desc},
	}, data
}

// decodeError builds the client's error from a failed reply.
func decodeError(h nats.Header, data []byte) *connect.Error {
	var code connect.Code
	if err := code.UnmarshalText([]byte(h.Get(headerErrorCode))); err != nil {
		code = connect.CodeUnknown
	}
	var body errorJSON
	if len(data) > 0 {
		_ = json.Unmarshal(data, &body) // a body that is not the error JSON is ignored
	}
	cerr := connect.NewError(code, body.Message)
	for _, d := range body.Details {
		value, err := connect.DecodeBinaryHeader(d.Value)
		if err != nil {
			continue
		}
		cerr = cerr.WithDetail(&connect.ErrorDetail{Type: d.Type, Value: value, Debug: d.Debug})
	}
	return cerr.WithRemote()
}

// scrub turns what a handler returned into the error the caller may see, as
// connecthttp does: only a *connect.Error a handler built itself keeps its
// code, message and details. A remote error, one that is the outcome of another
// call, is not the verdict of this one and becomes Internal; any other error is
// Unknown. All lose their message; context errors keep their codes. The cause
// is not sent either way.
func scrub(ctx context.Context, err error) *connect.Error {
	if cerr, ok := errors.AsType[*connect.Error](err); ok && cerr != nil {
		if !cerr.IsRemote() {
			return cerr
		}
		code := connect.CodeInternal
		if ctxErr := ctx.Err(); ctxErr != nil {
			code = contextCode(ctxErr)
		}
		return connect.NewError(code, "")
	}
	return connect.NewError(contextCode(err), "")
}

// contextCode returns the code for a context error and Unknown for any other.
func contextCode(err error) connect.Code {
	switch {
	case errors.Is(err, context.Canceled):
		return connect.CodeCanceled
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return connect.CodeDeadlineExceeded
	}
	return connect.CodeUnknown
}

// codecError is the error for a message the codec could not encode or decode.
// Its cause is err, unless err matches io.EOF: only the clean end of a stream
// may, and a failed message would otherwise look like one.
func codecError(code connect.Code, op string, err error) *connect.Error {
	cause := err
	if errors.Is(err, io.EOF) {
		cause = io.ErrUnexpectedEOF
	}
	return connect.Errorf(code, "%s: %s", op, err).WithCause(cause)
}
