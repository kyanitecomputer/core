// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"errors"
	"io"
	"runtime"
	"testing"
)

func TestErrorUnwrap(t *testing.T) {
	cause := errors.New("cause")
	tests := []struct {
		name   string
		err    error
		is     error
		wantRT bool // a runtime.Error is reachable
	}{
		{name: "panic with error", err: &PanicError{Child: "c", Value: cause}, is: cause},
		{name: "panic with runtime error", err: &PanicError{Child: "c", Value: nilMapPanic()}, wantRT: true},
		{name: "panic with string", err: &PanicError{Child: "c", Value: "boom"}},
		{name: "sibling failure", err: &SiblingFailure{Sibling: "s", Err: cause}, is: cause},
		{name: "wrapped sibling failure", err: &SiblingFailure{Sibling: "s", Err: &PanicError{Value: io.EOF}}, is: io.EOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.is != nil && !errors.Is(tt.err, tt.is) {
				t.Errorf("errors.Is(%v, %v) = false", tt.err, tt.is)
			}
			if _, ok := errors.AsType[runtime.Error](tt.err); ok != tt.wantRT {
				t.Errorf("runtime.Error reachable = %v, want %v", ok, tt.wantRT)
			}
			if tt.is == nil && !tt.wantRT && errors.Unwrap(tt.err) != nil {
				t.Errorf("Unwrap(%v) = %v, want nil", tt.err, errors.Unwrap(tt.err))
			}
		})
	}
}

// nilMapPanic returns the runtime error a nil map write panics with.
func nilMapPanic() (v any) {
	defer func() { v = recover() }()
	var m map[int]int
	m[0] = 0 //nolint:govet,staticcheck // the nil write is the panic under test
	return nil
}
