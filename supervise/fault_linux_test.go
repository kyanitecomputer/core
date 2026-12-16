// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"errors"
	"runtime"
	"syscall"
	"testing"
)

var faultSink byte

// touchUnmapped reads a page that was mapped and released, a fault the runtime
// treats as fatal unless the goroutine asked for a panic.
func touchUnmapped(context.Context) error {
	mem, err := syscall.Mmap(-1, 0, syscall.Getpagesize(), syscall.PROT_READ, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return err
	}
	if err := syscall.Munmap(mem); err != nil {
		return err
	}
	faultSink = mem[0]
	return nil
}

func TestPanicOnFault(t *testing.T) {
	s := newTestSupervisor(t)
	mustAdd(t, s, Spec{Name: "toucher", Restart: Temporary, PanicOnFault: true, Start: touchUnmapped})
	events := collectEvents(s)
	if err := s.Run(context.Background()); err != nil {
		t.Fatalf("Run = %v", err)
	}
	for _, e := range events() {
		if e.Kind != EventExited {
			continue
		}
		pe, ok := errors.AsType[*PanicError](e.Err)
		if !ok {
			t.Fatalf("exit error = %v, want *PanicError", e.Err)
		}
		if _, ok := errors.AsType[runtime.Error](pe); !ok {
			t.Fatalf("panic value %v is not a runtime.Error", pe.Value)
		}
		return
	}
	t.Fatal("no exit event")
}
