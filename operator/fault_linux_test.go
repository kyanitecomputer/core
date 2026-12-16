// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package operator

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"testing/synctest"

	"src.kyanite.computer/core/supervise"
)

var faultSink byte

// TestPanicOnFault checks that the setting reaches the guard: reading a page
// that was unmapped is a fatal fault without it and a contained panic with it.
func TestPanicOnFault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := quietConfig()
		cfg.Supervise.EventBuffer = 8
		cfg.Supervise.Logger = nil
		cfg.Services = []Service{{
			Service: namedFunc("toucher", func(context.Context) error {
				mem, err := syscall.Mmap(-1, 0, syscall.Getpagesize(), syscall.PROT_READ, syscall.MAP_ANON|syscall.MAP_PRIVATE)
				if err != nil {
					return err
				}
				if err := syscall.Munmap(mem); err != nil {
					return err
				}
				faultSink = mem[0]
				return nil
			}),
			Restart:      supervise.Temporary,
			PanicOnFault: true,
		}}
		op, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := op.Run(context.Background()); err != nil {
			t.Fatalf("Run = %v", err)
		}
		var panicked bool
		for e := range op.sup.Events() {
			_, ok := errors.AsType[*supervise.PanicError](e.Err)
			panicked = panicked || ok
		}
		if !panicked {
			t.Fatal("no contained panic event")
		}
	})
}
