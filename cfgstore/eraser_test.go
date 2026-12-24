// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package cfgstore

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"src.kyanite.computer/core/ramnor"
	"src.kyanite.computer/scree"
	"src.kyanite.computer/scree/driver"
)

// flakyNOR is flash whose erases fail while broken is set, and whose programs
// do while noProgram is.
type flakyNOR struct {
	*ramnor.Flash
	erases            atomic.Int64
	broken, noProgram atomic.Bool
	// onErase, if set, is called once at the start of an erase.
	onErase atomic.Pointer[func()]
}

func (f *flakyNOR) EraseBlock(addr int64) error {
	if f.broken.Load() {
		return errors.New("erase failed")
	}
	if fn := f.onErase.Swap(nil); fn != nil {
		(*fn)()
	}
	f.erases.Add(1)
	return f.Flash.EraseBlock(addr)
}

func (f *flakyNOR) WriteAt(src []byte, addr int64) (int, error) {
	if f.noProgram.Load() {
		return 0, errors.New("program failed")
	}
	return f.Flash.WriteAt(src, addr)
}

var _ driver.NORFlash = (*flakyNOR)(nil)

func newFlaky(t *testing.T) *flakyNOR {
	t.Helper()
	flash, err := ramnor.New(driverGeom())
	if err != nil {
		t.Fatal(err)
	}
	dev := newDevice(t, flash)
	if err := scree.Format(dev, scree.FormatOptions{JournalBlocks: dev.BlockCount() - 4}); err != nil {
		t.Fatal(err)
	}
	return &flakyNOR{Flash: flash}
}

var (
	oldSecret = []byte("the old secret")
	newSecret = []byte("the new secret")
)

func (f *flakyNOR) has(t *testing.T, secret []byte) bool {
	t.Helper()
	return bytes.Contains(snapshot(t, f.Flash), secret)
}

func openEraser(t *testing.T, f *flakyNOR) (*Store, *Eraser) {
	t.Helper()
	st, err := Open(newDevice(t, f))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEraser(st, EraserConfig{})
	if err != nil {
		t.Fatal(err)
	}
	return st, e
}

func start(t *testing.T, e *Eraser) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	return func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("Run = %v", err)
		}
	}
}

func set(t *testing.T, st *Store, val []byte) {
	t.Helper()
	if err := st.Set("secret", val); err != nil {
		t.Fatal(err)
	}
}

func TestEraser(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFlaky(t)
		st, e := openEraser(t, f)
		defer start(t, e)()
		set(t, st, oldSecret)
		time.Sleep(time.Hour)
		if f.erases.Load() != 0 {
			t.Fatalf("%d erases without a removed secret", f.erases.Load())
		}

		// Changes that follow each other share an erase, and it waits for the
		// one that is under way.
		end := e.Begin()
		time.Sleep(time.Hour)
		if f.erases.Load() != 0 {
			t.Fatal("erased before the secret was removed")
		}
		set(t, st, newSecret)
		end()
		e.Begin()()
		if !f.has(t, oldSecret) {
			t.Fatal("the test does not find a replaced value on the flash")
		}
		time.Sleep(DefaultEraseDelay + time.Second)
		if f.has(t, oldSecret) || !f.has(t, newSecret) {
			t.Error("the flash has the old secret, or lacks the new one")
		}
		once := f.erases.Load()
		time.Sleep(time.Hour)
		if f.erases.Load() != once {
			t.Errorf("%d erases after the change, %d an hour later", once, f.erases.Load())
		}
		if keys, err := st.Keys(); err != nil || !slices.Equal(keys, []string{"secret"}) {
			t.Errorf("Keys() = %v, %v: the marker must not show", keys, err)
		}

		// Whoever changes a secret all the time does not wear out the flash.
		for range 3600 {
			e.Begin()()
			time.Sleep(time.Second)
		}
		if n := (f.erases.Load() - once) / once; n < 5 || n > 7 {
			t.Errorf("%d erases in an hour of changes, want one in %s", n, DefaultEraseInterval)
		}
	})
}

func TestEraserAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFlaky(t)
		st, e := openEraser(t, f)
		set(t, st, oldSecret)
		end := e.Begin()
		set(t, st, newSecret)
		end()

		// The power fails before the erase, and then the flash does during it.
		_, e = openEraser(t, f)
		f.broken.Store(true)
		stop := start(t, e)
		time.Sleep(time.Minute)
		if !f.has(t, oldSecret) {
			t.Fatal("erased by a flash that does not erase")
		}
		f.broken.Store(false)
		time.Sleep(DefaultEraseInterval)
		if f.has(t, oldSecret) {
			t.Error("the old secret is on the flash after another try")
		}
		stop()

		erases := f.erases.Load()
		st, e = openEraser(t, f)
		defer start(t, e)()
		time.Sleep(time.Hour)
		if f.erases.Load() != erases {
			t.Error("erased again after a restart with nothing to erase")
		}
		if v, err := st.Get("secret"); err != nil || !bytes.Equal(v, newSecret) {
			t.Errorf("Get = %q, %v", v, err)
		}
	})
}

// TestEraserChangeMeanwhile: a change that begins during an erase does not wait
// for it to begin, and gets an erase of its own, also after a restart.
func TestEraserChangeMeanwhile(t *testing.T) {
	for _, restart := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			f := newFlaky(t)
			st, e := openEraser(t, f)
			var end func()
			f.onErase.Store(new(func() { end = e.Begin() }))
			e.Begin()()
			stop := start(t, e)
			time.Sleep(time.Minute)
			synctest.Wait()
			if end == nil {
				t.Fatal("no erase")
			}
			set(t, st, oldSecret)
			set(t, st, newSecret)
			end()
			if restart {
				stop()
				_, e = openEraser(t, f)
				stop = start(t, e)
			}
			defer stop()
			time.Sleep(DefaultEraseInterval + DefaultEraseDelay)
			if f.has(t, oldSecret) {
				t.Errorf("restart %t: the old secret is still on the flash", restart)
			}
		})
	}
}

// TestEraserWaitsForBegin: a change that begins while an erase waits for its
// delay is not taken for done by that erase, and does not wait for the interval
// either, as nothing was erased.
func TestEraserWaitsForBegin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFlaky(t)
		st, e := openEraser(t, f)
		set(t, st, oldSecret)
		defer start(t, e)()
		e.Begin()()
		time.Sleep(time.Second)
		end := e.Begin()
		time.Sleep(time.Minute)
		set(t, st, newSecret)
		end()
		time.Sleep(DefaultEraseDelay + time.Second)
		if f.has(t, oldSecret) {
			t.Error("the old secret is still on the flash after the delay")
		}
	})
}

// TestEraserRunAgain: a Run that ends before the erase, stopped during the delay
// or by a panic of the flash driver, leaves it to the next Run.
func TestEraserRunAgain(t *testing.T) {
	change := func(t *testing.T, st *Store, e *Eraser) {
		set(t, st, oldSecret)
		end := e.Begin()
		set(t, st, newSecret)
		end()
	}
	for name, first := range map[string]func(*testing.T, *flakyNOR, *Store, *Eraser){
		"stopped": func(t *testing.T, _ *flakyNOR, st *Store, e *Eraser) {
			stop := start(t, e)
			change(t, st, e)
			time.Sleep(time.Second)
			stop()
		},
		"panic": func(t *testing.T, f *flakyNOR, st *Store, e *Eraser) {
			change(t, st, e)
			f.onErase.Store(new(func() { panic("flash driver") }))
			defer func() {
				if recover() == nil {
					t.Error("Run did not panic")
				}
			}()
			_ = e.Run(t.Context())
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFlaky(t)
				st, e := openEraser(t, f)
				first(t, f, st, e)
				if !f.has(t, oldSecret) {
					t.Fatal("erased before the second Run")
				}
				defer start(t, e)()
				time.Sleep(time.Hour)
				if f.has(t, oldSecret) {
					t.Error("the old secret is still on the flash")
				}
			})
		})
	}
}

// TestEraserNoMarker: the erase comes even if the marker cannot be written.
func TestEraserNoMarker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFlaky(t)
		st, e := openEraser(t, f)
		defer start(t, e)()
		set(t, st, oldSecret)
		f.noProgram.Store(true)
		end := e.Begin()
		f.noProgram.Store(false)
		if e.marked {
			t.Fatal("the marker was written")
		}
		set(t, st, newSecret)
		end()
		time.Sleep(time.Minute)
		if f.has(t, oldSecret) {
			t.Error("the old secret is still on the flash")
		}
	})
}
