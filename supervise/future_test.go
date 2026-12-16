// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"errors"
	"runtime"
	"runtime/pprof"
	"testing"
	"testing/synctest"

	"src.kyanite.computer/core/telemetry/keys"
)

func TestSpawn(t *testing.T) {
	tests := []struct {
		name    string
		fn      func(context.Context) (int, error)
		want    int
		wantErr func(error) bool
	}{
		{name: "value", fn: func(context.Context) (int, error) { return 7, nil }, want: 7},
		{name: "error", fn: func(context.Context) (int, error) { return 0, errBoom },
			wantErr: func(err error) bool { return errors.Is(err, errBoom) }},
		{name: "panic", fn: func(context.Context) (int, error) { panic("kaboom") },
			wantErr: func(err error) bool { _, ok := errors.AsType[*PanicError](err); return ok }},
		{name: "goexit", fn: func(context.Context) (int, error) { runtime.Goexit(); return 1, nil },
			wantErr: func(err error) bool { _, ok := errors.AsType[*GoexitError](err); return ok }},
		{name: "label", fn: func(ctx context.Context) (int, error) {
			if path, _ := pprof.Label(ctx, keys.SupervisePath); path != "t/work" {
				return 0, errors.New("label " + path)
			}
			return 1, nil
		}, want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newTestSupervisor(t)
				mustAdd(t, s, Spec{Name: "anchor", Start: blockUntilDone})
				ctx, cancel := context.WithCancel(context.Background())
				errc := runAsync(ctx, s)
				synctest.Wait()

				got, err := s.Spawn("work", tt.fn).Wait(ctx)
				if (err == nil) != (tt.wantErr == nil) || (err != nil && !tt.wantErr(err)) {
					t.Errorf("err = %v", err)
				}
				if got != tt.want {
					t.Errorf("value = %d, want %d", got, tt.want)
				}
				synctest.Wait()
				if live := s.Stats().Live; live != 1 {
					t.Errorf("Live = %d after the future finished, want only the anchor", live)
				}
				cancel()
				<-errc
			})
		})
	}
}

func TestSpawnLifetime(t *testing.T) {
	t.Run("not running", func(t *testing.T) {
		s := newTestSupervisor(t)
		_, err := s.Spawn("late", func(context.Context) (int, error) { return 1, nil }).Wait(context.Background())
		if !errors.Is(err, ErrShutdown) {
			t.Fatalf("err = %v, want ErrShutdown", err)
		}
	})

	t.Run("cancelled with the supervisor", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newTestSupervisor(t)
			mustAdd(t, s, Spec{Name: "anchor", Start: blockUntilDone})
			ctx, cancel := context.WithCancel(context.Background())
			errc := runAsync(ctx, s)
			synctest.Wait()

			f := s.Spawn("work", func(ctx context.Context) (struct{}, error) {
				<-ctx.Done()
				return struct{}{}, context.Cause(ctx)
			})
			synctest.Wait()
			select {
			case <-f.Done():
				t.Fatal("future finished before the supervisor stopped")
			default:
			}
			cancel()
			<-errc
			if _, err := f.Wait(context.Background()); !errors.Is(err, ErrShutdown) {
				t.Errorf("err = %v, want ErrShutdown", err)
			}
		})
	})

	t.Run("wait gives up with its context", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newTestSupervisor(t)
			mustAdd(t, s, Spec{Name: "anchor", Start: blockUntilDone})
			ctx, cancel := context.WithCancel(context.Background())
			errc := runAsync(ctx, s)
			synctest.Wait()

			f := s.Spawn("work", func(ctx context.Context) (int, error) { <-ctx.Done(); return 0, nil })
			waitCtx, stop := context.WithCancel(ctx)
			stop()
			if _, err := f.Wait(waitCtx); !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context.Canceled", err)
			}
			cancel()
			<-errc
		})
	})
}
