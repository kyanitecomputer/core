// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package supervise

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

func TestConfigNormalize(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		check   func(*testing.T, Config)
		wantErr error
	}{
		{name: "zero value takes the defaults", check: func(t *testing.T, c Config) {
			if c.DefaultShutdown != DefaultShutdown || c.DefaultBackoff != DefaultBackoff || c.EventBuffer != DefaultEventBuffer {
				t.Errorf("config = %+v, want defaults", c)
			}
		}},
		{name: "explicit values are kept", cfg: Config{
			Strategy: OneForAll, DefaultShutdown: time.Second, EventBuffer: 3,
			DefaultBackoff: Backoff{Base: time.Second, Cap: time.Minute},
			Intensity:      Intensity{MaxRestarts: 2, Window: time.Hour},
		}, check: func(t *testing.T, c Config) {
			if c.Strategy != OneForAll || c.DefaultShutdown != time.Second || c.EventBuffer != 3 || c.Intensity.MaxRestarts != 2 {
				t.Errorf("config = %+v, want the input unchanged", c)
			}
		}},
		{name: "unknown strategy", cfg: Config{Strategy: 9}, wantErr: ErrInvalidConfig},
		{name: "negative shutdown", cfg: Config{DefaultShutdown: -1}, wantErr: ErrInvalidConfig},
		{name: "negative event buffer", cfg: Config{EventBuffer: -1}, wantErr: ErrInvalidConfig},
		{name: "negative heartbeat", cfg: Config{Heartbeat: -1}, wantErr: ErrInvalidConfig},
		{name: "intensity without a window", cfg: Config{Intensity: Intensity{MaxRestarts: 1}}, wantErr: ErrInvalidConfig},
		{name: "negative intensity", cfg: Config{Intensity: Intensity{MaxRestarts: -1, Window: 1}}, wantErr: ErrInvalidConfig},
		{name: "zero backoff base", cfg: Config{DefaultBackoff: Backoff{Cap: time.Second}}, wantErr: ErrInvalidConfig},
		{name: "cap below base", cfg: Config{DefaultBackoff: Backoff{Base: time.Second, Cap: time.Millisecond}}, wantErr: ErrInvalidConfig},
		{name: "cap that overflows when tripled", cfg: Config{DefaultBackoff: Backoff{Base: 1, Cap: math.MaxInt64 / 2}}, wantErr: ErrInvalidConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Normalize()
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Normalize = %v, want %v", err, tt.wantErr)
			}
			if err == nil && tt.check != nil {
				tt.check(t, tt.cfg)
			}
		})
	}
}

func TestNewValidates(t *testing.T) {
	tests := []struct {
		name    string
		sup     string
		cfg     Config
		wantErr error
	}{
		{name: "default config", sup: "root", cfg: DefaultConfig()},
		{name: "empty name", cfg: DefaultConfig(), wantErr: ErrInvalidConfig},
		{name: "bad config", sup: "root", cfg: Config{Strategy: 9}, wantErr: ErrInvalidConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.sup, tt.cfg); !errors.Is(err, tt.wantErr) {
				t.Fatalf("New = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestAddValidates(t *testing.T) {
	start := func(context.Context) error { return nil }
	tests := []struct {
		name    string
		spec    Spec
		wantErr error
	}{
		{name: "valid", spec: Spec{Name: "a", Start: start}},
		{name: "valid backoff", spec: Spec{Name: "a", Start: start, Backoff: Backoff{Base: 1, Cap: 2}}},
		{name: "no name", spec: Spec{Start: start}, wantErr: ErrInvalidSpec},
		{name: "no start", spec: Spec{Name: "a"}, wantErr: ErrInvalidSpec},
		{name: "unknown restart", spec: Spec{Name: "a", Start: start, Restart: 7}, wantErr: ErrInvalidSpec},
		{name: "negative shutdown", spec: Spec{Name: "a", Start: start, Shutdown: -1}, wantErr: ErrInvalidSpec},
		{name: "replace policy", spec: Spec{Name: "a", Start: start, OnAbandon: Replace}},
		{name: "unknown abandon policy", spec: Spec{Name: "a", Start: start, OnAbandon: 5}, wantErr: ErrInvalidSpec},
		{name: "negative hold limit", spec: Spec{Name: "a", Start: start, HoldLimit: -1}, wantErr: ErrInvalidSpec},
		{name: "backoff without base", spec: Spec{Name: "a", Start: start, Backoff: Backoff{Cap: 2}}, wantErr: ErrInvalidSpec},
		{name: "backoff cap below base", spec: Spec{Name: "a", Start: start, Backoff: Backoff{Base: 3, Cap: 2}}, wantErr: ErrInvalidSpec},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestSupervisor(t)
			if err := s.Add(tt.spec); !errors.Is(err, tt.wantErr) {
				t.Fatalf("Add = %v, want %v", err, tt.wantErr)
			}
		})
	}
}
