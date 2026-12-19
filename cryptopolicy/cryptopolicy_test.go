// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package cryptopolicy_test

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"src.kyanite.computer/core/cryptopolicy"
)

func TestTiersValidate(t *testing.T) {
	tests := []struct {
		name  string
		tiers cryptopolicy.Tiers[string]
		ok    bool
	}{
		{"one tier", cryptopolicy.Tiers[string]{{"a", "b"}}, true},
		{"two tiers", cryptopolicy.Tiers[string]{{"a"}, {"b"}}, true},
		{"none", nil, false},
		{"empty tier", cryptopolicy.Tiers[string]{{"a"}, {}}, false},
		{"repeated in a tier", cryptopolicy.Tiers[string]{{"a", "a"}}, false},
		{"repeated across tiers", cryptopolicy.Tiers[string]{{"a"}, {"b", "a"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.tiers.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("Validate() = %v, want ok=%v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, cryptopolicy.ErrInvalidTiers) {
				t.Errorf("error %v does not wrap ErrInvalidTiers", err)
			}
		})
	}
}

func TestTiersEnabled(t *testing.T) {
	tiers := cryptopolicy.Tiers[string]{{"a", "b"}, {"c"}, {"d"}}
	tests := []struct {
		level cryptopolicy.Level
		want  []string
	}{
		{-1, []string{"a", "b"}},
		{0, []string{"a", "b"}},
		{1, []string{"a", "b", "c"}},
		{2, []string{"a", "b", "c", "d"}},
		{9, []string{"a", "b", "c", "d"}},
	}
	for _, tt := range tests {
		if got := tiers.Enabled(tt.level); !slices.Equal(got, tt.want) {
			t.Errorf("Enabled(%d) = %v, want %v", tt.level, got, tt.want)
		}
	}
	if got := tiers.Allowed(); !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("Allowed() = %v", got)
	}
}

func TestTiersClone(t *testing.T) {
	tiers := cryptopolicy.Tiers[string]{{"a"}, {"b"}}
	c := tiers.Clone()
	c[0][0] = "x"
	if tiers[0][0] != "a" {
		t.Error("Clone shares storage with the original")
	}
}

func TestDial(t *testing.T) {
	tests := []struct {
		name   string
		counts []int
		levels int
	}{
		{"no lists", nil, 1},
		{"single tier", []int{1}, 1},
		{"longest list decides", []int{1, 3, 2}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := cryptopolicy.NewDial(tt.counts...)
			if d.Levels() != tt.levels || d.Level() != 0 {
				t.Fatalf("Levels, Level = %d, %d; want %d, 0", d.Levels(), d.Level(), tt.levels)
			}
			for l := range tt.levels {
				if err := d.Set(cryptopolicy.Level(l)); err != nil || d.Level() != cryptopolicy.Level(l) {
					t.Fatalf("Set(%d) = %v, level %d", l, err, d.Level())
				}
			}
			last := d.Level()
			for _, l := range []cryptopolicy.Level{-1, cryptopolicy.Level(tt.levels)} {
				if err := d.Set(l); !errors.Is(err, cryptopolicy.ErrOutsideAllowed) {
					t.Errorf("Set(%d) = %v, want ErrOutsideAllowed", l, err)
				}
				if d.Level() != last {
					t.Errorf("a refused Set(%d) changed the level to %d", l, d.Level())
				}
			}
		})
	}
}

func TestDialConcurrent(t *testing.T) {
	d := cryptopolicy.NewDial(3)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 100 {
				_ = d.Set(cryptopolicy.Level(i % 4))
				if l := d.Level(); l < 0 || int(l) >= d.Levels() {
					t.Errorf("level %d out of range", l)
				}
			}
		})
	}
	wg.Wait()
}
