// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package gosrc

import (
	"slices"
	"testing"
	"testing/fstest"
)

func TestFiles(t *testing.T) {
	fsys := fstest.MapFS{
		"a/a.go":          {},
		"a/a_test.go":     {},
		"a/b/b.go":        {},
		"a/testdata/x.go": {},
		"a/.hidden/y.go":  {},
		"a/notes.txt":     {},
		"c/c.go":          {},
		"vendor/v/v.go":   {},
		"_scratch/s.go":   {},
		"top.go":          {},
	}
	tests := []struct {
		name  string
		dirs  []string
		tests bool
		want  []string
	}{
		{
			name: "default walks everything",
			want: []string{"a/a.go", "a/b/b.go", "c/c.go", "top.go"},
		},
		{
			name:  "tests included",
			dirs:  []string{"a/..."},
			tests: true,
			want:  []string{"a/a.go", "a/a_test.go", "a/b/b.go"},
		},
		{
			name: "non-recursive",
			dirs: []string{"a"},
			want: []string{"a/a.go"},
		},
		{
			name: "overlapping dirs list a file once",
			dirs: []string{"c", "c/...", "./c/..."},
			want: []string{"c/c.go"},
		},
		{
			name: "dot dir",
			dirs: []string{"."},
			want: []string{"top.go"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Files(fsys, tt.dirs, tt.tests)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Files() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFilesMissingDir(t *testing.T) {
	if _, err := Files(fstest.MapFS{}, []string{"nope/..."}, false); err == nil {
		t.Error("Files() accepted a missing directory")
	}
}
