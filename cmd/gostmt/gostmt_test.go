// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package main

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSites(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []string // "line kind func"
	}{
		{
			name: "none",
			src:  "package p\nfunc f() { g() }\nfunc g() {}\n",
		},
		{
			name: "go statement",
			src:  "package p\nfunc f() {\n\tgo g()\n}\nfunc g() {}\n",
			want: []string{"3 go statement f"},
		},
		{
			name: "function literal counts as enclosing function",
			src:  "package p\nfunc f() {\n\th := func() { go f() }\n\th()\n}\n",
			want: []string{"3 go statement f"},
		},
		{
			name: "methods",
			src:  "package p\ntype T struct{}\nfunc (t *T) A() { go t.B() }\nfunc (T) B() { go func() {}() }\n",
			want: []string{"3 go statement (*T).A", "4 go statement T.B"},
		},
		{
			name: "generic receiver",
			src:  "package p\ntype M[K comparable, V any] struct{}\nfunc (m *M[K, V]) Run() { go m.Run() }\ntype S[T any] struct{}\nfunc (s S[T]) Run() { go s.Run() }\n",
			want: []string{"3 go statement (*M).Run", "5 go statement S.Run"},
		},
		{
			name: "after funcs",
			src:  "package p\nimport (\n\t\"context\"\n\t\"time\"\n)\nfunc f(ctx context.Context) {\n\ttime.AfterFunc(time.Second, nil)\n\tcontext.AfterFunc(ctx, nil)\n}\n",
			want: []string{"7 time.AfterFunc f", "8 context.AfterFunc f"},
		},
		{
			name: "renamed import",
			src:  "package p\nimport tm \"time\"\nfunc f() { tm.AfterFunc(0, nil) }\n",
			want: []string{"3 time.AfterFunc f"},
		},
		{
			name: "shadowing package name is not tracked",
			src:  "package p\nimport tm \"time\"\nvar _ = tm.Now\nfunc f() { time.AfterFunc(0, nil) }\n",
		},
		{
			name: "other AfterFunc",
			src:  "package p\nimport \"time\"\ntype x struct{}\nfunc (x) AfterFunc() {}\nvar _ time.Duration\nfunc f(v x) { v.AfterFunc() }\n",
		},
		{
			name: "package level",
			src:  "package p\nimport \"time\"\nvar t = time.AfterFunc(0, func() {})\n",
			want: []string{"3 time.AfterFunc init"},
		},
		{
			name: "build tags are ignored",
			src:  "//go:build ignore\n\npackage p\nfunc f() { go f() }\n",
			want: []string{"4 go statement f"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sites, err := Sites("x.go", []byte(tt.src))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, s := range sites {
				got = append(got, strings.Join([]string{strconv.Itoa(s.Pos.Line), s.Kind, s.Func}, " "))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Sites() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSitesSyntaxError(t *testing.T) {
	if _, err := Sites("x.go", []byte("package p\nfunc {")); err == nil {
		t.Error("Sites() accepted invalid source")
	}
}

func TestParseAllowlist(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    []Entry
		wantErr bool
	}{
		{name: "empty", in: ""},
		{
			name: "entries and comments",
			in:   "# header\n\na/b.go  F   # why\n./c.go *\n",
			want: []Entry{{File: "a/b.go", Func: "F", Line: 3}, {File: "c.go", Func: "*", Line: 4}},
		},
		{name: "missing function", in: "a.go\n", wantErr: true},
		{name: "extra field", in: "a.go F G\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseAllowlist(strings.NewReader(tt.in))
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseAllowlist() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("ParseAllowlist() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	fsys := fstest.MapFS{
		"a/a.go":           {Data: []byte("package a\nfunc F() { go F() }\nfunc G() { go G() }\n")},
		"a/a_test.go":      {Data: []byte("package a\nfunc T() { go T() }\n")},
		"a/b/b.go":         {Data: []byte("package b\nfunc H() { go H() }\n")},
		"a/testdata/x.go":  {Data: []byte("package x\nfunc X() { go X() }\n")},
		"a/.hidden/y.go":   {Data: []byte("package y\nfunc Y() { go Y() }\n")},
		"a/notes.txt":      {Data: []byte("go F()")},
		"c/c.go":           {Data: []byte("package c\nfunc C() { go C() }\n")},
		"vendor/v/v.go":    {Data: []byte("package v\nfunc V() { go V() }\n")},
		"_scratch/s/s.go":  {Data: []byte("package s\nfunc S() { go S() }\n")},
		"d/clean/clean.go": {Data: []byte("package clean\nfunc K() {}\n")},
	}
	tests := []struct {
		name string
		cfg  Config
		want []string
	}{
		{
			name: "default walks everything",
			want: []string{
				"a/a.go:2:12: go statement in F",
				"a/a.go:3:12: go statement in G",
				"a/b/b.go:2:12: go statement in H",
				"c/c.go:2:12: go statement in C",
			},
		},
		{
			name: "allowlist and stale entry",
			cfg: Config{
				Dirs: []string{"a/..."},
				Allow: []Entry{
					{File: "a/a.go", Func: "F", Line: 1},
					{File: "a/b/b.go", Func: "*", Line: 2},
					{File: "a/a.go", Func: "Gone", Line: 3},
				},
			},
			want: []string{
				"a/a.go:3:12: go statement in G",
				"allowlist line 3: stale entry a/a.go Gone",
			},
		},
		{
			name: "non-recursive dir with tests",
			cfg:  Config{Dirs: []string{"a"}, Tests: true},
			want: []string{
				"a/a.go:2:12: go statement in F",
				"a/a.go:3:12: go statement in G",
				"a/a_test.go:2:12: go statement in T",
			},
		},
		{
			name: "overlapping dirs report once",
			cfg:  Config{Dirs: []string{"c", "c/...", "d/..."}},
			want: []string{"c/c.go:2:12: go statement in C"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Run(fsys, tt.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Run() =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

func TestRunMissingDir(t *testing.T) {
	if _, err := Run(fstest.MapFS{}, Config{Dirs: []string{"nope/..."}}); err == nil {
		t.Error("Run() accepted a missing directory")
	}
}

func FuzzSites(f *testing.F) {
	f.Add("package p\nfunc f() { go f() }\n")
	f.Add("package p\nimport t \"time\"\nfunc (r *R[K]) f() { t.AfterFunc(0, nil) }\n")
	f.Fuzz(func(t *testing.T, src string) {
		sites, err := Sites("x.go", []byte(src))
		if err != nil {
			return
		}
		for _, s := range sites {
			if s.Func == "" || s.Kind == "" || s.Pos.Line < 1 {
				t.Errorf("incomplete site %+v", s)
			}
		}
	})
}
