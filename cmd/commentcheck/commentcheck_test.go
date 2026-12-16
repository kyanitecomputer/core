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

// lineMsg renders findings as "line message prefix" for comparison.
func lineMsg(findings []Finding) []string {
	var got []string
	for _, f := range findings {
		msg, _, _ := strings.Cut(f.Message, ": ")
		got = append(got, strconv.Itoa(f.Pos.Line)+" "+msg)
	}
	return got
}

func TestCheck(t *testing.T) {
	const long = "comment is 4 lines, the limit inside a function is 3"
	tests := []struct {
		name string
		src  string
		want []string // "line message up to the first colon and space"
	}{
		{
			name: "short comments pass",
			src:  "package p\nfunc f() {\n\t// one\n\t// two\n\t// three\n\tg()\n}\nfunc g() {}\n",
		},
		{
			name: "long comment in a function",
			src:  "package p\nfunc f() {\n\t// 1\n\t// 2\n\t// 3\n\t// 4\n\tg()\n}\nfunc g() {}\n",
			want: []string{"3 " + long},
		},
		{
			name: "blank line splits groups",
			src:  "package p\nfunc f() {\n\t// 1\n\t// 2\n\t// 3\n\n\t// 4\n\t// 5\n\t// 6\n}\n",
		},
		{
			name: "block comment counts its lines",
			src:  "package p\nfunc f() {\n\t/* 1\n\t2\n\t3\n\t4 */\n}\n",
			want: []string{"3 " + long},
		},
		{
			name: "doc comments are not limited",
			src:  "package p\n// 1\n// 2\n// 3\n// 4\n// 5\nfunc f() {}\n\n// 1\n// 2\n// 3\n// 4\ntype T struct {\n\t// 1\n\t// 2\n\t// 3\n\t// 4\n\tA int\n}\n",
		},
		{
			name: "function literal at package level",
			src:  "package p\nvar f = func() {\n\t// 1\n\t// 2\n\t// 3\n\t// 4\n}\n",
			want: []string{"3 " + long},
		},
		{
			name: "method and nested literal",
			src:  "package p\ntype T struct{}\nfunc (T) m() {\n\tgo func() {\n\t\t// 1\n\t\t// 2\n\t\t// 3\n\t\t// 4\n\t}()\n}\n",
			want: []string{"5 " + long},
		},
		{
			name: "trailing comments count on their own",
			src:  "package p\nfunc f(a, b, c, d int) {\n\tf(a, // a\n\t\tb, // b\n\t\tc, // c\n\t\td) // d\n}\n",
		},
		{
			name: "trailing comment splits a standalone run",
			src:  "package p\nfunc f() {\n\t// 1\n\t// 2\n\t// 3\n\tg() // 4\n\t// 5\n\t// 6\n}\nfunc g() {}\n",
		},
		{
			name: "directives do not count",
			src:  "package p\nfunc f() {\n\t// 1\n\t// 2\n\t// 3\n\t//nolint:errcheck // 4\n\tg()\n}\nfunc g() int { return 0 }\n",
		},
		{
			name: "escape with a reason",
			src:  "package p\nfunc f() {\n\t//commentcheck:ok datasheet table 4-12\n\t// 1\n\t// 2\n\t// 3\n\t// 4\n}\n",
		},
		{
			name: "escape without a reason",
			src:  "package p\nfunc f() {\n\t//commentcheck:ok\n\t// 1\n}\n",
			want: []string{"3 //commentcheck:ok needs a reason after it"},
		},
		{
			name: "escape is not a prefix match",
			src:  "package p\nfunc f() {\n\t//commentcheck:okay\n\t// 1\n\t// 2\n\t// 3\n\t// 4\n}\n",
			want: []string{"4 " + long},
		},
		{
			name: "marker without an issue",
			src:  "package p\n// TODO make this faster\nfunc f() {\n\t// FIXME: broken\n\tg() // HACK\n}\nfunc g() {}\n",
			want: []string{
				"2 TODO needs an issue",
				"4 FIXME needs an issue",
				"5 HACK needs an issue",
			},
		},
		{
			name: "marker with an issue",
			src:  "package p\n// TODO(#12): one\n// TODO(kyanitecomputer/core#12): two\n// FIXME(https://example.com/i/1) three\nfunc f() {}\n",
		},
		{
			name: "marker needs a number or URL",
			src:  "package p\n// TODO(lneto): one\n// TODO(#): two\n// TODO(): three\nfunc f() {}\n",
			want: []string{"2 TODO needs an issue", "3 TODO needs an issue", "4 TODO needs an issue"},
		},
		{
			name: "marker later in a line is prose",
			src:  "package p\n// All TODO items live in the tracker, see TODOs.\nfunc f() {}\n",
		},
		{
			name: "marker in a later line of a comment group",
			src:  "package p\n// f does a thing.\n//\n// TODO: more.\nfunc f() {}\n",
			want: []string{"4 TODO needs an issue"},
		},
		{
			name: "marker in a block comment",
			src:  "package p\n/* a\n   TODO b */\nfunc f() {}\n",
			want: []string{"3 TODO needs an issue"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := Check("x.go", []byte(tt.src), 3)
			if err != nil {
				t.Fatal(err)
			}
			if got := lineMsg(findings); !slices.Equal(got, tt.want) {
				t.Errorf("Check() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCheckSyntaxError(t *testing.T) {
	if _, err := Check("x.go", []byte("package p\nfunc {"), 3); err == nil {
		t.Error("Check() accepted invalid source")
	}
}

func TestRun(t *testing.T) {
	long := "package p\nfunc f() {\n\t// 1\n\t// 2\n\t// 3\n}\n"
	fsys := fstest.MapFS{
		"a/a.go":          {Data: []byte(long)},
		"a/a_test.go":     {Data: []byte(long)},
		"a/testdata/x.go": {Data: []byte(long)},
		"b/b.go":          {Data: []byte("package b\n")},
	}
	tests := []struct {
		name string
		cfg  Config
		want []string
	}{
		{name: "limit", cfg: Config{Max: 2, Tests: true}, want: []string{"a/a.go:3:2", "a/a_test.go:3:2"}},
		{name: "without tests", cfg: Config{Max: 2}, want: []string{"a/a.go:3:2"}},
		{name: "within the limit", cfg: Config{Max: 3, Tests: true}},
		{name: "one dir", cfg: Config{Dirs: []string{"b/..."}, Max: 0, Tests: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := Run(fsys, tt.cfg)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range findings {
				got = append(got, strings.Join([]string{f.Pos.Filename, strconv.Itoa(f.Pos.Line), strconv.Itoa(f.Pos.Column)}, ":"))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Run() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRunMissingDir(t *testing.T) {
	if _, err := Run(fstest.MapFS{}, Config{Dirs: []string{"nope/..."}}); err == nil {
		t.Error("Run() accepted a missing directory")
	}
}

func FuzzCheck(f *testing.F) {
	f.Add("package p\nfunc f() {\n\t// 1\n\t// 2\n\tg() // TODO\n}\n")
	f.Add("package p\n/* TODO(#1)\n*/\nvar f = func() {\n\t/* a\n\tb */ //commentcheck:ok x\n}\n")
	f.Fuzz(func(t *testing.T, src string) {
		findings, err := Check("x.go", []byte(src), 3)
		if err != nil {
			return
		}
		for _, f := range findings {
			if f.Pos.Line < 1 || f.Message == "" {
				t.Errorf("incomplete finding %+v", f)
			}
		}
	})
}
