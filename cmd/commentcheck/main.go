// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Command commentcheck enforces the comment rules in the Kyanite
// contributing guide that a linter cannot.
//
// Inside a function body a comment is a note for the reader of the next few
// lines, so it stays short: commentcheck reports a run of more than -max
// consecutive comment lines (3 by default) in a function or function
// literal. Trailing comments count on their own, and so do directives such
// as //nolint:errcheck. Doc comments on declarations are not limited; revive
// and godot check their form.
//
// A comment group that has to be long, such as a table copied from a
// datasheet, is exempted by a line that says why:
//
//	//commentcheck:ok register map, datasheet 4.2.1
//	// 0x00  ctrl    enable, mode, reset
//	// ...
//
// commentcheck also reports TODO, FIXME, XXX, HACK and BUG notes that do not
// name an issue, anywhere in a file: TODO(#123), TODO(owner/repo#123) or
// TODO(https://example.com/issue).
//
// Usage:
//
//	commentcheck [-max n] [-tests] [dir ...]
//
// A dir ending in /... is walked recursively; the default is ./... .
// Directories named testdata or vendor and those starting with . or _ are
// skipped. _test.go files are checked unless -tests=false.
//
// commentcheck exits with status 1 when it reports anything.
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"

	"src.kyanite.computer/core/internal/gosrc"
)

func main() {
	limit := flag.Int("max", 3, "longest comment `lines` allowed inside a function")
	tests := flag.Bool("tests", true, "also check _test.go files")
	flag.Parse()

	findings, err := Run(os.DirFS("."), Config{Dirs: flag.Args(), Max: *limit, Tests: *tests})
	if err != nil {
		fmt.Fprintln(os.Stderr, "commentcheck:", err)
		os.Exit(2)
	}
	for _, f := range findings {
		fmt.Println(f)
	}
	if len(findings) > 0 {
		os.Exit(1)
	}
}

// Config selects what Run checks.
type Config struct {
	// Dirs are slash-separated directories relative to the file system root;
	// a trailing /... walks them recursively. Empty means "./...".
	Dirs []string
	// Max is the longest comment allowed inside a function, in lines.
	Max int
	// Tests includes _test.go files.
	Tests bool
}

// Run checks the Go files that cfg selects in fsys and returns its findings
// in file order.
func Run(fsys fs.FS, cfg Config) ([]Finding, error) {
	files, err := gosrc.Files(fsys, cfg.Dirs, cfg.Tests)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	for _, name := range files {
		src, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		got, err := Check(name, src, cfg.Max)
		if err != nil {
			return nil, err
		}
		findings = append(findings, got...)
	}
	return findings, nil
}
