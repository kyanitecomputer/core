// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package golden compares test output with golden files.
//
// A golden file is testdata/<name>.golden, relative to the package under test.
// Run the tests with -update to write the current output to the files, then
// review the diff in version control before committing it:
//
//	go test ./pkg -run TestEncode -update
//
// Importing this package registers the -update flag. A test binary that
// defines its own -update flag cannot import it; use this one instead.
//
// Prefer text for golden files. For binary output, compare a hex dump so a
// failure and a change in review are readable.
package golden

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata instead of comparing")

// Update reports whether the tests run with -update.
func Update() bool { return *update }

// Check compares got with testdata/<name>.golden. name may contain slashes to
// address a subdirectory, for example "parse/empty". With -update the file is
// written, and the test passes.
//
// A mismatch or a missing file fails the test with Errorf, so one test can
// report several golden files.
func Check(t testing.TB, name string, got []byte) {
	t.Helper()
	check(t, "testdata", name, got, *update)
}

// CheckString is [Check] for text.
func CheckString(t testing.TB, name, got string) {
	t.Helper()
	check(t, "testdata", name, []byte(got), *update)
}

func check(t testing.TB, dir, name string, got []byte, update bool) {
	t.Helper()
	if !fs.ValidPath(name) || name == "." {
		t.Errorf("golden: invalid name %q: want a relative path without . or .. elements", name)
		return
	}
	path := filepath.Join(dir, filepath.FromSlash(name)+".golden")

	want, readErr := os.ReadFile(path)
	if update {
		if readErr == nil && bytes.Equal(want, got) {
			return
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Errorf("golden: %v", err)
			return
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Errorf("golden: %v", err)
			return
		}
		t.Logf("golden: wrote %s", path)
		return
	}
	if readErr != nil {
		t.Errorf("golden: %v\nrun the test with -update to create it", readErr)
		return
	}
	if !bytes.Equal(got, want) {
		t.Errorf("golden: output differs from %s\n%s\nrun the test with -update to accept the new output, then review the diff", path, firstDifference(got, want))
	}
}

// maxShown bounds how much of the output a failure message repeats.
const maxShown = 4096

// firstDifference describes where got and want first differ. It also shows
// got in full when that is short, so a CI log is enough to update the file.
func firstDifference(got, want []byte) string {
	gotLines := strings.SplitAfter(string(got), "\n")
	wantLines := strings.SplitAfter(string(want), "\n")
	line := 0
	for line < len(gotLines) && line < len(wantLines) && gotLines[line] == wantLines[line] {
		line++
	}

	var b strings.Builder
	fmt.Fprintf(&b, "first difference at line %d:\n  got:  %s\n  want: %s\n(got %d bytes, want %d bytes)",
		line+1, describeLine(gotLines, line), describeLine(wantLines, line), len(got), len(want))
	if len(got) <= maxShown {
		b.WriteString("\n--- got ---\n")
		b.Write(got)
	}
	return b.String()
}

// describeLine quotes line i, marking a missing line and a missing final
// newline, which are the differences a plain print would hide.
func describeLine(lines []string, i int) string {
	if i >= len(lines) {
		return "<end of file>"
	}
	s := lines[i] // "" only after the final newline
	if s == "" {
		return "<end of file>"
	}
	if !strings.HasSuffix(s, "\n") {
		return strconv.Quote(s) + " (no newline at end of file)"
	}
	return strconv.Quote(strings.TrimSuffix(s, "\n"))
}
