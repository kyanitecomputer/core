// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
)

// Finding is one violation of the comment rules.
type Finding struct {
	Pos     token.Position
	Message string
}

func (f Finding) String() string {
	return fmt.Sprintf("%s: %s", f.Pos, f.Message)
}

var (
	// directive matches a machine-readable comment such as //go:build or
	// //nolint:errcheck, which is not prose and does not count as a line.
	directive = regexp.MustCompile(`^//[a-z0-9]+:[a-z0-9]`)

	// marker matches a comment line that starts a to-do note.
	marker = regexp.MustCompile(`^(TODO|FIXME|XXX|HACK|BUG)\b`)

	// tracked matches a marker followed by the issue it belongs to:
	// TODO(#12), TODO(owner/repo#12) or TODO(https://...).
	tracked = regexp.MustCompile(`^[A-Z]+\((#\d+|[\w.-]+/[\w.-]+#\d+|https?://[^()\s]+)\)`)
)

// escape is the directive that exempts the comment group it appears in from
// the length limit. It must say why.
const escape = "//commentcheck:ok"

// Check parses one Go source file and returns the violations in it: runs of
// comment lines inside function bodies that are longer than limit, and
// to-do markers without an issue. Build constraints are ignored.
func Check(filename string, src []byte, limit int) ([]Finding, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}

	var bodies []*ast.BlockStmt
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if n.Body != nil {
				bodies = append(bodies, n.Body)
			}
		case *ast.FuncLit:
			bodies = append(bodies, n.Body)
		}
		return true
	})
	inBody := func(g *ast.CommentGroup) bool {
		for _, b := range bodies {
			if b.Lbrace < g.Pos() && g.End() < b.Rbrace {
				return true
			}
		}
		return false
	}
	// trailing reports whether code precedes c on its line.
	trailing := func(c *ast.Comment) bool {
		pos := fset.PositionFor(c.Pos(), false)
		return strings.TrimSpace(string(src[pos.Offset-pos.Column+1:pos.Offset])) != ""
	}

	var findings []Finding
	add := func(pos token.Pos, format string, args ...any) {
		findings = append(findings, Finding{Pos: fset.PositionFor(pos, false), Message: fmt.Sprintf(format, args...)})
	}
	for _, g := range f.Comments {
		for _, c := range g.List {
			for i, line := range strings.Split(c.Text, "\n") {
				text := proseOf(line, i == 0)
				if kw := marker.FindString(text); kw != "" && !tracked.MatchString(text) {
					add(lineStart(fset, c.Pos(), i), "%[1]s needs an issue: %[1]s(#123), %[1]s(owner/repo#123) or %[1]s(URL)", kw)
				}
			}
		}
		if !inBody(g) {
			continue
		}
		switch ok, reason := escaped(g); {
		case ok && reason:
			continue
		case ok:
			add(g.Pos(), "%s needs a reason after it", escape)
			continue
		}
		var run int
		var start token.Pos
		flush := func() {
			if run > limit {
				add(start, "comment is %d lines, the limit inside a function is %d: say it in less, or move it to the doc comment", run, limit)
			}
			run = 0
		}
		for _, c := range g.List {
			switch {
			case directive.MatchString(c.Text):
			case trailing(c):
				flush()
			default:
				if run == 0 {
					start = c.Pos()
				}
				run += strings.Count(c.Text, "\n") + 1
			}
		}
		flush()
	}
	return findings, nil
}

// lineStart returns the position of the n-th line, counting from 0, of the
// comment that starts at pos; for n == 0 that is pos itself.
func lineStart(fset *token.FileSet, pos token.Pos, n int) token.Pos {
	if n == 0 {
		return pos
	}
	return fset.File(pos).LineStart(fset.PositionFor(pos, false).Line + n)
}

// proseOf strips the comment markers from one line of a comment. first tells
// whether the line is the first one of its comment, the only one that starts
// with // or /*.
func proseOf(line string, first bool) string {
	if first {
		line = strings.TrimPrefix(line, "//")
		line = strings.TrimPrefix(line, "/*")
	}
	line = strings.TrimSuffix(strings.TrimSpace(line), "*/")
	return strings.TrimSpace(strings.TrimLeft(line, "* \t"))
}

// escaped reports whether g holds the escape directive, and whether it gives
// a reason.
func escaped(g *ast.CommentGroup) (found, reason bool) {
	for _, c := range g.List {
		rest, ok := strings.CutPrefix(c.Text, escape)
		if ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			return true, strings.TrimSpace(rest) != ""
		}
	}
	return false, false
}
