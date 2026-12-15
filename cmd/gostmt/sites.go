// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
)

// Site is a place that starts a goroutine.
type Site struct {
	Pos  token.Position
	Kind string // "go statement", "time.AfterFunc" or "context.AfterFunc"
	Func string // enclosing function key, see the package documentation
}

func (s Site) String() string {
	return fmt.Sprintf("%s: %s in %s", s.Pos, s.Kind, s.Func)
}

// afterFuncs maps import paths to the functions whose callbacks run on a
// goroutine of their own.
var afterFuncs = map[string]string{
	"time":    "AfterFunc",
	"context": "AfterFunc",
}

// Sites parses one Go source file and returns the goroutine starts in it.
// Build constraints are ignored, so every file is checked whatever its tags.
func Sites(filename string, src []byte) ([]Site, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}

	// Local names of the imports we care about. A dot or blank import cannot
	// be called as pkg.AfterFunc, so those are ignored.
	imports := make(map[string]string)
	for _, imp := range f.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if _, ok := afterFuncs[path]; !ok {
			continue
		}
		name := path
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name != "_" && name != "." {
			imports[name] = path
		}
	}

	var sites []Site
	visit := func(fn string) func(ast.Node) bool {
		return func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.GoStmt:
				sites = append(sites, Site{Pos: fset.Position(n.Go), Kind: "go statement", Func: fn})
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					break
				}
				x, ok := sel.X.(*ast.Ident)
				if !ok {
					break
				}
				if path, ok := imports[x.Name]; ok && afterFuncs[path] == sel.Sel.Name {
					sites = append(sites, Site{Pos: fset.Position(n.Pos()), Kind: path + "." + sel.Sel.Name, Func: fn})
				}
			}
			return true
		}
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			ast.Inspect(d, visit(funcKey(d)))
		default:
			ast.Inspect(d, visit("init"))
		}
	}
	return sites, nil
}

// funcKey returns F for a function and (*T).M or T.M for a method.
func funcKey(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	t := d.Recv.List[0].Type
	ptr := false
	if s, ok := t.(*ast.StarExpr); ok {
		t, ptr = s.X, true
	}
	// Drop type parameters: T[K, V] is keyed as T.
	switch g := t.(type) {
	case *ast.IndexExpr:
		t = g.X
	case *ast.IndexListExpr:
		t = g.X
	}
	name := "?"
	if id, ok := t.(*ast.Ident); ok {
		name = id.Name
	}
	if ptr {
		return "(*" + name + ")." + d.Name.Name
	}
	return name + "." + d.Name.Name
}
