// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Package gosrc selects the Go source files that the repository's source
// checkers (cmd/gostmt, cmd/commentcheck) look at.
package gosrc

import (
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
)

// Files lists the Go files under dirs in fsys, sorted and without
// duplicates. A dir is slash-separated and relative to the root of fsys; a
// trailing /... walks it recursively, and no dirs at all means "./...".
// Directories named testdata or vendor and those starting with . or _ are
// skipped, and so are _test.go files unless tests is set.
func Files(fsys fs.FS, dirs []string, tests bool) ([]string, error) {
	if len(dirs) == 0 {
		dirs = []string{"./..."}
	}
	seen := make(map[string]bool)
	var files []string
	add := func(name string) {
		if !strings.HasSuffix(name, ".go") || (!tests && strings.HasSuffix(name, "_test.go")) || seen[name] {
			return
		}
		seen[name] = true
		files = append(files, name)
	}
	for _, d := range dirs {
		root, recursive := strings.CutSuffix(filepath.ToSlash(d), "/...")
		if root == "..." {
			root, recursive = ".", true
		}
		root = filepath.ToSlash(filepath.Clean(root))
		if !recursive {
			entries, err := fs.ReadDir(fsys, root)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				if !e.IsDir() {
					add(pathJoin(root, e.Name()))
				}
			}
			continue
		}
		err := fs.WalkDir(fsys, root, func(name string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() {
				if name != root && skipDir(e.Name()) {
					return fs.SkipDir
				}
				return nil
			}
			add(name)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(files)
	return files, nil
}

func skipDir(name string) bool {
	return name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

func pathJoin(dir, name string) string {
	if dir == "." {
		return name
	}
	return dir + "/" + name
}
