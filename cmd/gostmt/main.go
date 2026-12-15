// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

// Command gostmt reports goroutines started outside the supervisor.
//
// Every goroutine in first-party code must be started by supervise, so that a
// panic is contained and the supervisor knows it exists. gostmt rejects go
// statements and calls to time.AfterFunc and context.AfterFunc, whose
// callbacks run on goroutines of their own, unless an allowlist entry
// covers them.
//
// Usage:
//
//	gostmt [-allow file] [-tests] [dir ...]
//
// A dir ending in /... is walked recursively; the default is ./... .
// Directories named testdata or vendor and those starting with . or _ are
// skipped, and so are _test.go files unless -tests is set.
//
// Each allowlist line names a file, relative to the working directory, and
// the function the goroutine is started in; a # starts a comment:
//
//	supervise/guard.go  guard        # the supervisor itself
//	sshd/sshd.go        (*Server).Serve
//	webui/tls.go        *            # the whole file
//
// Methods are written (*T).M or T.M, and a function literal counts as the
// function it appears in. Code outside any function is "init". An entry that
// matches nothing is reported as stale, so the list only shrinks.
//
// gostmt exits with status 1 when it reports anything.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

func main() {
	allowPath := flag.String("allow", "", "allowlist `file`")
	tests := flag.Bool("tests", false, "also check _test.go files")
	flag.Parse()

	cfg := Config{Dirs: flag.Args(), Tests: *tests}
	if *allowPath != "" {
		f, err := os.Open(*allowPath)
		if err != nil {
			fatal(err)
		}
		cfg.Allow, err = ParseAllowlist(f)
		f.Close()
		if err != nil {
			fatal(fmt.Errorf("%s: %w", *allowPath, err))
		}
	}

	findings, err := Run(os.DirFS("."), cfg)
	if err != nil {
		fatal(err)
	}
	for _, f := range findings {
		fmt.Println(f)
	}
	if len(findings) > 0 {
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "gostmt:", err)
	os.Exit(2)
}

// Config selects what Run checks.
type Config struct {
	// Dirs are slash-separated directories relative to the file system root;
	// a trailing /... walks them recursively. Empty means "./...".
	Dirs []string
	// Allow holds the allowlist.
	Allow []Entry
	// Tests includes _test.go files.
	Tests bool
}

// Entry is one allowlist line.
type Entry struct {
	File string // slash-separated, relative to the root
	Func string // function key, or "*" for the whole file
	Line int    // line in the allowlist, for stale reports
}

// ParseAllowlist reads allowlist entries from r.
func ParseAllowlist(r io.Reader) ([]Entry, error) {
	var entries []Entry
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		switch len(fields) {
		case 0:
			continue
		case 2:
			entries = append(entries, Entry{File: filepath.ToSlash(filepath.Clean(fields[0])), Func: fields[1], Line: n})
		default:
			return nil, fmt.Errorf("line %d: want \"file function\", got %q", n, strings.TrimSpace(line))
		}
	}
	return entries, sc.Err()
}

// Run checks the Go files that cfg selects in fsys and returns its findings
// in file order: goroutine starts without an allowlist entry, then stale
// entries.
func Run(fsys fs.FS, cfg Config) ([]string, error) {
	files, err := goFiles(fsys, cfg)
	if err != nil {
		return nil, err
	}
	used := make([]bool, len(cfg.Allow))
	var findings []string
	for _, name := range files {
		src, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		sites, err := Sites(name, src)
		if err != nil {
			return nil, err
		}
		for _, s := range sites {
			i := slices.IndexFunc(cfg.Allow, func(e Entry) bool {
				return e.File == name && (e.Func == "*" || e.Func == s.Func)
			})
			if i >= 0 {
				used[i] = true
				continue
			}
			findings = append(findings, s.String())
		}
	}
	for i, e := range cfg.Allow {
		if !used[i] {
			findings = append(findings, fmt.Sprintf("allowlist line %d: stale entry %s %s", e.Line, e.File, e.Func))
		}
	}
	return findings, nil
}

// goFiles lists the Go files cfg selects, sorted.
func goFiles(fsys fs.FS, cfg Config) ([]string, error) {
	dirs := cfg.Dirs
	if len(dirs) == 0 {
		dirs = []string{"./..."}
	}
	seen := make(map[string]bool)
	var files []string
	add := func(name string) {
		if !strings.HasSuffix(name, ".go") || (!cfg.Tests && strings.HasSuffix(name, "_test.go")) || seen[name] {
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
