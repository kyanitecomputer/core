// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) The Kyanite Authors

package golden

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recorder captures what check reports instead of failing the real test.
type recorder struct {
	testing.TB
	errs []string
	logs []string
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func (r *recorder) Logf(format string, args ...any) {
	r.logs = append(r.logs, fmt.Sprintf(format, args...))
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name   string
		files  map[string]string // files under the golden directory before the check
		check  string            // golden name
		got    string
		update bool

		wantErr   []string          // substrings of the single failure; none means the check passes
		wantFiles map[string]string // files that must exist afterwards
		wantLog   string
	}{
		{
			name:  "match",
			files: map[string]string{"a.golden": "one\ntwo\n"},
			check: "a",
			got:   "one\ntwo\n",
		},
		{
			name:  "match in subdirectory",
			files: map[string]string{"sub/b.golden": "x\n"},
			check: "sub/b",
			got:   "x\n",
		},
		{
			name:    "differs on the second line",
			files:   map[string]string{"a.golden": "one\ntwo\n"},
			check:   "a",
			got:     "one\n2\n",
			wantErr: []string{"a.golden", "first difference at line 2", `got:  "2"`, `want: "two"`, "-update"},
		},
		{
			name:    "got is a prefix of want",
			files:   map[string]string{"a.golden": "one\ntwo\n"},
			check:   "a",
			got:     "one\n",
			wantErr: []string{"first difference at line 2", "got:  <end of file>", `want: "two"`},
		},
		{
			name:    "want is a prefix of got",
			files:   map[string]string{"a.golden": "one\n"},
			check:   "a",
			got:     "one\ntwo\n",
			wantErr: []string{"first difference at line 2", `got:  "two"`, "want: <end of file>"},
		},
		{
			name:    "missing final newline",
			files:   map[string]string{"a.golden": "one\n"},
			check:   "a",
			got:     "one",
			wantErr: []string{"first difference at line 1", `got:  "one" (no newline at end of file)`, `want: "one"`},
		},
		{
			name:    "empty got against a non-empty file",
			files:   map[string]string{"a.golden": "one\n"},
			check:   "a",
			got:     "",
			wantErr: []string{"first difference at line 1", "got:  <end of file>", `want: "one"`},
		},
		{
			name:    "missing file",
			check:   "nope",
			got:     "x",
			wantErr: []string{"nope.golden", "-update"},
		},
		{
			name:   "update creates the file",
			check:  "new",
			got:    "fresh\n",
			update: true,
			wantFiles: map[string]string{
				"new.golden": "fresh\n",
			},
			wantLog: "wrote",
		},
		{
			name:   "update creates the subdirectory",
			check:  "deep/er/new",
			got:    "fresh\n",
			update: true,
			wantFiles: map[string]string{
				"deep/er/new.golden": "fresh\n",
			},
			wantLog: "wrote",
		},
		{
			name:      "update rewrites a stale file",
			files:     map[string]string{"a.golden": "old\n"},
			check:     "a",
			got:       "new\n",
			update:    true,
			wantFiles: map[string]string{"a.golden": "new\n"},
			wantLog:   "wrote",
		},
		{
			name:      "update leaves an identical file alone",
			files:     map[string]string{"a.golden": "same\n"},
			check:     "a",
			got:       "same\n",
			update:    true,
			wantFiles: map[string]string{"a.golden": "same\n"},
		},
		{
			name:    "empty name",
			check:   "",
			wantErr: []string{"invalid name"},
		},
		{
			name:    "dot",
			check:   ".",
			wantErr: []string{"invalid name"},
		},
		{
			name:    "parent directory",
			check:   "../a",
			wantErr: []string{"invalid name"},
		},
		{
			name:    "parent directory in the middle",
			check:   "a/../b",
			wantErr: []string{"invalid name"},
		},
		{
			name:    "absolute path",
			check:   "/etc/passwd",
			wantErr: []string{"invalid name"},
		},
		{
			name:    "invalid name is rejected under update too",
			check:   "../a",
			update:  true,
			wantErr: []string{"invalid name"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			rec := &recorder{}
			check(rec, dir, tt.check, []byte(tt.got), tt.update)

			if len(tt.wantErr) == 0 {
				if len(rec.errs) != 0 {
					t.Fatalf("unexpected failure: %v", rec.errs)
				}
			} else {
				if len(rec.errs) != 1 {
					t.Fatalf("got %d failures %q, want 1", len(rec.errs), rec.errs)
				}
				for _, sub := range tt.wantErr {
					if !strings.Contains(rec.errs[0], sub) {
						t.Errorf("failure does not contain %q:\n%s", sub, rec.errs[0])
					}
				}
			}
			for name, want := range tt.wantFiles {
				got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
				if err != nil {
					t.Errorf("read %s: %v", name, err)
					continue
				}
				if string(got) != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			if tt.wantLog == "" && len(rec.logs) != 0 {
				t.Errorf("unexpected log: %q", rec.logs)
			}
			if tt.wantLog != "" && (len(rec.logs) != 1 || !strings.Contains(rec.logs[0], tt.wantLog)) {
				t.Errorf("log = %q, want one containing %q", rec.logs, tt.wantLog)
			}
		})
	}
}

func TestCheckShowsShortOutputOnly(t *testing.T) {
	tests := []struct {
		name     string
		got      string
		wantFull bool
	}{
		{name: "short", got: "short\n", wantFull: true},
		{name: "long", got: strings.Repeat("0123456789abcdef\n", maxShown/16+1), wantFull: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "a.golden"), []byte("other\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			rec := &recorder{}
			check(rec, dir, "a", []byte(tt.got), false)
			if len(rec.errs) != 1 {
				t.Fatalf("got %d failures, want 1", len(rec.errs))
			}
			if full := strings.Contains(rec.errs[0], "--- got ---"); full != tt.wantFull {
				t.Errorf("failure shows the whole output = %v, want %v", full, tt.wantFull)
			}
		})
	}
}

func TestCheckStringMatchesCheck(t *testing.T) {
	// The exported functions read testdata/ in this package's directory.
	CheckString(t, "check_string", "hello\n")
	Check(t, "check_bytes", []byte("00000000  68 65 6c 6c 6f 0a                                 |hello.|\n"))
}
