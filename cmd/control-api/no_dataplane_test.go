package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The data plane (dataeval) left agent-guard's control and governance planes.
// TestNoDataPlaneImports keeps it out: no file of the control-api and worker
// composition roots, the governance modules, the hybrid executor or the test files of
// internal/exec/temporal imports a data-plane package.

// dataPlaneImport reports whether path is a data-plane package.
func dataPlaneImport(path string) bool {
	const base = "github.com/pingalert/agent-guard/internal/"
	switch {
	case path == base+"modules/dataeval" || strings.HasPrefix(path, base+"modules/dataeval/"):
		return true
	case path == base+"exec/sandbox":
		return true
	}
	for _, p := range []string{"eval", "review", "publish", "qualify", "fixtures"} {
		if path == base+"exec/temporal/"+p {
			return true
		}
	}
	return false
}

// importRoot is one scanned directory: recursive (every .go file below it) or flat (the .go
// files directly in it).
type importRoot struct {
	dir       string
	recursive bool
}

// importViolation is one data-plane import (or an empty root: file is the root, path "").
type importViolation struct{ file, path string }

// scanDataPlaneImports parses every .go file of each root with parser.ImportsOnly, whatever its
// //go:build line (no build-constraint filtering), test files included, testdata skipped, and
// returns each data-plane import by file and the number of files scanned per root. A root that
// yields no file is a violation.
func scanDataPlaneImports(roots []importRoot) ([]importViolation, map[string]int) {
	var out []importViolation
	files := map[string]int{}
	fset := token.NewFileSet()
	for _, root := range roots {
		files[root.dir] = 0
		_ = filepath.WalkDir(root.dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				out = append(out, importViolation{file: path, path: "unreadable: " + err.Error()})
				return nil
			}
			if d.IsDir() {
				if path == root.dir {
					return nil
				}
				if !root.recursive || d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			files[root.dir]++
			f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if perr != nil {
				out = append(out, importViolation{file: path, path: "unparsable: " + perr.Error()})
				return nil
			}
			for _, spec := range f.Imports {
				p, _ := strconv.Unquote(spec.Path.Value)
				if dataPlaneImport(p) {
					out = append(out, importViolation{file: filepath.ToSlash(path), path: p})
				}
			}
			return nil
		})
		if files[root.dir] == 0 {
			out = append(out, importViolation{file: root.dir})
		}
	}
	return out, files
}

func TestNoDataPlaneImports(t *testing.T) {
	// 1. Positive control: the scanner finds a forbidden import in a plain file, a test file, an
	// integration-tagged file below a recursive root and a file directly in a flat root, and
	// reports nothing for a clean file.
	tmp := t.TempDir()
	write := func(rel, body string) string {
		t.Helper()
		path := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(path)
	}
	plain := write("cmd/app/plain.go", "package main\n\nimport _ \"github.com/pingalert/agent-guard/internal/modules/dataeval/eval\"\n")
	testFile := write("cmd/app/plain_test.go", "package main\n\nimport _ \"github.com/pingalert/agent-guard/internal/exec/sandbox\"\n")
	tagged := write("cmd/app/sub/tagged_integration_test.go", "//go:build integration\n\npackage sub\n\nimport _ \"github.com/pingalert/agent-guard/internal/exec/temporal/review\"\n")
	write("cmd/app/testdata/skipped.go", "package skipped\n\nimport _ \"github.com/pingalert/agent-guard/internal/modules/dataeval/datasets\"\n")
	clean := write("cmd/app/clean.go", "package main\n\nimport _ \"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention\"\n")
	flat := write("exec/temporal/flat_test.go", "package temporal\n\nimport _ \"github.com/pingalert/agent-guard/internal/exec/temporal/fixtures\"\n")
	write("exec/temporal/eval/nested.go", "package eval\n\nimport _ \"github.com/pingalert/agent-guard/internal/modules/dataeval/eval\"\n")
	write("empty/README", "no go files\n")
	got, files := scanDataPlaneImports([]importRoot{{filepath.Join(tmp, "cmd/app"), true}, {filepath.Join(tmp, "exec/temporal"), false},
		{filepath.Join(tmp, "empty"), true}})
	want := []importViolation{{plain, "github.com/pingalert/agent-guard/internal/modules/dataeval/eval"}, {testFile, "github.com/pingalert/agent-guard/internal/exec/sandbox"},
		{tagged, "github.com/pingalert/agent-guard/internal/exec/temporal/review"}, {flat, "github.com/pingalert/agent-guard/internal/exec/temporal/fixtures"},
		{filepath.Join(tmp, "empty"), ""}}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Fatalf("positive control: %v not reported; got %v", w, got)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("positive control: got %v, want exactly %v (clean %s, testdata and nested flat files ignored)", got, want, clean)
	}
	if files[filepath.Join(tmp, "cmd/app")] != 4 || files[filepath.Join(tmp, "exec/temporal")] != 1 {
		t.Fatalf("positive control: files scanned %v", files)
	}

	// 2. The real roots, with no exemption (an exemption that no longer matches is stale).
	repo := filepath.Join("..", "..")
	exempt := map[importViolation]string{}
	roots := []importRoot{
		{filepath.Join(repo, "cmd/control-api"), true},
		{filepath.Join(repo, "cmd/worker-temporal"), true},
		{filepath.Join(repo, "internal/modules/governance"), true},
		{filepath.Join(repo, "internal/exec/hybrid"), true},
		{filepath.Join(repo, "internal/exec/temporal"), false},
	}
	got, files = scanDataPlaneImports(roots)
	matched := map[importViolation]bool{}
	for _, v := range got {
		if _, ok := exempt[v]; ok {
			matched[v] = true
			continue
		}
		t.Errorf("data-plane import: %s imports %q", v.file, v.path)
	}
	for v, reason := range exempt {
		if !matched[v] {
			t.Errorf("stale exemption %v (%s): remove it", v, reason)
		}
	}
	for _, r := range roots {
		if files[r.dir] == 0 {
			t.Errorf("root %s scanned no file", r.dir)
		}
	}
}
