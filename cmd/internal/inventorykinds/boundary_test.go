package inventorykinds

// this package is the only one that imports the module's ee/ packages. The walk follows the go tool's ./... rules
// (directories whose name starts with "." or "_", testdata, vendor and node_modules are not packages; ee itself is
// the enterprise tree), so other branches' worktrees under .worktrees/ and tool directories are never read.

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// repoRoot walks up from the package directory to the directory holding go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the package")
		}
		dir = parent
	}
}

// goFiles calls visit for every .go file under root/rel that the go tool would build, by its slash path.
func goFiles(t *testing.T, root, rel string, visit func(path, slash string)) {
	t.Helper()
	err := filepath.WalkDir(filepath.Join(root, rel), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != filepath.Join(root, rel) && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" ||
				name == "vendor" || name == "node_modules" || (rel == "." && path == filepath.Join(root, "ee"))) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") {
			slash, _ := filepath.Rel(root, path)
			visit(path, filepath.ToSlash(slash))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestOnlyRegistrationPointImportsEE: no Go file outside cmd/internal/inventorykinds/ imports the module's ee/ packages, and
// at least one file (this package's) does.
func TestOnlyRegistrationPointImportsEE(t *testing.T) {
	root := repoRoot(t)
	importers := 0
	goFiles(t, root, ".", func(path, slash string) {
		parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("%s: %v", slash, err)
		}
		for _, imp := range parsed.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if !strings.HasPrefix(p, "github.com/pingalert/agent-guard/ee/") {
				continue
			}
			if !strings.HasPrefix(slash, "cmd/internal/inventorykinds/") {
				t.Errorf("%s imports %s: only cmd/internal/inventorykinds may import ee/", slash, p)
			}
			importers++
		}
	})
	if importers == 0 {
		t.Fatal("no file imports the module's ee/ packages: the registration point is gone")
	}
}
