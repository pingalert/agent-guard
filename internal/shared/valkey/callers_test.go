package valkey

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// plaintextConstructors build a store on a plain-TCP client from an address and a password (tests and local tools);
// binaries use the stores' WithClient constructors on valkey.Shared instead.
var plaintextConstructors = []string{"NewValkeyStore", "NewValkeyRevoker", "NewValkeyTokenStore", "NewValkeyRunStore", "NewValkeyCounter", "NewValkeyBudget"}

// storeFiles define those constructors and alone may build a client with valkey.New.
var storeFiles = []string{
	"internal/shared/identity/session.go", "internal/shared/identity/scim/service.go", "internal/modules/governance/hitl/token.go",
	"internal/shared/taint/propagate.go", "internal/shared/kill/store.go", "internal/shared/ratelimit/limiter.go",
	"internal/exec/modelgw/budget.go",
}

// valkeyImport is the shared client's import path; a file may give it any local name.
const valkeyImport = "github.com/pingalert/agent-guard/internal/shared/valkey"

// scanCallers parses every non-test Go file under root's dirs, minus the skipped paths and (with skips) testdata, and
// reports a call of a plaintext constructor (qualified, or unqualified outside the store files), a New of the shared
// client's package under any import name outside the store files, and an "AUTH" string literal in any case (a
// hand-written RESP dialer). It returns the findings and the number of files parsed.
func scanCallers(root string, dirs, skip []string) ([]string, int, error) {
	var found []string
	parsed := 0
	fset := token.NewFileSet()
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if slices.Contains(skip, rel) || (len(skip) > 0 && d.Name() == "testdata") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			parsed++
			store := slices.Contains(storeFiles, rel)
			local := ""
			for _, imp := range file.Imports {
				if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == valkeyImport {
					local = "valkey"
					if imp.Name != nil {
						local = imp.Name.Name
					}
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					switch fun := n.Fun.(type) {
					case *ast.Ident:
						if slices.Contains(plaintextConstructors, fun.Name) && !store {
							found = append(found, rel+": "+fun.Name)
						}
					case *ast.SelectorExpr:
						if slices.Contains(plaintextConstructors, fun.Sel.Name) {
							found = append(found, rel+": "+fun.Sel.Name)
						}
						if pkg, ok := fun.X.(*ast.Ident); ok && local != "" && pkg.Name == local && fun.Sel.Name == "New" && !store {
							found = append(found, rel+": valkey.New")
						}
					}
				case *ast.BasicLit:
					if s, err := strconv.Unquote(n.Value); n.Kind == token.STRING && err == nil && (strings.EqualFold(s, "AUTH") || strings.Contains(strings.ToUpper(s), "AUTH\r\n")) {
						found = append(found, rel+": AUTH literal")
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			return nil, parsed, err
		}
	}
	slices.Sort(found)
	return found, parsed, nil
}

// TestBinariesUseSharedClient: outside the seven store files and this package, no production file builds a store from
// an address and a password, builds its own client, or speaks RESP AUTH itself. The fixture half proves the scanner
// finds each kind; the tree half proves the repository has none.
func TestBinariesUseSharedClient(t *testing.T) {
	fixture, _, err := scanCallers(filepath.Join("testdata", "callers"), []string{"."}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alias.go: valkey.New", "constructor.go: NewValkeyStore", "dialer.go: AUTH literal", "dialer.go: AUTH literal",
		"lower.go: AUTH literal", "newclient.go: valkey.New", "samepkg.go: NewValkeyStore"}
	if !slices.Equal(fixture, want) {
		t.Fatalf("fixture findings %q, want %q", fixture, want)
	}
	tree, parsed, err := scanCallers(filepath.Join("..", "..", ".."), []string{"cmd", "internal", "tools"},
		[]string{"internal/shared/valkey", "internal/shared/testkit"})
	if err != nil {
		t.Fatal(err)
	}
	if parsed < 200 {
		t.Fatalf("scanned %d files: the walk missed the tree", parsed)
	}
	if len(tree) != 0 {
		t.Fatalf("Valkey access outside the shared client: %q", tree)
	}
}
