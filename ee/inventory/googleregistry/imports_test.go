package googleregistry

// Module Placement: the package's non-test files import the standard library and the three named internal
// packages only (no Google SDK, no golang.org/x/oauth2, no JWT module).

import (
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// allowedInternal are the three internal packages the connector may import, relative to the module root.
var allowedInternal = []string{"internal/adapters/secrets", "internal/modules/governance/shadow", "internal/shared/netutil"}

// packageSuffix is this package's path below the module root. The module path is read from it at run time, so the
// rule holds in this repository and in the public export, whose module path differs.
const packageSuffix = "/ee/inventory/googleregistry"

func modulePath(t *testing.T) string {
	t.Helper()
	pkg := reflect.TypeFor[Connector]().PkgPath()
	module, ok := strings.CutSuffix(pkg, packageSuffix)
	if !ok || module == "" {
		t.Fatalf("package path %q does not end in %s", pkg, packageSuffix)
	}
	return module
}

// importAllowed: one of allowedInternal under module, or the standard library (a first element without a dot that is
// not the module itself).
func importAllowed(module, p string) bool {
	if rest, ok := strings.CutPrefix(p, module+"/"); ok {
		return slices.Contains(allowedInternal, rest)
	}
	first, _, _ := strings.Cut(p, "/")
	return p != module && !strings.Contains(first, ".")
}

func TestGoogleRegistryImportsStdlibOnly(t *testing.T) {
	module := modulePath(t)
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files++
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, imp := range parsed.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if !importAllowed(module, p) {
				t.Errorf("%s imports %s: only the standard library and %v under the module", name, p, allowedInternal)
			}
		}
	}
	if files < 5 {
		t.Fatalf("read %d non-test files, want the package's five", files)
	}
}

func TestGoogleRegistryImportRuleUnderAnyModule(t *testing.T) {
	for _, module := range []string{"example.com/agent-guard", "localmod"} {
		var yes, no []string
		yes = append(yes, "net/http", "go/parser")
		for _, rest := range allowedInternal {
			yes = append(yes, module+"/"+rest)
		}
		no = append(no, module, module+"/internal/shared/edition", "golang.org/x/oauth2",
			"cloud.google.com/go/agentregistry", "github.com/golang-jwt/jwt/v5")
		for _, p := range yes {
			if !importAllowed(module, p) {
				t.Errorf("module %s: %s refused, want allowed", module, p)
			}
		}
		for _, p := range no {
			if importAllowed(module, p) {
				t.Errorf("module %s: %s allowed, want refused", module, p)
			}
		}
	}
}
