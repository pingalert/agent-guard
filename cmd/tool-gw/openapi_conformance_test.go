package main

// Route-vs-spec conformance for tool-gw. The mounted set is the two toolgw constants plus the
// three probe routes; TestToolGWMountedSetIsReal proves the set against the real mux and main.go. The allowlist
// parser and comparison live in cmd/control-api's test file (package main there); this file keeps the few lines
// tool-gw needs: the spec loader, its own unspecified rows and the AST scan.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/mcp"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
)

var (
	gwParamRe = regexp.MustCompile(`\{[^}]*\}`)
	gwMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}
	// gwProbes are the probe routes main.go registers on the main mux and, except /readyz order, on the health mux.
	gwProbes = []string{"GET /healthz", "GET /metrics", "GET /readyz"}
)

func gwNorm(pattern string) (string, bool) {
	method, path, found := strings.Cut(pattern, " ")
	if !found || !gwMethods[method] {
		return "", false
	}
	return method + " " + gwParamRe.ReplaceAllString(strings.TrimSpace(path), "{}"), true
}

func gwMounted() map[string]bool {
	out := map[string]bool{}
	for _, p := range append([]string{toolgw.RoutePattern, toolgw.IdentityRoutePattern, toolgw.RunRelayStartPattern, toolgw.RunRelayEndPattern, mcp.RoutePattern}, gwProbes...) {
		k, _ := gwNorm(p)
		out[k] = true
	}
	return out
}

func gwSpec(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi/platform-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Paths) == 0 {
		t.Fatalf("spec: %d paths, err %v", len(doc.Paths), err)
	}
	out := map[string]bool{}
	for path, item := range doc.Paths {
		for m := range item {
			if method := strings.ToUpper(m); gwMethods[method] {
				out[method+" "+gwParamRe.ReplaceAllString(path, "{}")] = true
			}
		}
	}
	return out
}

// gwUnspecified returns this binary's unspecified rows from route-gaps.txt. Only the tool-gw rows are read; the
// control-api test validates the whole file's format.
func gwUnspecified(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi/route-gaps.txt")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		head, _, _ := strings.Cut(strings.TrimSpace(line), " # ")
		f := strings.Fields(head)
		if len(f) == 4 && f[0] == "unspecified" && f[1] == "tool-gw" {
			out[f[2]+" "+gwParamRe.ReplaceAllString(f[3], "{}")] = true
		}
	}
	return out
}

func sortedBool(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestToolGWRoutesAreInSpecOrAllowlisted(t *testing.T) {
	spec, allow := gwSpec(t), gwUnspecified(t)
	for _, k := range sortedBool(gwMounted()) {
		if !spec[k] && !allow[k] {
			t.Errorf("%s is mounted by tool-gw but not in the spec: document it or add an unspecified tool-gw row to api/openapi/route-gaps.txt", k)
		}
	}
}

func TestToolGWAllowlistHasNoStaleEntries(t *testing.T) {
	// What tool-gw really mounts: the two toolgw constants plus the literals main.go registers.
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	found, err := gwScan(string(raw), "mux", "health", "m")
	if err != nil {
		t.Fatal(err)
	}
	spec, mounted := gwSpec(t), map[string]bool{}
	for _, p := range []string{toolgw.RoutePattern, toolgw.IdentityRoutePattern, toolgw.RunRelayStartPattern, toolgw.RunRelayEndPattern, mcp.RoutePattern} {
		k, _ := gwNorm(p)
		mounted[k] = true
	}
	for _, k := range found {
		mounted[k] = true
	}
	for _, k := range sortedBool(gwUnspecified(t)) {
		if spec[k] {
			t.Errorf("%s: stale tool-gw row, the route is in the spec now; remove the row", k)
		}
		if !mounted[k] {
			t.Errorf("%s: stale tool-gw row, tool-gw no longer mounts it; remove the row", k)
		}
	}
}

// gwScan returns the literal patterns a source registers with Handle or HandleFunc on the given receivers.
func gwScan(src string, receivers ...string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", src, 0)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, r := range receivers {
		want[r] = true
	}
	var out []string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
			return true
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok || !want[recv.Name] {
			return true
		}
		if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if pattern, err := strconv.Unquote(lit.Value); err == nil {
				if k, ok := gwNorm(pattern); ok {
					out = append(out, k)
				}
			}
		}
		return true
	})
	return out, nil
}

func TestToolGWMountedSetIsReal(t *testing.T) {
	// The invoke route comes from Register on a fresh mux; the identity route is registered as main.go does.
	mux := http.NewServeMux()
	on, err := toolgw.Register(mux, kernel.Resolution{Enabled: []kernel.PackID{toolgw.PackID}}, &toolgw.Gateway{})
	if err != nil || !on {
		t.Fatalf("Register: %v %v", on, err)
	}
	mux.Handle(toolgw.IdentityRoutePattern, http.NotFoundHandler())
	for _, pattern := range []string{toolgw.RoutePattern, toolgw.IdentityRoutePattern} {
		method, path, _ := strings.Cut(pattern, " ")
		if _, got := mux.Handler(httptest.NewRequest(method, path, nil)); got != pattern {
			t.Errorf("mux resolves %s %s to %q, want %q", method, path, got, pattern)
		}
	}
	// Every Handle literal in main.go (mux, health and the loop variable m) is in the mounted set.
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	found, err := gwScan(string(raw), "mux", "health", "m")
	if err != nil || len(found) == 0 {
		t.Fatalf("scan main.go: %v (err %v)", found, err)
	}
	mounted := gwMounted()
	for _, k := range found {
		if !mounted[k] {
			t.Errorf("main.go registers %s, which is not in the tool-gw mounted set: add it here, to the spec or to route-gaps.txt", k)
		}
	}
	// Positive control: the scan sees an added literal and ignores other receivers.
	extra, _ := gwScan("package main\nfunc f(){ mux.Handle(\"GET /debug\", h); other.Handle(\"GET /no\", h) }", "mux", "health", "m")
	if fmt.Sprint(extra) != "[GET /debug]" {
		t.Errorf("scan control: %v", extra)
	}
}
