package main

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/a2a"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/autonomy"
	"github.com/pingalert/agent-guard/internal/modules/governance/contextfw"
	"github.com/pingalert/agent-guard/internal/modules/governance/graph"
	"github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk/preview"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	shareddelegation "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/statuspage"

	"go.temporal.io/sdk/client"
)

// httpConstructor is an exported function the AST scan found: returns http.Handler or takes a
// *http.ServeMux.
type httpConstructor struct {
	key  string // "<path under internal/>.<Func>"
	dir  string
	file *ast.File
	fn   *ast.FuncDecl
}

func isHTTPHandler(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http" && sel.Sel.Name == "Handler"
}

func isServeMuxPtr(e ast.Expr) bool {
	star, ok := e.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http" && sel.Sel.Name == "ServeMux"
}

func takesServeMux(fn *ast.FuncDecl) bool {
	for _, p := range fn.Type.Params.List {
		if isServeMuxPtr(p.Type) {
			return true
		}
	}
	return false
}

func isHTTPConstructor(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || !fn.Name.IsExported() {
		return false
	}
	if fn.Type.Results != nil {
		for _, r := range fn.Type.Results.List {
			if isHTTPHandler(r.Type) {
				return true
			}
		}
	}
	return takesServeMux(fn)
}

// goPkg is one parsed package directory (non-test files).
type goPkg struct {
	name      string
	values    map[string]ast.Expr // package-level const/var -> value expression
	valueFile map[string]*ast.File
	funcs     map[string]*ast.FuncDecl
	funcFile  map[string]*ast.File
	files     []*ast.File
}

// routeResolver resolves route pattern expressions statically: string literals,
// package constants and vars (also across agent-guard packages), http.Method* constants,
// concatenations, single-argument conversions (string(step)), slice literals bound by range,
// and helpers of the same package that receive the *http.ServeMux.
type routeResolver struct {
	fset *token.FileSet
	repo string
	pkgs map[string]*goPkg
}

// modulePath is the module path of the repository's go.mod and a slash: the private module, or the public one in
// an export.
var modulePath = goModulePath(filepath.Join("..", "..", "go.mod")) + "/"

// goModulePath is the module path that the go.mod at path declares; it panics when there is none.
func goModulePath(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "module" {
			return f[1]
		}
	}
	panic(path + ": no module line")
}

// TestModulePathResolvesAnImport: modulePath is the prefix of control-api's own imports, so the route resolver loads
// the packages they name. A written module path that is not go.mod's resolves nothing, and the inventory tests would
// check nothing (D-8).
func TestModulePathResolvesAnImport(t *testing.T) {
	r := &routeResolver{fset: token.NewFileSet(), repo: filepath.Join("..", ".."), pkgs: map[string]*goPkg{}}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(r.fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !strings.HasPrefix(path, modulePath) {
				continue
			}
			if p, err := r.load(strings.TrimPrefix(path, modulePath)); err == nil && p.name != "" {
				return
			}
		}
	}
	t.Fatalf("no import of control-api resolves under the module path %q: the route resolver checks nothing", modulePath)
}

var httpMethods = map[string]string{"MethodGet": "GET", "MethodPost": "POST", "MethodPut": "PUT", "MethodPatch": "PATCH", "MethodDelete": "DELETE", "MethodHead": "HEAD"}

func (r *routeResolver) load(dir string) (*goPkg, error) {
	if p, ok := r.pkgs[dir]; ok {
		return p, nil
	}
	entries, err := os.ReadDir(filepath.Join(r.repo, dir))
	if err != nil {
		return nil, err
	}
	p := &goPkg{values: map[string]ast.Expr{}, valueFile: map[string]*ast.File{}, funcs: map[string]*ast.FuncDecl{}, funcFile: map[string]*ast.File{}}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(r.fset, filepath.Join(r.repo, dir, e.Name()), nil, 0)
		if err != nil {
			return nil, err
		}
		p.name = f.Name.Name
		p.files = append(p.files, f)
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					p.funcs[d.Name.Name], p.funcFile[d.Name.Name] = d, f
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if i < len(vs.Values) {
							p.values[name.Name], p.valueFile[name.Name] = vs.Values[i], f
						}
					}
				}
			}
		}
	}
	r.pkgs[dir] = p
	return p, nil
}

// importDir maps an identifier used in file to the import path it names.
func (r *routeResolver) importPath(file *ast.File, ident string) string {
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if imp.Name != nil {
			if imp.Name.Name == ident {
				return path
			}
			continue
		}
		name := path[strings.LastIndex(path, "/")+1:]
		if strings.HasPrefix(path, modulePath) {
			if p, err := r.load(strings.TrimPrefix(path, modulePath)); err == nil && p.name != "" {
				name = p.name
			}
		}
		if name == ident {
			return path
		}
	}
	return ""
}

func cross(a, b []string) []string {
	var out []string
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return out
}

func (r *routeResolver) eval(p *goPkg, file *ast.File, e ast.Expr, env map[string][]string) ([]string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return nil, false
		}
		s, err := strconv.Unquote(x.Value)
		return []string{s}, err == nil
	case *ast.ParenExpr:
		return r.eval(p, file, x.X, env)
	case *ast.Ident:
		if vals, ok := env[x.Name]; ok {
			return vals, true
		}
		if v, ok := p.values[x.Name]; ok {
			return r.eval(p, p.valueFile[x.Name], v, env)
		}
		return nil, false
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		if !ok {
			return nil, false
		}
		path := r.importPath(file, id.Name)
		if path == "net/http" {
			m, ok := httpMethods[x.Sel.Name]
			return []string{m}, ok
		}
		if !strings.HasPrefix(path, modulePath) {
			return nil, false
		}
		other, err := r.load(strings.TrimPrefix(path, modulePath))
		if err != nil {
			return nil, false
		}
		v, ok := other.values[x.Sel.Name]
		if !ok {
			return nil, false
		}
		return r.eval(other, other.valueFile[x.Sel.Name], v, nil)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return nil, false
		}
		a, ok1 := r.eval(p, file, x.X, env)
		b, ok2 := r.eval(p, file, x.Y, env)
		return cross(a, b), ok1 && ok2
	case *ast.CallExpr:
		// A single-argument type conversion such as string(step) or Step("x").
		if len(x.Args) != 1 {
			return nil, false
		}
		return r.eval(p, file, x.Args[0], env)
	case *ast.CompositeLit:
		var out []string
		for _, el := range x.Elts {
			v, ok := r.eval(p, file, el, env)
			if !ok {
				return nil, false
			}
			out = append(out, v...)
		}
		return out, true
	}
	return nil, false
}

// isRegistration names the ServeMux methods that register a route.
func isRegistration(name string) bool { return name == "HandleFunc" || name == "Handle" }

// collect returns the patterns fn registers and the source of every expression it could not
// resolve.
func (r *routeResolver) collect(p *goPkg, file *ast.File, fn *ast.FuncDecl, visited map[string]bool) (patterns, unresolved []string) {
	if fn == nil || fn.Body == nil || visited[fn.Name.Name] {
		return nil, nil
	}
	visited[fn.Name.Name] = true
	env := map[string][]string{}
	aliases := map[string]bool{} // local names bound to a mux.Handle/HandleFunc method value
	// register resolves one registration whose pattern is patternArg.
	register := func(patternArg ast.Expr) {
		vals, ok := r.eval(p, file, patternArg, env)
		if !ok {
			var b strings.Builder
			_ = format.Node(&b, r.fset, patternArg)
			unresolved = append(unresolved, b.String())
			return
		}
		for _, v := range vals {
			if v != "/" {
				patterns = append(patterns, v)
			}
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			// reg := mux.HandleFunc  (method value alias)
			for i, rhs := range x.Rhs {
				if sel, ok := rhs.(*ast.SelectorExpr); ok && isRegistration(sel.Sel.Name) && i < len(x.Lhs) {
					if id, ok := x.Lhs[i].(*ast.Ident); ok {
						aliases[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for i, v := range x.Values {
				if sel, ok := v.(*ast.SelectorExpr); ok && isRegistration(sel.Sel.Name) && i < len(x.Names) {
					aliases[x.Names[i].Name] = true
				}
			}
		case *ast.RangeStmt:
			if v, ok := x.Value.(*ast.Ident); ok {
				if vals, ok := r.eval(p, file, x.X, env); ok {
					env[v.Name] = vals
				}
			}
		case *ast.CallExpr:
			switch f := x.Fun.(type) {
			case *ast.SelectorExpr:
				if isRegistration(f.Sel.Name) {
					// (*http.ServeMux).HandleFunc(mux, pattern, h) is a method expression: the
					// receiver is the first argument and the pattern the second.
					if _, expr := f.X.(*ast.ParenExpr); expr {
						if len(x.Args) > 1 {
							register(x.Args[1])
						}
					} else if len(x.Args) > 0 {
						register(x.Args[0])
					}
				}
			case *ast.Ident:
				if aliases[f.Name] && len(x.Args) > 0 {
					register(x.Args[0])
				} else if helper, ok := p.funcs[f.Name]; ok && takesServeMux(helper) {
					ps, us := r.collect(p, p.funcFile[f.Name], helper, visited)
					patterns, unresolved = append(patterns, ps...), append(unresolved, us...)
				}
			}
		}
		return true
	})
	return patterns, unresolved
}

// registrarCalls resolves every call to the named package function as method+" "+path.
func (r *routeResolver) registrarCalls(p *goPkg, name string) (patterns, unresolved []string) {
	for _, f := range p.files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == name {
				m, ok1 := r.eval(p, f, call.Args[0], nil)
				path, ok2 := r.eval(p, f, call.Args[1], nil)
				if !ok1 || !ok2 {
					unresolved = append(unresolved, name+" call")
					return true
				}
				for _, mm := range m {
					for _, pp := range path {
						patterns = append(patterns, mm+" "+pp)
					}
				}
			}
			return true
		})
	}
	return patterns, unresolved
}

// dynamicRoutes are constructors whose mux is filled from a package registry; the named
// registrar's calls are their routes, and the registry loop expression is expected.
var dynamicRoutes = map[string]struct{ loopExpr, registrar, reason string }{
	"shared/kill.NewHandler": {"route.pattern", "RegisterHTTP",
		"kill routes beyond EngageRoute are added through kill.RegisterHTTP (recovery.go) before NewHandler builds the mux"},
}

// composedRoutes are constructors that mount another constructor's routes through an injected
// registrar (audit.Register calls Registrars.Trail = archive.RegisterTrail, installCXAudit).
var composedRoutes = map[string][]string{"shared/audit.Register": {"shared/audit/archive.RegisterTrail"}}

// constructorRoutes resolves the patterns of key ("<dir under internal/>.<Func>").
func (r *routeResolver) constructorRoutes(key string) ([]string, []string, error) {
	dot := strings.LastIndex(key, ".")
	dir, name := "internal/"+key[:dot], key[dot+1:]
	p, err := r.load(dir)
	if err != nil {
		return nil, nil, err
	}
	fn, ok := p.funcs[name]
	if !ok {
		return nil, nil, fmt.Errorf("%s not found", key)
	}
	patterns, unresolved := r.collect(p, p.funcFile[name], fn, map[string]bool{})
	if dyn, ok := dynamicRoutes[key]; ok {
		var rest []string
		for _, u := range unresolved {
			if u != dyn.loopExpr {
				rest = append(rest, u)
			}
		}
		ps, us := r.registrarCalls(p, dyn.registrar)
		patterns, unresolved = append(patterns, ps...), append(rest, us...)
	}
	for _, other := range composedRoutes[key] {
		ps, us, err := r.constructorRoutes(other)
		if err != nil {
			return nil, nil, err
		}
		patterns, unresolved = append(patterns, ps...), append(unresolved, us...)
	}
	return patterns, unresolved, nil
}

// nonLiteralRoutes register routes through constants, loops or registrars; each must
// resolve to at least one route, so the check can never pass by resolving nothing.
var nonLiteralRoutes = map[string]bool{
	"shared/kill.NewHandler": true, "shared/audit.Register": true, "exec/modelgw.Register": true,
}

// scanHTTPConstructors walks internal/modules and internal/shared.
func scanHTTPConstructors(t *testing.T) map[string]httpConstructor {
	t.Helper()
	root := filepath.Join("..", "..", "internal")
	out := map[string]httpConstructor{}
	fset := token.NewFileSet()
	for _, top := range []string{"modules", "shared"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, filepath.Dir(path))
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && isHTTPConstructor(fn) {
					key := filepath.ToSlash(rel) + "." + fn.Name.Name
					out[key] = httpConstructor{key: key, dir: filepath.ToSlash(rel), file: f, fn: fn}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestMountInventoryComplete: every exported HTTP constructor in internal/modules and
// internal/shared is mounted (inventory) or excluded with a reason; no inventory entry is
// stale; and every route a mounted constructor registers -- literal, constant, concatenated,
// looped or added through a registrar -- equals its inventory entry. A route
// expression the resolver cannot evaluate fails the test.
func TestMountInventoryComplete(t *testing.T) {
	found := scanHTTPConstructors(t)
	inventory := map[string]inventoryEntry{}
	for _, e := range append(append([]inventoryEntry{}, mountInventory...), dataplaneInventory...) {
		if _, dup := inventory[e.Constructor]; dup {
			t.Fatalf("duplicate inventory entry %s", e.Constructor)
		}
		inventory[e.Constructor] = e
	}
	var unmounted []string
	for key := range found {
		_, mounted := inventory[key]
		reason, excluded := inventoryExclusions[key]
		if mounted && excluded {
			t.Fatalf("%s is both mounted and excluded", key)
		}
		if excluded && strings.TrimSpace(reason) == "" {
			t.Fatalf("exclusion %s has no reason", key)
		}
		if !mounted && !excluded {
			unmounted = append(unmounted, key)
		}
	}
	sort.Strings(unmounted)
	if len(unmounted) > 0 {
		t.Fatalf("exported but unmounted HTTP constructors (add an inventory entry or a reasoned exclusion): %v", unmounted)
	}
	for key := range inventoryExclusions {
		if _, ok := found[key]; !ok {
			t.Fatalf("stale exclusion %s", key)
		}
	}
	res := &routeResolver{fset: token.NewFileSet(), repo: filepath.Join("..", ".."), pkgs: map[string]*goPkg{}}
	for key, e := range inventory {
		if _, ok := found[key]; !ok && !strings.HasPrefix(key, "exec/") {
			t.Fatalf("stale inventory entry %s", key)
		}
		patterns, unresolved, err := res.constructorRoutes(key)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if len(unresolved) > 0 {
			t.Fatalf("%s registers routes the inventory check cannot resolve: %v", key, unresolved)
		}
		if len(patterns) == 0 {
			if nonLiteralRoutes[key] {
				t.Fatalf("%s resolved no routes: the resolver no longer sees its non-literal registrations", key)
			}
			continue // the handler routes internally (path compare) or is mounted at composition paths
		}
		got := map[string]bool{}
		for _, p := range patterns {
			got[p] = true
		}
		want := map[string]bool{}
		for _, r := range e.Routes {
			want[r] = true
		}
		for p := range got {
			if !want[p] {
				t.Fatalf("%s registers %q, which its inventory entry does not mount", key, p)
			}
		}
		for r := range want {
			if !got[r] {
				t.Fatalf("%s's inventory entry mounts %q, which the constructor does not register", key, r)
			}
		}
	}
	// Every inventory route is unique across the human listener.
	seen := map[string]string{}
	for _, e := range mountInventory {
		for _, r := range e.Routes {
			if prev, dup := seen[r]; dup {
				t.Fatalf("route %s mounted by %s and %s", r, prev, e.Constructor)
			}
			seen[r] = e.Constructor
		}
	}
	// X49: compose must actually assign, and build, every inventory constructor;
	// compose's silent unavailable() fallback must never hide an unbuilt entry.
	t.Run("detector", func(t *testing.T) {
		src := "package main\nfunc mount(h map[string]int, x map[string]int) {\n\th[\"modules/a/b.NewHandler\"] = 1\n" +
			"\tif true {\n\t\tx[\"shared/c.Register\"] = 2\n\t}\n\th[key] = 3\n\tlabels[\"result\"] = 4\n}\n"
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "detector.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		got := handlerAssignments([]*ast.File{f})
		if len(got) != 2 || !got["modules/a/b.NewHandler"] || !got["shared/c.Register"] {
			t.Fatalf("scanner found %v", got)
		}
		missing, stale := assignmentDrift(got, []string{"modules/a/b.NewHandler", "shared/c.Register", "exec/d.Register"})
		if strings.Join(missing, ",") != "exec/d.Register" || len(stale) != 0 {
			t.Fatalf("detector missing=%v stale=%v, want [exec/d.Register] []", missing, stale)
		}
		if _, stale = assignmentDrift(got, []string{"modules/a/b.NewHandler"}); strings.Join(stale, ",") != "shared/c.Register" {
			t.Fatalf("stale assignment not reported: %v", stale)
		}
	})
	t.Run("assigned", func(t *testing.T) {
		assigned := handlerAssignments(parseComposition(t))
		var want []string
		for key := range inventory {
			if _, pending := unassignedPending[key]; pending {
				if assigned[key] {
					t.Fatalf("stale unassignedPending entry %s: it is assigned now", key)
				}
				continue
			}
			want = append(want, key)
		}
		for key, reason := range unassignedPending {
			if _, ok := inventory[key]; !ok || strings.TrimSpace(reason) == "" {
				t.Fatalf("unassignedPending entry %s is not an inventory constructor or has no reason", key)
			}
		}
		missing, stale := assignmentDrift(assigned, want)
		if len(missing) > 0 {
			t.Fatalf("inventory constructors compose never assigns (they would silently answer 503): %v", missing)
		}
		if len(stale) > 0 {
			t.Fatalf("assigned handler keys that are not inventory constructors: %v", stale)
		}
	})
	t.Run("built", func(t *testing.T) {
		comp, _, _ := fullComposition(t)
		for key, reason := range conditionalMounts {
			if _, ok := inventory[key]; !ok {
				t.Fatalf("stale conditionalMounts entry %s: not an inventory constructor", key)
			}
			if !strings.Contains(reason, "CONTROL_API_") {
				t.Fatalf("conditionalMounts entry %s does not name its variable: %q", key, reason)
			}
			if comp.handlers[key] != nil {
				t.Fatalf("stale conditionalMounts entry %s: it is built under the full unit configuration", key)
			}
		}
		var unbuilt []string
		for _, e := range mountInventory {
			if _, conditional := conditionalMounts[e.Constructor]; conditional {
				continue
			}
			if comp.handlers[e.Constructor] == nil {
				unbuilt = append(unbuilt, e.Constructor)
			}
		}
		sort.Strings(unbuilt)
		if len(unbuilt) > 0 {
			t.Fatalf("inventory constructors not built under a full configuration (compose falls back to 503): %v", unbuilt)
		}
	})
}

// conditionalMounts are inventory constructors that are built only when their own variables
// are set (each reason names the variable); every other entry must be built by fullComposition.
var conditionalMounts = map[string]string{
	"shared/kill.NewHandler":               "kill publisher configured: CONTROL_API_KILL_SIGNING_KEY_FILE, _KEY_ID, _FALLBACK_DIR",
	"shared/identity/scim.NewHandler":      "CONTROL_API_SCIM=enabled",
	"shared/identity/scim.NewTokenHandler": "CONTROL_API_SCIM=enabled",
	"shared/ssf.NewHandler":                "CONTROL_API_SSF_RECEIVER=enabled with the kill publisher configured (ssf_receiver.go)",
	"exec/modelgw.NewInjectionHandler":     "CONTROL_API_INJECTION_MODEL with the model gateway composed (S3, injection_classify.go)",
}

// unassignedPending are inventory constructors no compose code assigns yet, each with the task
// that composes them; an entry that becomes assigned fails the test as stale. Empty since
// assigns shared/kill.NewHandler (mount_shared.go).
var unassignedPending = map[string]string{}

var constructorKey = regexp.MustCompile(`^(modules|shared|exec)/[a-z0-9_/]+\.[A-Z][A-Za-z0-9]*$`)

// handlerAssignments collects every x["<constructor key>"] = ... assignment in files.
func handlerAssignments(files []*ast.File) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, lhs := range assign.Lhs {
				idx, ok := lhs.(*ast.IndexExpr)
				if !ok {
					continue
				}
				lit, ok := idx.Index.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				if key, err := strconv.Unquote(lit.Value); err == nil && constructorKey.MatchString(key) {
					out[key] = true
				}
			}
			return true
		})
	}
	return out
}

// assignmentDrift returns the wanted keys never assigned and the assigned keys not wanted.
func assignmentDrift(assigned map[string]bool, want []string) (missing, stale []string) {
	wanted := map[string]bool{}
	for _, k := range want {
		wanted[k] = true
		if !assigned[k] {
			missing = append(missing, k)
		}
	}
	for k := range assigned {
		if !wanted[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	return missing, stale
}

// parseComposition parses the non-test cmd/control-api sources.
func parseComposition(t *testing.T) []*ast.File {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	if len(files) < 10 {
		t.Fatalf("parsed only %d composition files", len(files))
	}
	return files
}

// Minimal Temporal stubs: enough for compose to build every Temporal-backed group.
type stubExecutor struct{}

func (stubExecutor) ExecuteWorkflow(context.Context, client.StartWorkflowOptions, interface{}, ...interface{}) (client.WorkflowRun, error) {
	return nil, errors.New("stub executor")
}

type stubSignals struct{}

func (stubSignals) SignalWorkflow(context.Context, string, string, string, interface{}) error {
	return errors.New("stub signals")
}

type stubSchedules struct{}

func (stubSchedules) Create(context.Context, client.ScheduleOptions) (client.ScheduleHandle, error) {
	return nil, errors.New("stub schedules")
}

func (stubSchedules) GetHandle(context.Context, string) client.ScheduleHandle { return nil }

// fullComposition composes with every dependency a unit test can provide: the fake database,
// sessions, the status page, the repository policies, an object store, Temporal stubs and a
// model gateway.
func fullComposition(t *testing.T) (*composition, *deps, *entDriver) {
	t.Helper()
	policies, err := loadPolicies(filepath.Join("..", "..", "policies"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	return testComposition(t, func(d *deps) {
		d.cfg.statusPage = true
		d.policies, d.risk = policies, policies.riskMap
		d.resolved, d.install = resolved, install
		d.objects = newStubObjects()
		d.temporal = &temporalDeps{executor: stubExecutor{}, signals: stubSignals{}, schedules: stubSchedules{}, taskQueue: "platform-workflows"}
		d.gateway = &fakeGateway{}
	})
}

// TestMountInventoryPacks pins each group's gate to the pack its module exports or documents.
func TestMountInventoryPacks(t *testing.T) {
	want := map[string][]kernel.PackID{
		"modules/governance/agent.NewHandler": {agent.Pack}, "modules/governance/tool.NewHandler": {tool.Pack},
		"modules/governance/delegation.NewHandler": {shareddelegation.Pack}, "modules/governance/graph.NewHandler": {graph.Pack},
		"modules/governance/contextfw.NewHandler": {contextfw.Pack}, "modules/governance/contextfw.NewIFCHandler": {contextfw.Pack},
		"modules/governance/hitl.NewHandler": {"agp.identity", "exec.temporal"}, "modules/governance/sod.NewHandler": {"agp.identity", "exec.temporal"}, "modules/governance/risk/preview.NewHandler": {"agp.identity", "agp.tools"},
		"modules/governance/a2a.NewHandler": {a2a.Pack}, "modules/governance/bundle.NewHandler": {"agp.hybrid"}, "modules/governance/hybrid.NewRegistryHandler": {"agp.hybrid"},
		"modules/governance/shadow.NewHandler": {shadow.Pack}, "modules/governance/shadow.NewSaaSInventoryHandler": {shadow.Pack, shadow.SaaSInventoryPack},
		"modules/governance/marketplace.NewHandler": {marketplace.Pack}, "modules/governance/autonomy.NewHandler": {autonomy.PackID}, "modules/governance/riskcontext.NewHandler": {"agp.identity"}, "exec/modelgw.Register": {modelgw.PackID}, "exec/modelgw.NewInjectionHandler": {modelgw.PackID}, "exec/modelgw/openai.NewHandler": {modelgw.PackID},
		"modules/governance/sre.NewCostRollupHandler": {"agp.sre"}, "shared/audit.Register": nil, "modules/governance/sod/policyadvisor.NewHandler": {"agp.policy"},
		"modules/governance/verdicts.NewHandler":         {"agp.policy"},
		"modules/governance/sod/policystudio.NewHandler": {"agp.policy"},
		"shared/tenancy.NewHandler":                      nil, "shared/tenancy.NewLifecycleHandler": nil, "shared/kill.NewHandler": nil, "shared/directory.NewHandler": nil, "shared/rbac/rolemap.NewHandler": nil, "shared/rbac/binding.NewHandler": nil, "shared/audit/decisionlog.NewHandler": {"agp.policy"}, "modules/governance/compliance.NewHandler": {"agp.policy"},
		"shared/identity.NewHandler": nil, "shared/identity.NewSetupStatusHandler": nil, "shared/identity/scim.NewHandler": nil, "shared/identity/scim.NewTokenHandler": nil, "shared/identity/setup.NewHandler": nil, "shared/statuspage.Handler": nil,
		"shared/identity.NewPrincipalSessionsHandler": nil,
		"shared/identity.NewProviderHandler":          nil,
		"shared/directory.NewPersonHandler":           nil,
		"shared/telemetry.Readiness":                  nil,
		"shared/ssf.NewHandler":                       nil,
		"modules/governance/eventsub.NewHandler":      {"agp.core"},
		"modules/governance/trustedissuer.NewHandler": {"agp.identity"},
		"shared/audit/archive.NewExportsHandler":      nil,
		"shared/edition.NewHandler":                   {},
	}
	// The copied strings equal the modules' own constants where they export one.
	if preview.PreviewPacks[0] != shareddelegation.Pack {
		t.Fatal("module pack constants changed: update the inventory")
	}
	if len(want) != len(mountInventory) {
		t.Fatalf("pack table has %d entries, inventory %d", len(want), len(mountInventory))
	}
	for _, e := range mountInventory {
		exp, ok := want[e.Constructor]
		if !ok {
			t.Fatalf("no pinned pack for %s", e.Constructor)
		}
		if len(exp) != len(e.Packs) {
			t.Fatalf("%s packs %v, want %v", e.Constructor, e.Packs, exp)
		}
		for i := range exp {
			if exp[i] != e.Packs[i] {
				t.Fatalf("%s packs %v, want %v", e.Constructor, e.Packs, exp)
			}
		}
		if len(e.Packs) == 0 && e.Chain == chainHuman && !strings.HasPrefix(e.Constructor, "shared/") {
			t.Fatalf("module group %s mounted without a pack", e.Constructor)
		}
	}
}

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

// concrete turns a route pattern into a method and a request path.
func concrete(pattern string) (string, string) {
	method, path, _ := strings.Cut(pattern, " ")
	return method, pathParam.ReplaceAllString(path, "01900000-0000-7000-8000-0000000000f1")
}

// TestPackOff404ByteIdentical: with the tenant's pack off, every gated route (CSRF or not)
// answers exactly what an absent route answers.
func TestPackOff404ByteIdentical(t *testing.T) {
	comp, _, _ := testComposition(t, nil)
	absent := do(comp.handler, sessionRequest(http.MethodPost, "/v1/definitely-absent", "", ""))
	if absent.Code != http.StatusNotFound {
		t.Fatalf("absent route = %d", absent.Code)
	}
	wantBody := errorBody(t, absent)
	for _, e := range mountInventory {
		if len(e.Packs) == 0 {
			continue
		}
		for _, pattern := range e.Routes {
			method, path := concrete(pattern)
			for _, csrf := range []string{"", csrfA} {
				w := do(comp.handler, sessionRequest(method, path, `{}`, csrf))
				if w.Code != http.StatusNotFound {
					t.Fatalf("%s pack off (csrf=%q) = %d", pattern, csrf, w.Code)
				}
				got := errorBody(t, w)
				if got["code"] != wantBody["code"] || got["message"] != wantBody["message"] || len(got) != len(wantBody) {
					t.Fatalf("%s pack-off body %v != absent %v", pattern, got, wantBody)
				}
				for _, h := range []string{"Content-Type", "Cache-Control"} {
					if w.Header().Get(h) != absent.Header().Get(h) {
						t.Fatalf("%s header %s %q != %q", pattern, h, w.Header().Get(h), absent.Header().Get(h))
					}
				}
			}
		}
	}
}

// TestUnconfiguredDependency503: a group whose dependencies are not configured stays mounted
// and answers 503 to every authenticated, entitled request (401 without a session).
func TestUnconfiguredDependency503(t *testing.T) {
	comp, _, ents := testComposition(t, nil) // no ObjectStore, no Temporal, no kill publisher
	for _, id := range composedPackIDs() {
		ents.set(tenantA, string(id), "enabled")
	}
	for _, pattern := range []string{"GET /v1/agents", "POST /v1/kill", "GET /v1/approvals", "GET /v1/change-requests", "GET /scim/v2/Users/{id}", "GET /v1/identity/scim-tokens"} {
		method, path := concrete(pattern)
		w := do(comp.handler, sessionRequest(method, path, `{}`, csrfA))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s unconfigured = %d %s", pattern, w.Code, w.Body.String())
		}
		if strings.HasPrefix(pattern, "GET /scim") {
			continue // SCIM authenticates itself
		}
		anon := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		if w := do(comp.handler, anon); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s unauthenticated = %d", pattern, w.Code)
		}
	}
}

// TestHumanListenerServesNoDataplaneRoute: data-plane routes exist only on the mTLS listener.
func TestHumanListenerServesNoDataplaneRoute(t *testing.T) {
	comp, _, ents := testComposition(t, nil)
	for _, id := range composedPackIDs() {
		ents.set(tenantA, string(id), "enabled")
	}
	patterns := []string{"POST /v1/hybrid/work-pull", "POST /v1/hybrid/heartbeat", "GET /v1/kill/snapshot"}
	for _, e := range dataplaneInventory {
		patterns = append(patterns, e.Routes...)
	}
	human := map[string]bool{}
	for _, e := range mountInventory {
		for _, r := range e.Routes {
			human[r] = true
		}
	}
	for _, pattern := range patterns {
		if human[pattern] {
			t.Fatalf("%s is on the human inventory", pattern)
		}
		method, path := concrete(pattern)
		w := do(comp.handler, sessionRequest(method, path, `{}`, csrfA))
		// GET /v1/kill/snapshot would match the kill view route GET /v1/kill/{id} (an id of
		// "snapshot" is never a UUIDv7); every other data-plane path is unrouted.
		if pattern == "GET /v1/kill/snapshot" {
			if w.Code == http.StatusOK {
				t.Fatalf("%s served on the human listener", pattern)
			}
			continue
		}
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s on the human listener = %d", pattern, w.Code)
		}
	}
}

// TestStatusPublic: GET /status is public and tenant-free when enabled, absent otherwise.
func TestStatusPublic(t *testing.T) {
	src := statuspage.SourceFunc(func(context.Context) map[statuspage.Signal]statuspage.Reading { return nil })
	on, _, _ := testComposition(t, func(d *deps) { d.cfg.statusPage = true; d.status = src })
	w := do(on.handler, httptest.NewRequest(http.MethodGet, "/status", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/status without a session = %d", w.Code)
	}
	if strings.Contains(w.Body.String(), tenantA) {
		t.Fatal("status page leaked a tenant")
	}
	off, _, _ := testComposition(t, nil)
	if w := do(off.handler, httptest.NewRequest(http.MethodGet, "/status", nil)); w.Code != http.StatusNotFound {
		t.Fatalf("/status disabled = %d", w.Code)
	}
}

// TestDataRoutesAnswerUnmounted404: run-start break-glass is in no inventory row,
// and with every pack this composition gates on enabled for the tenant, it and sample data-plane
// routes answer the byte-identical 404 of an absent route (CSRF or not); a composed route with
// the same packs on is reached (control).
func TestDataRoutesAnswerUnmounted404(t *testing.T) {
	const breakGlass = "POST /v1/agents/{id}/runs/break-glass"
	for _, e := range append(append([]inventoryEntry{}, mountInventory...), dataplaneInventory...) {
		for _, r := range e.Routes {
			if r == breakGlass || strings.Contains(r, "/runs/break-glass") {
				t.Fatalf("%s mounts %s", e.Constructor, r)
			}
		}
	}
	comp, _, ents := testComposition(t, nil)
	for _, id := range composedPackIDs() {
		ents.set(tenantA, string(id), "enabled")
	}
	absent := do(comp.handler, sessionRequest(http.MethodPost, "/v1/definitely-absent", `{}`, csrfA))
	if absent.Code != http.StatusNotFound {
		t.Fatalf("absent route = %d", absent.Code)
	}
	want := errorBody(t, absent)
	for _, pattern := range []string{breakGlass, "GET /v1/datasets", "POST /v1/datasets", "GET /v1/queues", "POST /v1/evaluations",
		"GET /v1/qualifications", "POST /v1/qualifications/{id}/override", "GET /v1/qualifications/{id}/attestation", "GET /v1/benchmarks",
		"GET /v1/campaigns", "GET /v1/rubrics", "POST /v1/intake/items", "GET /v1/qualification-notifications"} {
		method, path := concrete(pattern)
		for _, csrf := range []string{"", csrfA} {
			w := do(comp.handler, sessionRequest(method, path, `{}`, csrf))
			got := errorBody(t, w)
			if w.Code != http.StatusNotFound || got["code"] != want["code"] || got["message"] != want["message"] || len(got) != len(want) ||
				w.Header().Get("Content-Type") != absent.Header().Get("Content-Type") || w.Header().Get("Cache-Control") != absent.Header().Get("Cache-Control") {
				t.Fatalf("%s (csrf=%q) = %d %v, want the absent route's 404 %v", pattern, csrf, w.Code, got, want)
			}
		}
	}
	// Control: a composed route under the same packs is not the 404 (the fake database: 503).
	if w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/agents", "", "")); w.Code == http.StatusNotFound {
		t.Fatalf("composed GET /v1/agents = %d", w.Code)
	}
}

// TestRouteCollectorCoversAliasedRegistrations: a route registered through a method value
// (reg := mux.HandleFunc), a var-declared alias or a method expression
// ((*http.ServeMux).HandleFunc(mux, ...)) is inventoried like a direct mux.HandleFunc call.
func TestRouteCollectorCoversAliasedRegistrations(t *testing.T) {
	const src = `package x

import "net/http"

func Direct(mux *http.ServeMux) { mux.HandleFunc("GET /v1/direct", nil) }

func Aliased(mux *http.ServeMux) {
	reg := mux.HandleFunc
	reg("GET /v1/aliased", nil)
	var h = mux.Handle
	h("POST /v1/declared", nil)
	(*http.ServeMux).HandleFunc(mux, "PUT /v1/expr", nil)
	other := mux.Handle
	other(dynamicPattern(), nil)
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	p := &goPkg{values: map[string]ast.Expr{}, valueFile: map[string]*ast.File{}, funcs: map[string]*ast.FuncDecl{}, funcFile: map[string]*ast.File{}, files: []*ast.File{file}}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok {
			p.funcs[fd.Name.Name], p.funcFile[fd.Name.Name] = fd, file
		}
	}
	r := &routeResolver{fset: fset, pkgs: map[string]*goPkg{}}
	got, _ := r.collect(p, file, p.funcs["Direct"], map[string]bool{})
	if len(got) != 1 || got[0] != "GET /v1/direct" {
		t.Fatalf("direct registration: %v", got)
	}
	got, unresolved := r.collect(p, file, p.funcs["Aliased"], map[string]bool{})
	want := map[string]bool{"GET /v1/aliased": true, "POST /v1/declared": true, "PUT /v1/expr": true}
	if len(got) != len(want) {
		t.Fatalf("aliased registrations = %v, want %v", got, want)
	}
	for _, g := range got {
		if !want[g] {
			t.Fatalf("unexpected pattern %q in %v", g, got)
		}
	}
	if len(unresolved) != 1 || !strings.Contains(unresolved[0], "dynamicPattern") {
		t.Fatalf("a non-literal aliased pattern must be reported unresolved (fail closed): %v", unresolved)
	}
}
