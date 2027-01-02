package main

// Route-vs-spec conformance. Every route control-api and tool-gw mount is compared with
// api/openapi/platform-v1.yaml in both directions; known gaps sit in api/openapi/route-gaps.txt, and the tests
// fail on a stale row too, so the list can only shrink. Method plus path compare; path parameter names are ignored.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/modelgw/openai"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
)

const (
	specPath = "../../api/openapi/platform-v1.yaml"
	gapsPath = "../../api/openapi/route-gaps.txt"
)

var (
	paramRe     = regexp.MustCompile(`\{[^}]*\}`)
	specMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}
)

// routeSet maps a normalised "METHOD /path" to where it came from.
type routeSet map[string]string

// normRoute turns "GET /v1/x/{id}" into "GET /v1/x/{}".
func normRoute(method, path string) string {
	return method + " " + paramRe.ReplaceAllString(path, "{}")
}

// normPattern normalises a net/http pattern; ok is false for a pattern with no method (the "/" catch-all).
func normPattern(pattern string) (string, bool) {
	method, path, found := strings.Cut(pattern, " ")
	if !found || !specMethods[method] {
		return "", false
	}
	return normRoute(method, strings.TrimSpace(path)), true
}

func (s routeSet) addPatterns(source string, patterns ...string) {
	for _, p := range patterns {
		if key, ok := normPattern(p); ok {
			s[key] = source
		}
	}
}

// gapEntry is one row of route-gaps.txt.
type gapEntry struct{ kind, binary, key string }

// parseGaps parses route-gaps.txt: "<kind> <binary> <METHOD> <path> # <reason>".
func parseGaps(text string) ([]gapEntry, error) {
	var out []gapEntry
	seen := map[string]int{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		head, reason, found := strings.Cut(line, " # ")
		if !found || strings.TrimSpace(reason) == "" {
			return nil, fmt.Errorf("line %d: a row needs a non-empty reason after ' # '", i+1)
		}
		f := strings.Fields(head)
		if len(f) != 4 {
			return nil, fmt.Errorf("line %d: want <kind> <binary> <METHOD> <path>, got %d tokens", i+1, len(f))
		}
		kind, binary, method, path := f[0], f[1], f[2], f[3]
		switch {
		case kind == "unspecified" && (binary == "control-api" || binary == "tool-gw"):
		case kind == "unmounted" && binary == "spec":
		case kind != "unspecified" && kind != "unmounted":
			return nil, fmt.Errorf("line %d: unknown kind %q", i+1, kind)
		case binary != "control-api" && binary != "tool-gw" && binary != "spec":
			return nil, fmt.Errorf("line %d: unknown binary %q", i+1, binary)
		default:
			return nil, fmt.Errorf("line %d: kind %q does not fit binary %q", i+1, kind, binary)
		}
		if !specMethods[method] {
			return nil, fmt.Errorf("line %d: unknown method %q", i+1, method)
		}
		if !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("line %d: path %q must start with /", i+1, path)
		}
		key := normRoute(method, path)
		dup := kind + " " + binary + " " + key
		if first, ok := seen[dup]; ok {
			return nil, fmt.Errorf("line %d: duplicate of line %d (%s)", i+1, first, dup)
		}
		seen[dup] = i + 1
		out = append(out, gapEntry{kind, binary, key})
	}
	return out, nil
}

func loadGaps(t *testing.T) []gapEntry {
	t.Helper()
	raw, err := os.ReadFile(gapsPath)
	if err != nil {
		t.Fatalf("read %s: %v", gapsPath, err)
	}
	gaps, err := parseGaps(string(raw))
	if err != nil {
		t.Fatalf("%s: %v", gapsPath, err)
	}
	return gaps
}

// gapSet returns the allowlist keys of one kind and binary.
func gapSet(gaps []gapEntry, kind, binary string) routeSet {
	out := routeSet{}
	for _, g := range gaps {
		if g.kind == kind && g.binary == binary {
			out[g.key] = "api/openapi/route-gaps.txt"
		}
	}
	return out
}

// parseSpecOps lists the operations of an OpenAPI document's paths.
func parseSpecOps(doc []byte) (routeSet, error) {
	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(doc, &spec); err != nil {
		return nil, err
	}
	out := routeSet{}
	for path, item := range spec.Paths {
		for m := range item {
			if method := strings.ToUpper(m); specMethods[method] {
				out[normRoute(method, path)] = "platform-v1.yaml"
			}
		}
	}
	return out, nil
}

func loadSpecOps(t *testing.T) routeSet {
	t.Helper()
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}
	ops, err := parseSpecOps(raw)
	if err != nil || len(ops) == 0 {
		t.Fatalf("%s: %d operations, err %v", specPath, len(ops), err)
	}
	return ops
}

func sortedKeys(s routeSet) []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// compareRoutes checks one binary's mounted routes against the spec and its unspecified allowlist (checks 1 and 2).
func compareRoutes(mounted, spec, unspecified routeSet) []string {
	var problems []string
	for _, k := range sortedKeys(mounted) {
		if _, inSpec := spec[k]; !inSpec {
			if _, ok := unspecified[k]; !ok {
				problems = append(problems, fmt.Sprintf("%s (%s) is mounted but not in the spec: document it or add an unspecified row to api/openapi/route-gaps.txt", k, mounted[k]))
			}
		}
	}
	for _, k := range sortedKeys(unspecified) {
		if _, inSpec := spec[k]; inSpec {
			problems = append(problems, fmt.Sprintf("%s: stale unspecified row, the route is in the spec now; remove the row", k))
		}
		if _, ok := mounted[k]; !ok {
			problems = append(problems, fmt.Sprintf("%s: stale unspecified row, the route is no longer mounted; remove the row", k))
		}
	}
	return problems
}

// compareSpecOps checks every spec operation is mounted by some binary or listed unmounted (checks 3 and 4).
func compareSpecOps(spec, mountedAny, unmounted routeSet) []string {
	var problems []string
	for _, k := range sortedKeys(spec) {
		if _, ok := mountedAny[k]; !ok {
			if _, listed := unmounted[k]; !listed {
				problems = append(problems, fmt.Sprintf("%s is in the spec but mounted by neither binary: mount it or add an unmounted row to api/openapi/route-gaps.txt", k))
			}
		}
	}
	for _, k := range sortedKeys(unmounted) {
		if _, ok := mountedAny[k]; ok {
			problems = append(problems, fmt.Sprintf("%s: stale unmounted row, a binary mounts it now; remove the row", k))
		}
		if _, ok := spec[k]; !ok {
			problems = append(problems, fmt.Sprintf("%s: stale unmounted row, the route is not in the spec; remove the row", k))
		}
	}
	return problems
}

// scanMuxLiterals returns the literal "METHOD /path" patterns a source registers with Handle or HandleFunc on
// one of the named receivers. Patterns with no method (the "/" catch-all) and non-literal patterns are ignored.
func scanMuxLiterals(src string, receivers ...string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "src.go", src, 0)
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
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if pattern, err := strconv.Unquote(lit.Value); err == nil {
			if key, ok := normPattern(pattern); ok {
				out = append(out, key)
			}
		}
		return true
	})
	return out, nil
}

// controlAPIMounted is the control-api mounted set: both inventories plus the literals mount.go registers.
func controlAPIMounted() routeSet {
	s := routeSet{}
	for _, e := range mountInventory {
		s.addPatterns("mountInventory "+e.Constructor, e.Routes...)
	}
	for _, e := range dataplaneInventory {
		s.addPatterns("dataplaneInventory "+e.Constructor, e.Routes...)
	}
	s.addPatterns("mount.go", "GET /healthz", "GET /metrics", "GET /api/v1/packs")
	return s
}

// toolGWRoutes are the tool-gw routes control-api's spec-operation check treats as mounted (check 3): the
// toolgw constants (the run relay's two included) and the three probe routes; cmd/tool-gw's test
// proves them against the real mux.
func toolGWRoutes() routeSet {
	s := routeSet{}
	s.addPatterns("toolgw", toolgw.RoutePattern, toolgw.IdentityRoutePattern, toolgw.RunRelayStartPattern, toolgw.RunRelayEndPattern,
		"GET /healthz", "GET /metrics", "GET /readyz")
	return s
}

func TestControlAPIRoutesAreInSpecOrAllowlisted(t *testing.T) {
	problems := compareRoutes(controlAPIMounted(), loadSpecOps(t), gapSet(loadGaps(t), "unspecified", "control-api"))
	// compareRoutes also reports stale rows; this test owns only check 1.
	for _, p := range problems {
		if strings.Contains(p, "is mounted but not in the spec") {
			t.Error(p)
		}
	}
}

func TestAllowlistHasNoStaleEntries(t *testing.T) {
	gaps, spec, mounted := loadGaps(t), loadSpecOps(t), controlAPIMounted()
	for _, p := range compareRoutes(mounted, spec, gapSet(gaps, "unspecified", "control-api")) {
		if strings.Contains(p, "stale") {
			t.Error(p)
		}
	}
	any := routeSet{}
	for k, v := range mounted {
		any[k] = v
	}
	for k, v := range toolGWRoutes() {
		any[k] = v
	}
	for _, p := range compareSpecOps(spec, any, gapSet(gaps, "unmounted", "spec")) {
		if strings.Contains(p, "stale") {
			t.Error(p)
		}
	}
}

func TestSpecOperationsAreMounted(t *testing.T) {
	any := controlAPIMounted()
	for k, v := range toolGWRoutes() {
		any[k] = v
	}
	for _, p := range compareSpecOps(loadSpecOps(t), any, gapSet(loadGaps(t), "unmounted", "spec")) {
		if !strings.Contains(p, "stale") {
			t.Error(p)
		}
	}
}

// hybridWorkerRoutes are the only routes hybrid_worker.go may register: the separate --mode=hybrid-worker process.
var hybridWorkerRoutes = map[string]bool{"GET /healthz": true, "GET /readyz": true, "GET /metrics": true}

func TestControlAPIMountedSetIsComplete(t *testing.T) {
	mounted := controlAPIMounted()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob: %v (%d files)", err, len(files))
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		found, err := scanMuxLiterals(string(raw), "mux")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, k := range found {
			if name == "hybrid_worker.go" {
				if !hybridWorkerRoutes[k] {
					t.Errorf("%s registers %s: the hybrid-worker mux may serve only healthz, readyz and metrics", name, k)
				}
				continue
			}
			if _, ok := mounted[k]; !ok {
				t.Errorf("%s registers %s directly beside the inventory: add it to the inventory or to controlAPIMounted", name, k)
			}
		}
	}
}

func TestScanMuxLiteralsPositiveControls(t *testing.T) {
	const base = "package main\nfunc f() {\n"
	cases := []struct {
		name, body string
		want       []string
	}{
		{"extra literal is found", `mux.Handle("GET /v1/extra/{id}", h)`, []string{"GET /v1/extra/{}"}},
		{"HandleFunc is found", `mux.HandleFunc("POST /v1/other", h)`, []string{"POST /v1/other"}},
		{"bare slash is ignored", `mux.HandleFunc("/", notFound)`, nil},
		{"other receiver is ignored", `other.Handle("GET /v1/not-mux", h)`, nil},
		{"non-literal is ignored", `mux.Handle(route, chain)`, nil},
	}
	for _, c := range cases {
		got, err := scanMuxLiterals(base+c.body+"\n}\n", "mux")
		if err != nil || len(got) != len(c.want) || strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v (err %v), want %v", c.name, got, err, c.want)
		}
	}
	// The hybrid worker file is scanned by the completeness test with a subset rule, never skipped silently.
	raw, err := os.ReadFile("hybrid_worker.go")
	if err != nil {
		t.Fatal(err)
	}
	found, err := scanMuxLiterals(string(raw), "mux")
	if err != nil || len(found) == 0 {
		t.Fatalf("hybrid_worker.go: %v (err %v): the scan must see the worker's probe routes", found, err)
	}
	extra, _ := scanMuxLiterals(string(raw)+"\nfunc g() { mux.Handle(\"GET /v1/new\", nil) }\n", "mux")
	if len(extra) != len(found)+1 {
		t.Errorf("an added literal in hybrid_worker.go source was not seen: %v", extra)
	}
}

func TestAllowlistParserRejectsBadLines(t *testing.T) {
	good := "unspecified control-api GET /v1/x/{id} # documented later\n"
	if got, err := parseGaps("# comment\n\n" + good + "unmounted spec POST /v1/y # not mounted\n"); err != nil || len(got) != 2 {
		t.Fatalf("good input: %v %v", got, err)
	}
	bad := map[string]string{
		"missing reason":        "unspecified control-api GET /v1/x\n",
		"empty reason":          "unspecified control-api GET /v1/x #   \n",
		"unknown kind":          "missing control-api GET /v1/x # r\n",
		"unknown binary":        "unspecified control-plane GET /v1/x # r\n",
		"unmounted with binary": "unmounted control-api GET /v1/x # r\n",
		"unspecified with spec": "unspecified spec GET /v1/x # r\n",
		"too few tokens":        "unspecified GET /v1/x # r\n",
		"too many tokens":       "unspecified control-api GET /v1/x extra # r\n",
		"unknown method":        "unspecified control-api FETCH /v1/x # r\n",
		"lowercase method":      "unspecified control-api get /v1/x # r\n",
		"duplicate":             good + "unspecified control-api GET /v1/x/{n} # again\n",
	}
	for name, text := range bad {
		if _, err := parseGaps(text); err == nil {
			t.Errorf("%s: parser accepted %q", name, text)
		}
	}
	// The same route for another binary or kind is not a duplicate.
	if _, err := parseGaps(good + "unspecified tool-gw GET /v1/x/{id} # other binary\n"); err != nil {
		t.Errorf("different binary rejected: %v", err)
	}
}

func TestCompareRoutesPositiveControls(t *testing.T) {
	set := func(keys ...string) routeSet {
		s := routeSet{}
		for _, k := range keys {
			s[k] = "test"
		}
		return s
	}
	cases := []struct {
		name                 string
		mounted, spec, allow routeSet
		wantProblems         int
	}{
		{"all documented", set("GET /a/{}"), set("GET /a/{}"), set(), 0},
		{"mounted route missing from spec", set("GET /a"), set(), set(), 1},
		{"method is compared", set("POST /a"), set("GET /a"), set(), 1},
		{"allowlisted gap passes", set("GET /a"), set(), set("GET /a"), 0},
		{"stale row now in spec", set("GET /a"), set("GET /a"), set("GET /a"), 1},
		{"stale row no longer mounted", set(), set(), set("GET /a"), 1},
		{"empty mounted set with a spec is not an error here", set(), set("GET /a"), set(), 0},
	}
	for _, c := range cases {
		if got := compareRoutes(c.mounted, c.spec, c.allow); len(got) != c.wantProblems {
			t.Errorf("compareRoutes %s: %d problems %v, want %d", c.name, len(got), got, c.wantProblems)
		}
	}
	// Parameter names are ignored, and a method-less pattern is not a route.
	if normRoute("GET", "/v1/x/{id}") != normRoute("GET", "/v1/x/{n}") {
		t.Error("parameter names must not matter")
	}
	if _, ok := normPattern("/"); ok {
		t.Error("the catch-all is not a route")
	}
	ops, err := parseSpecOps([]byte("paths:\n  /v1/x/{id}:\n    get: {}\n    parameters: []\n    post: {}\n"))
	if err != nil || len(ops) != 2 {
		t.Errorf("parseSpecOps: %v %v (non-method keys must be skipped)", ops, err)
	}
	spec := set("GET /a", "GET /b")
	if got := compareSpecOps(spec, set("GET /a"), set()); len(got) != 1 {
		t.Errorf("spec op mounted by neither: %v", got)
	}
	if got := compareSpecOps(spec, set("GET /a"), set("GET /b")); len(got) != 0 {
		t.Errorf("unmounted row should pass: %v", got)
	}
	if got := compareSpecOps(spec, set("GET /a", "GET /b"), set("GET /b")); len(got) != 1 {
		t.Errorf("stale unmounted row (now mounted): %v", got)
	}
	if got := compareSpecOps(spec, set("GET /a", "GET /b"), set("GET /c")); len(got) != 1 {
		t.Errorf("stale unmounted row (not in spec): %v", got)
	}
}

// operationIDFor is the operationId convention: the lower-case method, then each path segment in order.
// A version segment (v1, v2) is dropped; a literal segment is split on '-', '_' and '.' and each piece is
// capitalised ("evidence-trail" is "EvidenceTrail", "Users" stays "Users"); a {param} segment is "By" plus the
// parameter name converted the same way ("{run_id}" is "ByRunId").
func operationIDFor(method, path string) string {
	pieces := func(s string) string {
		var b strings.Builder
		for _, p := range regexp.MustCompile(`[-_.]`).Split(s, -1) {
			if p != "" {
				b.WriteString(strings.ToUpper(p[:1]) + p[1:])
			}
		}
		return b.String()
	}
	id := strings.ToLower(method)
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		switch {
		case regexp.MustCompile(`^v[0-9]+$`).MatchString(seg):
		case strings.HasPrefix(seg, "{"):
			id += "By" + pieces(strings.Trim(seg, "{}"))
		default:
			id += pieces(seg)
		}
	}
	return id
}

type secReq = map[string][]string

// expectedSecurity is the security a spec operation must declare, by the surface that serves it.
func expectedSecurity(method, path string) []secReq {
	key := normRoute(method, path)
	for _, e := range mountInventory {
		for _, p := range e.Routes {
			if k, ok := normPattern(p); ok && k == key {
				switch e.Chain {
				case chainPublic:
					// Console P0-2: the /auth/sessions routes sit on the public chain but authenticate the session
					// cookie (and, on a write, the CSRF token) in internal/shared/identity, so they declare both. GET
					// /auth/session authenticates the session cookie the same way.
					if !strings.HasPrefix(path, "/auth/sessions") && path != "/auth/session" {
						return []secReq{}
					}
				case chainOwnAuth:
					return []secReq{{"scimBearer": {}}}
				}
			}
		}
	}
	for _, e := range dataplaneInventory {
		for _, p := range e.Routes {
			if k, ok := normPattern(p); ok && k == key {
				return []secReq{{"dataplaneMtls": {}}}
			}
		}
	}
	for _, p := range []string{toolgw.RoutePattern, toolgw.IdentityRoutePattern, toolgw.RunRelayStartPattern, toolgw.RunRelayEndPattern} {
		if k, ok := normPattern(p); ok && k == key {
			return []secReq{{"agentJwtSvid": {}}}
		}
	}
	if k, _ := normPattern(modelgw.InjectionRoute); k == key {
		return []secReq{{"serviceMtls": {}}, {"serviceJwtSvid": {}}}
	}
	// the chat completions route serves an agent bearer only (chat_completions.go).
	if k, _ := normPattern(openai.RoutePattern); k == key {
		return []secReq{{"agentJwtSvid": {}}}
	}
	if method == "GET" {
		return []secReq{{"sessionCookie": {}}}
	}
	return []secReq{{"sessionCookie": {}, "csrfToken": {}}}
}

// asSecurity converts a decoded YAML security value; ok is false when it is absent or not a list of maps of lists.
func asSecurity(v any) ([]secReq, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := []secReq{}
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		req := secReq{}
		for name, scopes := range m {
			l, ok := scopes.([]any)
			if !ok || len(l) != 0 {
				return nil, false
			}
			req[name] = []string{}
		}
		out = append(out, req)
	}
	return out, true
}

func TestSpecOperationsHaveOperationIDAndSecurity(t *testing.T) {
	raw, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths      map[string]map[string]any `yaml:"paths"`
		Components struct {
			SecuritySchemes map[string]struct {
				Type string `yaml:"type"`
			} `yaml:"securitySchemes"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	wantSchemes := map[string]string{"sessionCookie": "apiKey", "csrfToken": "apiKey", "scimBearer": "http", "serviceMtls": "mutualTLS",
		"serviceJwtSvid": "http", "agentJwtSvid": "http", "dataplaneMtls": "mutualTLS"}
	if len(spec.Components.SecuritySchemes) != len(wantSchemes) {
		t.Errorf("components.securitySchemes has %d schemes, want exactly %d", len(spec.Components.SecuritySchemes), len(wantSchemes))
	}
	for name, typ := range wantSchemes {
		if got := spec.Components.SecuritySchemes[name].Type; got != typ {
			t.Errorf("securityScheme %s: type %q, want %q", name, got, typ)
		}
	}
	ids, operations := map[string]string{}, 0
	for path, item := range spec.Paths {
		for m, body := range item {
			method := strings.ToUpper(m)
			if !specMethods[method] {
				continue
			}
			operations++
			op, _ := body.(map[string]any)
			where := method + " " + path
			id, _ := op["operationId"].(string)
			if id != operationIDFor(method, path) {
				t.Errorf("%s: operationId %q, want %q", where, id, operationIDFor(method, path))
			}
			if first, dup := ids[id]; dup {
				t.Errorf("%s: operationId %q is already used by %s", where, id, first)
			}
			ids[id] = where
			got, ok := asSecurity(op["security"])
			if !ok {
				t.Errorf("%s: security is missing or not a list of requirement objects", where)
				continue
			}
			for _, req := range got {
				for name := range req {
					if _, defined := spec.Components.SecuritySchemes[name]; !defined {
						t.Errorf("%s: security names %q, which components.securitySchemes does not define", where, name)
					}
				}
			}
			if want := expectedSecurity(method, path); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: security %v, want %v", where, got, want)
			}
		}
	}
	if operations == 0 {
		t.Fatal("no operations found")
	}
}
