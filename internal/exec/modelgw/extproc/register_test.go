package extproc

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/toolchainpin"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"
)

const repoRoot = "../../../.."

const extProcService = "envoy.service.ext_proc.v3.ExternalProcessor"

func resolution(packs ...kernel.PackID) kernel.Resolution { return kernel.Resolution{Enabled: packs} }

// TestEnvoyFlagOffUsesGoProxy is the rollback test: with
// exec.models.envoy.enabled=false no ext_proc service is registered (so the
// Envoy workload has nothing to call and the chart renders none), while the
// Go proxy route keeps serving the same request with the same bytes.
func TestEnvoyFlagOffUsesGoProxy(t *testing.T) {
	f := loadParity(t)
	env := newFixtureEnv(t, f)
	want, err := newFixtureEnv(t, f).direct(t, f.ModelRequest)
	if err != nil {
		t.Fatal(err)
	}

	gs := grpc.NewServer()
	srv, err := Register(gs, resolution(modelgw.PackID), Config{Enabled: false, Gateway: env.gateway, Authenticator: fixtureAuthenticator(f)})
	if err != nil || srv != nil {
		t.Fatalf("flag off: Register = (%v, %v), want (nil, nil)", srv, err)
	}
	if _, ok := gs.GetServiceInfo()[extProcService]; ok {
		t.Fatal("flag off still registered the ext_proc service")
	}

	// The rollback target is the unchanged P2 Go proxy route.
	mux := http.NewServeMux()
	mounted, err := modelgw.Register(mux, resolution(modelgw.PackID), modelgw.Config{Enabled: true, Gateway: env.gateway})
	if err != nil || !mounted {
		t.Fatalf("Go proxy route not mounted: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/model-gateway/completions", bytes.NewReader(f.body(t)))
	r.Header.Set("Authorization", "Bearer "+f.BearerTokens.Tenant)
	w := httptest.NewRecorder()
	env.wrapTenant(mux).ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("Go proxy status %d: %s", w.Code, w.Body.String())
	}
	requireSameBytes(t, "Go proxy rollback", w.Body.Bytes(), want)

	// Flag on but the exec.modelgw pack off: nothing is registered either.
	gs2 := grpc.NewServer()
	if srv, err := Register(gs2, resolution(), Config{Enabled: true, Gateway: env.gateway, Authenticator: fixtureAuthenticator(f)}); err != nil || srv != nil {
		t.Fatalf("pack off: Register = (%v, %v), want (nil, nil)", srv, err)
	}
	if _, ok := gs2.GetServiceInfo()[extProcService]; ok {
		t.Fatal("pack off still registered the ext_proc service")
	}

	// Flag on and pack on: the service is registered; the Go route is untouched.
	gs3 := grpc.NewServer()
	srv3, err := Register(gs3, resolution(modelgw.PackID), Config{Enabled: true, Gateway: env.gateway, Authenticator: fixtureAuthenticator(f)})
	if err != nil || srv3 == nil {
		t.Fatalf("flag on: Register = (%v, %v)", srv3, err)
	}
	if _, ok := gs3.GetServiceInfo()[extProcService]; !ok {
		t.Fatal("flag on did not register the ext_proc service")
	}
	if _, err := Register(nil, resolution(modelgw.PackID), Config{Enabled: true, Gateway: env.gateway, Authenticator: fixtureAuthenticator(f)}); err == nil {
		t.Fatal("nil grpc server accepted")
	}
	if _, err := Register(grpc.NewServer(), resolution(modelgw.PackID), Config{Enabled: true}); err == nil {
		t.Fatal("enabled without gateway/authenticator accepted")
	}
	if FlagKey != "exec.models.envoy.enabled" {
		t.Fatalf("flag key %q", FlagKey)
	}
}

// wrapTenant binds the tenant the fixture authenticator resolves, standing in
// for the P0 authentication middleware in front of the Go route.
func (e *fixtureEnv) wrapTenant(next http.Handler) http.Handler {
	auth := fixtureAuthenticator(e.f)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tenant, err := auth.Authenticate(r); err == nil {
			if ctx, err := tenancy.WithTenant(r.Context(), tenant); err == nil {
				r = r.WithContext(ctx)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// spyGateway records every Complete call and answers with a fixed decision.
type spyGateway struct {
	mu    sync.Mutex
	calls []modelgw.ModelRequest
	resp  modelgw.ModelResponse
	err   error
}

func (s *spyGateway) Complete(_ context.Context, req modelgw.ModelRequest) (modelgw.ModelResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, req)
	return s.resp, s.err
}

// TestExtProcRegisterDoesNotRewriteComplete proves Complete stays the policy
// owner: the P2 interface is unchanged, ext_proc hands Complete exactly the
// ModelRequest the Go proxy would (tenant from authentication only), and
// whatever Complete decides is what Envoy returns — ext_proc adds no allow
// path of its own.
func TestExtProcRegisterDoesNotRewriteComplete(t *testing.T) {
	f := loadParity(t)

	// 1. The P2 ModelGateway contract is exactly Complete(ctx, ModelRequest) (ModelResponse, error).
	iface := reflect.TypeOf((*modelgw.ModelGateway)(nil)).Elem()
	if iface.NumMethod() != 1 || iface.Method(0).Name != "Complete" {
		t.Fatalf("ModelGateway method set changed: %d methods", iface.NumMethod())
	}
	m := iface.Method(0).Type
	if m.NumIn() != 2 || m.In(0) != reflect.TypeOf((*context.Context)(nil)).Elem() || m.In(1) != reflect.TypeOf(modelgw.ModelRequest{}) ||
		m.NumOut() != 2 || m.Out(0) != reflect.TypeOf(modelgw.ModelResponse{}) || m.Out(1) != reflect.TypeOf((*error)(nil)).Elem() {
		t.Fatalf("Complete signature changed: %v", m)
	}

	// 2. Allow: exactly one Complete call carrying the fixture ModelRequest.
	spy := &spyGateway{resp: modelgw.ModelResponse{Model: "spy", Output: "decided-by-complete", IdempotencyKey: f.ModelRequest.IdempotencyKey}}
	gs := grpc.NewServer()
	srv, err := Register(gs, resolution(modelgw.PackID), Config{Enabled: true, Gateway: spy, Authenticator: fixtureAuthenticator(f)})
	if err != nil || srv == nil {
		t.Fatal(err)
	}
	c := newUnitClient(t, srv)
	msgs := []*extprocv3.ProcessingRequest{headerMsg(requestHeaders("POST", "/api/v1/model-gateway/completions", f.BearerTokens.Tenant), false), bodyMsg(f.body(t), true)}
	resps, err := c.exchange(t, context.Background(), msgs)
	if err != nil {
		t.Fatal(err)
	}
	st, _, body := immediate(t, resps)
	if st != 200 || !strings.Contains(string(body), "decided-by-complete") {
		t.Fatalf("allow did not carry Complete's response: %d %s", st, body)
	}
	if len(spy.calls) != 1 || !reflect.DeepEqual(spy.calls[0], f.ModelRequest) {
		t.Fatalf("Complete calls %+v, want exactly [%+v]", spy.calls, f.ModelRequest)
	}

	// 3. Deny: Complete's refusal is final; ext_proc does not retry or fall through.
	for _, deny := range []error{modelgw.ErrBudgetExceeded, modelgw.ErrNotFound, modelgw.ErrProviderFailed, errors.New("unclassified")} {
		spy := &spyGateway{err: deny}
		srv, err := NewServer(Options{Gateway: spy, Authenticator: fixtureAuthenticator(f)})
		if err != nil {
			t.Fatal(err)
		}
		resps, err := newUnitClient(t, srv).exchange(t, context.Background(), msgs)
		if err != nil {
			t.Fatal(err)
		}
		assertNoBodyContinue(t, resps)
		st, _, _ := immediate(t, resps)
		want, _, _ := modelgw.StatusFor(deny)
		if st != want || len(spy.calls) != 1 {
			t.Fatalf("%v: status %d (want %d), Complete calls %d", deny, st, want, len(spy.calls))
		}
	}

	// 4. The package defines no decision method of its own and imports no
	//    governance/dataeval internals.
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, parser.ImportsOnly|parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range pkgs {
		for name, file := range pkg.Files {
			for _, imp := range file.Imports {
				if p := strings.Trim(imp.Path.Value, `"`); strings.HasPrefix(p, "github.com/pingalert/agent-guard/internal/modules/") {
					t.Fatalf("%s imports %s (cross-plane)", name, p)
				}
			}
		}
	}
	for _, name := range []string{"server.go", "codec.go", "register.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && (fn.Name.Name == "Complete" || fn.Name.Name == "Decide" || fn.Name.Name == "Allow") {
				t.Fatalf("%s defines %s: ext_proc must not own a policy decision", name, fn.Name.Name)
			}
		}
	}
}

// --- Helm fragment/template and toolchain contract --------------------------------------

func readRepo(t testing.TB, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var pinnedEnvoy = regexp.MustCompile(`docker\.io/envoyproxy/envoy:v1\.39\.1@sha256:[a-f0-9]{64}`)

// pinnedEnvoyImage is the Envoy line of deploy/images.lock (the toolchain
// source of truth); nothing in this package may invent another digest.
func pinnedEnvoyImage(t testing.TB) string {
	t.Helper()
	for _, line := range strings.Split(readRepo(t, "deploy/images.lock"), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "Envoy" {
			return fields[1]
		}
	}
	t.Fatal("deploy/images.lock has no Envoy line")
	return ""
}

type envoyFragment struct {
	Exec struct {
		Models struct {
			Envoy map[string]any `yaml:"envoy"`
		} `yaml:"models"`
	} `yaml:"exec"`
}

func loadFragment(t testing.TB) map[string]any {
	t.Helper()
	var fr envoyFragment
	if err := yaml.Unmarshal([]byte(readRepo(t, "deploy/helm/platform/values-fragments/envoy-ai-gw.yaml")), &fr); err != nil {
		t.Fatal(err)
	}
	if fr.Exec.Models.Envoy == nil {
		t.Fatal("fragment has no exec.models.envoy")
	}
	return fr.Exec.Models.Envoy
}

// TestEnvoyImageIsExactPinnedDigest: an invented or floating digest fails the
// toolchain contract. The fragment, images.lock and the toolchain pin file
// must agree byte-for-byte, and the template refuses any other image.
func TestEnvoyImageIsExactPinnedDigest(t *testing.T) {
	pin := pinnedEnvoyImage(t)
	if pin != "docker.io/envoyproxy/envoy:v1.39.1@sha256:57e14a549d7bd43c8d3f6d03e8cfa653e037d4b38e133acd9b54f38c524401b4" {
		t.Fatalf("images.lock Envoy pin %q", pin)
	}
	pins, err := toolchainpin.Parse([]byte(readRepo(t, "deploy/toolchain.toml")))
	if err != nil {
		t.Fatal(err)
	}
	if pins["images"]["Envoy"] != pin {
		t.Fatal("deploy/toolchain.toml does not carry the images.lock Envoy pin")
	}
	if got := loadFragment(t)["image"]; got != pin {
		t.Fatalf("fragment image %v, want %s", got, pin)
	}
	for _, rel := range []string{"deploy/helm/platform/templates/envoy-ai-gw.yaml", "scripts/e2e/envoy_extproc_kind.sh", "scripts/e2e/envoy_extproc_staging.sh"} {
		for _, m := range regexp.MustCompile(`envoyproxy/envoy[^\s"'`+"`"+`)]*`).FindAllString(readRepo(t, rel), -1) {
			if !strings.HasPrefix("docker.io/"+m, pin) && !strings.HasPrefix(m, pin) && m != "envoyproxy/envoy" {
				t.Fatalf("%s references unpinned Envoy image %q", rel, m)
			}
		}
	}
	if !strings.Contains(readRepo(t, "deploy/helm/platform/templates/envoy-ai-gw.yaml"), pin) {
		t.Fatal("template does not enforce the exact pinned image")
	}
}

// TestEnvoyFragmentPooledDefaultOff: the flag defaults false, pooled SaaS
// values never switch it on, and the template refuses prod-saas.
func TestEnvoyFragmentPooledDefaultOff(t *testing.T) {
	frag := loadFragment(t)
	if v, ok := frag["enabled"].(bool); !ok || v {
		t.Fatalf("exec.models.envoy.enabled default %v, want false", frag["enabled"])
	}
	for _, rel := range []string{"deploy/helm/platform/values-prod-saas.yaml", "deploy/helm/platform/values.yaml"} {
		if strings.Contains(readRepo(t, rel), "envoy") {
			t.Fatalf("%s mentions envoy; pooled SaaS must keep the default-off flag", rel)
		}
	}
	tpl := readRepo(t, "deploy/helm/platform/templates/envoy-ai-gw.yaml")
	if !strings.Contains(tpl, `eq .Values.topology "prod-saas"`) {
		t.Fatal("template does not refuse Envoy on pooled SaaS")
	}
}

// TestEnvoyBootstrapFailsClosed pins the fail-closed ext_proc filter settings
// in the one bootstrap every environment renders.
func TestEnvoyBootstrapFailsClosed(t *testing.T) {
	tpl := readRepo(t, "deploy/helm/platform/templates/envoy-ai-gw.yaml")
	for _, want := range []string{
		"envoy.filters.http.ext_proc", "failure_mode_allow: false", "allow_mode_override: false",
		"request_header_mode: SEND", "request_body_mode: BUFFERED", "request_trailer_mode: SKIP",
		"response_header_mode: SKIP", "response_body_mode: NONE", "response_trailer_mode: SKIP",
		"http2_protocol_options", "message_timeout:",
	} {
		if !strings.Contains(tpl, want) {
			t.Fatalf("bootstrap missing %q", want)
		}
	}
	if strings.Contains(tpl, "failure_mode_allow: true") || strings.Contains(tpl, "allow_mode_override: true") {
		t.Fatal("bootstrap permits bypass")
	}
}

// helmRender renders the chart with the given fragment body in a private
// copy of the chart (the real fragment file is never modified).
func helmRender(t testing.TB, fragment string, values ...string) (string, error) {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		return "", errHelmMissing
	}
	dir := filepath.Join(t.TempDir(), "platform")
	if err := copyTree(filepath.Join(repoRoot, "deploy/helm/platform"), dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "values-fragments/envoy-ai-gw.yaml"), []byte(fragment), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"template", "envoy-test", dir, "--kube-version", "1.37.0"}
	for _, v := range values {
		args = append(args, "-f", filepath.Join(dir, v))
	}
	out, err := exec.Command(helm, args...).CombinedOutput()
	if err != nil {
		return string(out), errors.New(string(out))
	}
	return envoyDocs(string(out)), nil
}

var errHelmMissing = errors.New("helm not on PATH")

func yamlDecoder(s string) *yaml.Decoder { return yaml.NewDecoder(strings.NewReader(s)) }

// envoyDocs keeps only the documents rendered from templates/envoy-ai-gw.yaml.
func envoyDocs(all string) string {
	var keep []string
	for _, doc := range strings.Split(all, "\n---") {
		if strings.Contains(doc, "# Source: platform/templates/envoy-ai-gw.yaml") {
			keep = append(keep, doc)
		}
	}
	return strings.Join(keep, "\n---")
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}

// enabledFragment returns the committed fragment with enabled switched on and
// optional key replacements (for test topologies).
func enabledFragment(t testing.TB, replace ...string) string {
	t.Helper()
	body := readRepo(t, "deploy/helm/platform/values-fragments/envoy-ai-gw.yaml")
	if !strings.Contains(body, "      enabled: false\n") {
		t.Fatal("fragment layout changed: cannot find exec.models.envoy.enabled")
	}
	body = strings.Replace(body, "      enabled: false\n", "      enabled: true\n", 1)
	for i := 0; i+1 < len(replace); i += 2 {
		if !strings.Contains(body, replace[i]) {
			t.Fatalf("fragment has no %q", replace[i])
		}
		body = strings.Replace(body, replace[i], replace[i+1], 1)
	}
	return body
}

// TestHelmEnvoyWorkloadRendering exercises the template: default-off renders
// no workload; enabled on ci/staging renders the digest-pinned Deployment and
// fail-closed bootstrap; pooled SaaS and any other image fail the render.
func TestHelmEnvoyWorkloadRendering(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not on PATH: rendering is asserted by scripts/e2e/envoy_extproc_kind.sh (static template checks above still run)")
	}
	pin := pinnedEnvoyImage(t)
	out, err := helmRender(t, readRepo(t, "deploy/helm/platform/values-fragments/envoy-ai-gw.yaml"), "values-ci.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "" {
		t.Fatalf("flag off rendered Envoy objects:\n%s", out)
	}
	for _, values := range []string{"values-ci.yaml", "values-staging.yaml"} {
		out, err := helmRender(t, enabledFragment(t), values)
		if err != nil {
			t.Fatalf("%s: %v", values, err)
		}
		for _, want := range []string{"kind: Deployment", "name: envoy-ai-gw", "image: \"" + pin + "\"", "failure_mode_allow: false", "kind: ConfigMap", "kind: Service"} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s render missing %q:\n%s", values, want, out)
			}
		}
		if pinnedEnvoy.FindAllString(out, -1) == nil {
			t.Fatal("rendered image is not the pinned digest")
		}
	}
	if _, err := helmRender(t, enabledFragment(t), "values-prod-saas.yaml"); err == nil || !strings.Contains(err.Error(), "pooled SaaS") {
		t.Fatalf("pooled SaaS default-on must fail the topology contract, got %v", err)
	}
	bad := enabledFragment(t, "@sha256:57e14a549d7bd43c8d3f6d03e8cfa653e037d4b38e133acd9b54f38c524401b4", "@sha256:0000000000000000000000000000000000000000000000000000000000000000")
	if _, err := helmRender(t, bad, "values-ci.yaml"); err == nil || !strings.Contains(err.Error(), "images.lock") {
		t.Fatalf("invented digest must fail the render, got %v", err)
	}
	floating := enabledFragment(t, "@sha256:57e14a549d7bd43c8d3f6d03e8cfa653e037d4b38e133acd9b54f38c524401b4", "")
	if _, err := helmRender(t, floating, "values-ci.yaml"); err == nil {
		t.Fatal("floating tag must fail the render")
	}
	notBool := strings.Replace(readRepo(t, "deploy/helm/platform/values-fragments/envoy-ai-gw.yaml"), "      enabled: false\n", "      enabled: \"true\"\n", 1)
	if _, err := helmRender(t, notBool, "values-ci.yaml"); err == nil {
		t.Fatal("non-boolean flag must fail the render")
	}
}

// TestScriptsNeverInvokeHelmComposeOrOutput: helm compose and OpenAPI
// --output belong to other tasks; this PR's scripts and template never call them.
func TestScriptsNeverInvokeHelmComposeOrOutput(t *testing.T) {
	for _, rel := range []string{"scripts/e2e/envoy_extproc_kind.sh", "scripts/e2e/envoy_extproc_staging.sh", "deploy/helm/platform/templates/envoy-ai-gw.yaml"} {
		body := readRepo(t, rel)
		for _, bad := range []string{"compose_p5", "compose_p2", "compose_cx", "compose_p3", "compose_p4", "helm compose", "--output"} {
			if strings.Contains(body, bad) {
				t.Fatalf("%s contains %q (owned by another task)", rel, bad)
			}
		}
	}
}

// TestNoPaidModelSocketInCI (invariant 10): every gateway these tests build
// holds only the recorded in-process provider, and the fixtures name no
// network endpoint.
func TestNoPaidModelSocketInCI(t *testing.T) {
	f := loadParity(t)
	if f.Model.Provider != "fake" {
		t.Fatalf("parity fixture provider %q, want the recorded fake", f.Model.Provider)
	}
	for _, name := range []string{"parity-model-request.json", "extproc-check-request.json"} {
		b, err := os.ReadFile(testdataPath(name))
		if err != nil {
			t.Fatal(err)
		}
		if regexp.MustCompile(`https?://`).Match(b) {
			t.Fatalf("%s names a network endpoint", name)
		}
	}
	var _ modelgw.Provider = (*recordedProvider)(nil)
}
