package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/hybrid/localpki"
	"github.com/pingalert/agent-guard/internal/modules/governance/compliance"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/pingalert/agent-guard/internal/shared/svidauth/testsvid"
)

// The package's licence: TestMain replaces defaultEdition with a real signed development licence of every
// feature, minted from a key generated here, so every existing test keeps every feature on. productionDefaultEdition
// keeps the production value for TestDefaultEditionIsOSS; the two files are kept for TestBootAppliesEdition.
var (
	productionDefaultEdition *edition.State
	testLicenceFile          string
	testLicenceKeyFile       string
)

// signTestLicence mints a development licence of features (Ascending) from a new key and writes the licence and the
// public key PEM into dir under prefix.
func signTestLicence(dir, prefix string, features ...edition.Feature) (licenceFile, keyFile string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return "", "", err
	}
	notBefore := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	raw, err := edition.Sign(edition.Licence{LicenceID: id, Licensee: "control-api tests", Edition: edition.EditionDevelopment,
		Features: edition.Ascending(features), NotBefore: notBefore, ExpiresAt: notBefore.Add(365 * 24 * time.Hour)}, key)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", err
	}
	licenceFile, keyFile = filepath.Join(dir, prefix+"licence.json"), filepath.Join(dir, prefix+"licence-public.pem")
	if err = os.WriteFile(licenceFile, raw, 0o600); err != nil {
		return "", "", err
	}
	return licenceFile, keyFile, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)
}

// installTestEdition is TestMain's one line: the package's licence of every feature.
func installTestEdition(dir string) {
	licenceFile, keyFile, err := signTestLicence(dir, "", edition.Features...)
	if err != nil {
		panic(err)
	}
	st := edition.Load(edition.LoadOptions{LicenceFile: licenceFile, DevKeyFile: keyFile, AllowDevKey: true})
	if st.Status() != edition.StatusActive || len(st.EnabledFeatures()) != len(edition.Features) {
		panic("control-api tests: the test licence did not load: " + st.Reason())
	}
	productionDefaultEdition, defaultEdition = defaultEdition, st
	testLicenceFile, testLicenceKeyFile = licenceFile, keyFile
}

// licensedState is a development licence of exactly features.
func licensedState(t *testing.T, features ...edition.Feature) *edition.State {
	t.Helper()
	licenceFile, keyFile, err := signTestLicence(t.TempDir(), "", features...)
	if err != nil {
		t.Fatal(err)
	}
	st := edition.Load(edition.LoadOptions{LicenceFile: licenceFile, DevKeyFile: keyFile, AllowDevKey: true})
	if st.Status() != edition.StatusActive {
		t.Fatalf("test licence: %s %s", st.Status(), st.Reason())
	}
	return st
}

// gatedRoutes is spec I-5's pattern-to-feature map.
func gatedRoutes() map[string]edition.Feature {
	out := map[string]edition.Feature{
		compliance.ReportRoute: edition.EvidenceSignedPacks, compliance.VerifyRoute: edition.EvidenceSignedPacks,
		"POST /v1/policy-bundles": edition.HybridDataPlanes, "GET /v1/policy-bundles/{bundle_id}/versions/{version}": edition.HybridDataPlanes,
		"POST /v1/hybrid/dataplanes": edition.HybridDataPlanes, "GET /v1/hybrid/dataplanes": edition.HybridDataPlanes,
		"POST /v1/hybrid/dataplanes/{id}/retire":          edition.HybridDataPlanes,
		"GET /v1/event-subscriptions/{id}/stream":         edition.SIEMSinks,
		"POST /v1/event-subscriptions/{id}/stream/resume": edition.SIEMSinks,
		"POST /api/v1/tenants":                            edition.TenancyMultiTenant,
	}
	for _, r := range archive.ExportRoutes {
		out[r] = edition.SIEMSinks
	}
	return out
}

// assertLicenceRefusal asserts spec I-3's 403 for feature f.
func assertLicenceRefusal(t *testing.T, name string, code int, body []byte, f edition.Feature) {
	t.Helper()
	if code != http.StatusForbidden {
		t.Fatalf("%s: %d %s, want the licence 403", name, code, body)
	}
	parsed, err := contracts.ParseErrorJSON(body)
	if err != nil {
		t.Fatalf("%s: ParseErrorJSON(%s): %v", name, body, err)
	}
	var e struct {
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatal(err)
	}
	if parsed.GetCode().String() != "ERROR_CODE_V1_PERMISSION_DENIED" || parsed.GetMessage() != "enterprise licence required" ||
		!slices.Equal(parsed.GetDetails(), []string{"feature:" + string(f)}) || e.ReasonCode != "enterprise_licence_required" {
		t.Fatalf("%s: refusal %s", name, body)
	}
}

func isLicenceRefusal(body []byte) bool {
	return strings.Contains(string(body), "enterprise_licence_required")
}

func enableAllPacks(ents *entDriver) {
	for _, id := range composedPackIDs() {
		ents.set(tenantA, string(id), "enabled")
	}
}

// TestEditionGateLocksEnterpriseRoutes (F6): without a licence every gated pattern answers the licence 403 on the
// human listener (after authentication, whatever the pack state) and on the service listener; OSS routes answer as
// before; with a licence of every feature no route answers the licence 403.
func TestEditionGateLocksEnterpriseRoutes(t *testing.T) {
	gated := gatedRoutes()
	comp, _, ents := testComposition(t, func(d *deps) { d.edition = edition.OSS() })
	// Pack off: the licence 403 still comes first (after authentication).
	for pattern, f := range gated {
		method, path := concrete(pattern)
		w := do(comp.handler, sessionRequest(method, path, "{}", csrfA))
		assertLicenceRefusal(t, "pack off "+pattern, w.Code, w.Body.Bytes(), f)
	}
	enableAllPacks(ents)
	for pattern, f := range gated {
		method, path := concrete(pattern)
		w := do(comp.handler, sessionRequest(method, path, "{}", csrfA))
		assertLicenceRefusal(t, pattern, w.Code, w.Body.Bytes(), f)
		anon := do(comp.handler, httptest.NewRequest(method, path, strings.NewReader("{}")))
		if anon.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous %s = %d %s", pattern, anon.Code, anon.Body)
		}
	}
	for _, pattern := range []string{"GET /v1/agents", "POST /v1/kill"} {
		method, path := concrete(pattern)
		w := do(comp.handler, sessionRequest(method, path, "{}", csrfA))
		if w.Code != http.StatusServiceUnavailable || isLicenceRefusal(w.Body.Bytes()) {
			t.Fatalf("OSS route %s = %d %s", pattern, w.Code, w.Body)
		}
	}
	w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/edition", "", ""))
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusOK || body["edition"] != "oss" || body["status"] != "oss" {
		t.Fatalf("GET /v1/edition = %d %s", w.Code, w.Body)
	}
	if anon := do(comp.handler, httptest.NewRequest(http.MethodGet, "/v1/edition", nil)); anon.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous GET /v1/edition = %d", anon.Code)
	}

	// The service listener: an allowlist naming the compliance report.
	raw := `{"schema": "control-api-service-allowlist.v2", "trust_domain": "` + svcTD + `", "groups": {"compliance-read": ["` +
		compliance.ReportRoute + `"]}, "callers": {"` + workerID + `": {"role": "injection-classifier", "groups": ["compliance-read"]}}}`
	for _, licensed := range []bool{false, true} {
		allow := mustAllowlist(t, raw)
		f := newSvcFixture(t, svcOptions{allowlist: raw, compose: func() (*composition, *deps, *entDriver) {
			return testComposition(t, func(d *deps) {
				d.cfg.services = allow
				if !licensed {
					d.edition = edition.OSS()
				}
			})
		}})
		enableAllPacks(f.ents)
		worker := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil)
		_, path := concrete(compliance.ReportRoute)
		got, err := f.call(t, worker, http.MethodGet, path, tenantHeader(tenantA))
		if err != nil {
			t.Fatal(err)
		}
		if !licensed {
			assertLicenceRefusal(t, "service listener", got.code, []byte(got.body), edition.EvidenceSignedPacks)
		} else if got.code == http.StatusForbidden && isLicenceRefusal([]byte(got.body)) {
			t.Fatalf("licensed service listener = %d %s", got.code, got.body)
		}
	}

	// A licence of every feature (the package's TestMain licence): no route answers the licence 403.
	comp, _, ents = testComposition(t, nil)
	enableAllPacks(ents)
	for pattern := range gated {
		method, path := concrete(pattern)
		w := do(comp.handler, sessionRequest(method, path, "{}", csrfA))
		if isLicenceRefusal(w.Body.Bytes()) {
			t.Fatalf("licensed %s = %d %s", pattern, w.Code, w.Body)
		}
	}
}

// TestEditionInventoryFeatures pins I-5's pattern-to-feature map over mountInventory, and every RouteFeatures key
// names a route of its entry.
func TestEditionInventoryFeatures(t *testing.T) {
	got := map[string]edition.Feature{}
	for _, e := range mountInventory {
		for pattern := range e.RouteFeatures {
			if !slices.Contains(e.Routes, pattern) {
				t.Fatalf("%s: RouteFeatures names %q, not one of its routes", e.Constructor, pattern)
			}
		}
		for _, pattern := range e.Routes {
			if f := e.featureOf(pattern); f != "" {
				got[pattern] = f
			}
		}
	}
	want := gatedRoutes()
	if len(got) != len(want) {
		t.Fatalf("gated patterns %v, want %v", got, want)
	}
	for pattern, f := range want {
		if got[pattern] != f {
			t.Fatalf("%s gated by %q, want %q", pattern, got[pattern], f)
		}
	}
	for _, e := range dataplaneInventory {
		if e.Feature != "" || len(e.RouteFeatures) != 0 {
			t.Fatalf("data-plane entry %s carries a feature", e.Constructor)
		}
	}
}

// TestDefaultEditionIsOSS (F7): the production default is the open-source edition, and main.go declares it as exactly
// edition.OSS(): a default that loads from anywhere fails here even when the test environment leaves it OSS.
func TestDefaultEditionIsOSS(t *testing.T) {
	if productionDefaultEdition == nil || productionDefaultEdition.Status() != edition.StatusOSS || len(productionDefaultEdition.EnabledFeatures()) != 0 {
		t.Fatalf("production default edition: %v", productionDefaultEdition)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if name.Name != "defaultEdition" {
					continue
				}
				found++
				if vs.Type != nil || len(vs.Values) != len(vs.Names) {
					t.Fatalf("defaultEdition is not initialized by a value")
				}
				call, ok := vs.Values[i].(*ast.CallExpr)
				sel, _ := func() (*ast.SelectorExpr, bool) {
					if !ok {
						return nil, false
					}
					s, ok := call.Fun.(*ast.SelectorExpr)
					return s, ok
				}()
				if !ok || sel == nil || len(call.Args) != 0 || sel.Sel.Name != "OSS" {
					t.Fatalf("defaultEdition is not edition.OSS()")
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "edition" {
					t.Fatalf("defaultEdition is not edition.OSS()")
				}
			}
		}
	}
	if found != 1 {
		t.Fatalf("main.go declares defaultEdition %d times", found)
	}
}

// TestEditionLicenceOptions (F4): the development key counts only in a devlicence build and for an
// explicitly set local or ci environment.
func TestEditionLicenceOptions(t *testing.T) {
	for env, allow := range map[string]bool{"local": true, "ci": true, "": false, "staging": false, "prod": false, "prod-saas": false,
		"dedicated": false, "LOCAL": false, " local": false, "local ": false, "ci ": false, "CI": false} {
		o := licenceOptions(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": env, "PLATFORM_LICENCE_FILE": "/l.json",
			"PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE": "/k.pem"}))
		if o.AllowDevKey != (allow && edition.DevLicenceBuild) || o.LicenceFile != "/l.json" || o.DevKeyFile != "/k.pem" {
			t.Errorf("CONTROL_API_ENVIRONMENT=%q: %+v", env, o)
		}
	}
	if o := licenceOptions(envMap(nil)); o.LicenceFile != "" || o.DevKeyFile != "" || o.AllowDevKey {
		t.Fatalf("unset: %+v", o)
	}
}

// TestEnterpriseBootPlan (F8): each enterprise background part is cleared, with one warning, unless its feature is
// enabled.
func TestEnterpriseBootPlan(t *testing.T) {
	var cfg config
	cfg.statusFleetURL = "http://prometheus.example:9090"
	cfg.siemExport.enabled = true
	cfg.dataplane.addr = "127.0.0.1:8443"
	cfg.addr = "127.0.0.1:8080"
	for _, c := range []struct {
		name                   string
		st                     *edition.State
		fleet, siem, dataplane bool
	}{
		{"oss", edition.OSS(), false, false, false},
		{"nil", nil, false, false, false},
		{"every feature", licensedState(t, edition.Features...), true, true, true},
		{"siem only", licensedState(t, edition.SIEMSinks), false, true, false},
		{"fleet only", licensedState(t, edition.OpsFleetStatus), true, false, false},
		{"hybrid only", licensedState(t, edition.HybridDataPlanes), false, false, true},
	} {
		planned, warnings := enterpriseBoot(cfg, c.st)
		if (planned.statusFleetURL != "") != c.fleet || planned.siemExport.enabled != c.siem || (planned.dataplane.addr != "") != c.dataplane {
			t.Errorf("%s: fleet %q siem %v dataplane %q", c.name, planned.statusFleetURL, planned.siemExport.enabled, planned.dataplane.addr)
		}
		off := 0
		for _, on := range []bool{c.fleet, c.siem, c.dataplane} {
			if !on {
				off++
			}
		}
		if len(warnings) != off || planned.addr != cfg.addr {
			t.Errorf("%s: warnings %q", c.name, warnings)
		}
	}
	// Nothing configured: nothing to clear, no warning.
	if planned, warnings := enterpriseBoot(config{addr: "x"}, edition.OSS()); len(warnings) != 0 || planned.addr != "x" {
		t.Fatalf("unconfigured: %q", warnings)
	}
}

// guardedLog is a log buffer safe for the boot's goroutines (SIEM worker, fleet sampler, listener) to write while
// the test reads.
type guardedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (g *guardedLog) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(p)
}

func (g *guardedLog) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.buf.Reset()
}

// entries returns the decoded JSON log lines written so far, in order.
func (g *guardedLog) entries(t *testing.T) []map[string]any {
	t.Helper()
	g.mu.Lock()
	text := g.buf.String()
	g.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err == nil {
			out = append(out, entry)
		}
	}
	return out
}

// refusals returns the decoded edition.dev_key_refused lines written so far. Each must be a WARN that comes before
// the first "edition" line of the boot.
func (g *guardedLog) refusals(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	editionAt := -1
	for i, entry := range g.entries(t) {
		switch entry["msg"] {
		case "edition":
			if editionAt < 0 {
				editionAt = i
			}
		case "edition.dev_key_refused":
			if entry["level"] != "WARN" {
				t.Errorf("edition.dev_key_refused level %v, want WARN", entry["level"])
			}
			if editionAt >= 0 {
				t.Errorf("edition.dev_key_refused (entry %d) comes after the edition line (entry %d)", i, editionAt)
			}
			out = append(out, entry)
		}
	}
	return out
}

// TestBootAppliesEdition (F8), modelled on TestSIEMExportBoot: a malformed licence file boots as OSS with the SIEM
// worker, the fleet sampler and the data-plane listener not started; the package's development licence under
// CONTROL_API_ENVIRONMENT=local starts them.
func TestBootAppliesEdition(t *testing.T) {
	prev := siemExportInterval
	siemExportInterval = 10 * time.Millisecond
	t.Cleanup(func() { siemExportInterval = prev })
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "siem"), 0o700); err != nil {
		t.Fatal(err)
	}
	set, err := localpki.Mint(localpki.Config{TrustDomain: "hybrid.local.agent-guard.invalid", TenantID: tenantA, DataplaneID: "acme-eu-west-1",
		ControlHost: "control-api", Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	enterprise := map[string]string{
		"CONTROL_API_ENVIRONMENT":               "local",
		"CONTROL_API_AUDIT_TRAIL":               "enabled",
		"CONTROL_API_DATABASE_URL_FILE":         writeFile(t, dir, "dsn", "postgres://tenancy_app:unused@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"),
		envSIEMExport:                           "enabled",
		envSIEMExportHosts:                      "splunk.example.com",
		envSIEMExportSecretDir:                  filepath.Join(dir, "siem"),
		"CONTROL_API_STATUS_PROMETHEUS_URL":     "http://prometheus.example:9090",
		"CONTROL_API_DATAPLANE_ADDR":            "127.0.0.1:18443",
		"CONTROL_API_DATAPLANE_CA_FILE":         writeFile(t, dir, "ca.pem", string(set.CACert)),
		"CONTROL_API_DATAPLANE_CERT_FILE":       writeFile(t, dir, "control.pem", string(set.ControlCert)),
		"CONTROL_API_DATAPLANE_KEY_FILE":        writeFile(t, dir, "control-key.pem", string(set.ControlKey)),
		"CONTROL_API_DATAPLANE_REVOCATION_FILE": writeFile(t, dir, "revocations.json", revocationJSON(time.Now(), nil, nil)),
		"CONTROL_API_DATAPLANE_TRUST_DOMAIN":    "hybrid.local.agent-guard.invalid",
	}
	logs := &guardedLog{}
	previousLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previousLog) })
	boot := func(env map[string]string) (*boot, int) {
		t.Helper()
		logs.reset()
		b, err := newBoot(context.Background(), envMap(env))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		n := siemRunSeries(t, b)
		t.Cleanup(b.close)
		return b, n
	}

	malformed := withEnv(enterprise, "PLATFORM_LICENCE_FILE", writeFile(t, dir, "licence.json", "{}\n"),
		"PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE", testLicenceKeyFile)
	b, n := boot(malformed)
	cfg := b.deps.cfg
	if n != 0 || cfg.siemExport.enabled || cfg.statusFleetURL != "" || cfg.dataplane.addr != "" || b.deps.revocations != nil {
		t.Fatalf("malformed licence: series %d siem %v fleet %q dataplane %q", n, cfg.siemExport.enabled, cfg.statusFleetURL, cfg.dataplane.addr)
	}
	if st := b.deps.editionState(); st.Status() != edition.StatusInvalid || st.Reason() != "malformed" || st.Enabled(edition.SIEMSinks) {
		t.Fatalf("malformed licence state: %s %s", st.Status(), st.Reason())
	}
	wantRefused := 0
	if !edition.DevLicenceBuild {
		wantRefused = 1
	}
	if got := len(logs.refusals(t)); got != wantRefused {
		t.Fatalf("malformed licence: %d edition.dev_key_refused lines, want %d", got, wantRefused)
	}

	// A key without a licence file, outside local: the warning depends on the build and the variable only.
	keyOnly := withEnv(enterprise, "CONTROL_API_ENVIRONMENT", "staging", "PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE", testLicenceKeyFile)
	boot(keyOnly)
	if got := len(logs.refusals(t)); got != wantRefused {
		t.Fatalf("key only, staging: %d edition.dev_key_refused lines, want %d", got, wantRefused)
	}

	licensed := withEnv(enterprise, "PLATFORM_LICENCE_FILE", testLicenceFile, "PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE", testLicenceKeyFile)
	b, n = boot(licensed)
	cfg = b.deps.cfg
	refused := logs.refusals(t)
	if edition.DevLicenceBuild {
		if n != 6 || !cfg.siemExport.enabled || cfg.statusFleetURL == "" || cfg.dataplane.addr == "" || b.deps.revocations == nil {
			t.Fatalf("licensed: series %d siem %v fleet %q dataplane %q", n, cfg.siemExport.enabled, cfg.statusFleetURL, cfg.dataplane.addr)
		}
		if st := b.deps.editionState(); st.Status() != edition.StatusActive || st.Trust() != edition.TrustDevelopment {
			t.Fatalf("licensed state: %s %s", st.Status(), st.Trust())
		}
		if len(refused) != 0 {
			t.Fatalf("devlicence build logged %d edition.dev_key_refused lines", len(refused))
		}
		return
	}
	if n != 0 || cfg.siemExport.enabled || cfg.statusFleetURL != "" || cfg.dataplane.addr != "" || b.deps.revocations != nil {
		t.Fatalf("release build licensed: series %d siem %v fleet %q dataplane %q", n, cfg.siemExport.enabled, cfg.statusFleetURL, cfg.dataplane.addr)
	}
	if st := b.deps.editionState(); st.Status() != edition.StatusInvalid || st.Reason() != "unknown_key" {
		t.Fatalf("release build licensed state: %s %s", st.Status(), st.Reason())
	}
	if len(refused) != 1 || refused[0]["variable"] != "PLATFORM_LICENCE_DEV_PUBLIC_KEY_FILE" || refused[0]["reason"] != edition.DevKeyRefused {
		t.Fatalf("release build: edition.dev_key_refused lines %v", refused)
	}
}

// TestEditionWiresModuleSeams (F9): the sod kind seam and the eventsub stream seam follow the licence, and the
// composition wires them: without a licence a break_glass change request and an ocsf subscription are refused.
func TestEditionWiresModuleSeams(t *testing.T) {
	oss := &deps{edition: edition.OSS()}
	maker := &deps{edition: licensedState(t, edition.OversightMakerChecker)}
	siem := &deps{edition: licensedState(t, edition.SIEMSinks)}
	for _, k := range sod.Kinds {
		enterprise := k == sod.KindBreakGlass || k == sod.KindSoDMatrix
		if oss.sodKindAllowed(k) == enterprise || !maker.sodKindAllowed(k) || siem.sodKindAllowed(k) == enterprise {
			t.Errorf("sodKindAllowed(%s): oss %v maker %v siem %v", k, oss.sodKindAllowed(k), maker.sodKindAllowed(k), siem.sodKindAllowed(k))
		}
	}
	if oss.streamsAllowed() || maker.streamsAllowed() || !siem.streamsAllowed() {
		t.Fatal("streamsAllowed does not follow siem.sinks")
	}

	// fullComposition's dependencies, an admin session, and no licence.
	policies, err := loadPolicies(filepath.Join("..", "..", "policies"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	comp, _, ents := testComposition(t, func(d *deps) {
		d.cfg.statusPage = true
		d.policies, d.risk = policies, policies.riskMap
		d.resolved, d.install = resolved, install
		d.objects = newStubObjects()
		d.temporal = &temporalDeps{executor: stubExecutor{}, signals: stubSignals{}, schedules: stubSchedules{}, taskQueue: "platform-workflows"}
		d.gateway = &fakeGateway{}
		d.sessions = newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "admins"))
		d.edition = edition.OSS()
	})
	enableAllPacks(ents)
	for _, c := range []struct {
		path, body string
		f          edition.Feature
	}{
		{"/v1/change-requests", `{"kind":"break_glass","payload":{}}`, edition.OversightMakerChecker},
		{"/v1/change-requests", `{"kind":"sod_matrix","payload":{}}`, edition.OversightMakerChecker},
		{"/v1/event-subscriptions", `{"event_types":["audit.recorded"],"format":"ocsf","endpoint":"https://hooks.example.com/ent","secret_ref":"hooks-signing"}`, edition.SIEMSinks},
	} {
		r := sessionRequest(http.MethodPost, c.path, c.body, csrfA)
		r.Header.Set("Idempotency-Key", "edition-seam-1")
		w := do(comp.handler, r)
		assertLicenceRefusal(t, c.path+" "+c.body, w.Code, w.Body.Bytes(), c.f)
	}
	// An OSS kind passes the seam (and meets its payload check).
	r := sessionRequest(http.MethodPost, "/v1/change-requests", `{"kind":"policy_change","payload":{}}`, csrfA)
	r.Header.Set("Idempotency-Key", "edition-seam-2")
	if w := do(comp.handler, r); isLicenceRefusal(w.Body.Bytes()) {
		t.Fatalf("policy_change = %d %s", w.Code, w.Body)
	}
}
