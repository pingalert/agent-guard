package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	testPrincipal = "01999999-0000-7000-8000-0000000001aa"
	testTenant    = "01999999-0000-7000-8000-0000000000c1"
	testConnector = "01999999-0000-7000-8000-0000000000d1"
	testEgress    = "inventory.example.invalid:443"
	testEndpoint  = "https://inventory.example.invalid/v1/agents"
	allPacks      = `{"agp.core":"enabled","agp.shadow":"enabled","agp.shadow.saas_inventory":"enabled"}`
)

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// env is a complete, valid environment over temporary files; a case changes one entry.
func env(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth")
	if err := os.Mkdir(auth, 0o700); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"SHADOW_SYNC_DATABASE_URL_FILE":    writeFile(t, dir, "database-url", "postgres://app@127.0.0.1:1/shadow?sslmode=disable&connect_timeout=1\n"),
		"SHADOW_SYNC_AUTH_DIR":             auth,
		"SHADOW_SYNC_EGRESS_ALLOWED_HOSTS": testEgress,
		"SHADOW_SYNC_PRINCIPAL_ID":         testPrincipal,
		"SHADOW_SYNC_ENVIRONMENT":          "staging",
		"SHADOW_SYNC_SCHEDULE":             "17 */6 * * *",
		"PLATFORM_ENTITLEMENTS_FILE":       writeFile(t, dir, "entitlements.json", allPacks),
	}
}

func getenv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// TestLoadConfig: every setting is validated before any file is read; a refusal names the setting and never its
// value; the complete environment loads (positive control).
func TestLoadConfig(t *testing.T) {
	m := env(t)
	cfg, err := loadConfig(nil, getenv(m))
	if err != nil || cfg.actor.Role != "operator" || cfg.actor.Environment != "staging" || len(cfg.egress) != 1 || cfg.runBudget != defaultRunBudget ||
		cfg.authDir != m["SHADOW_SYNC_AUTH_DIR"] {
		t.Fatalf("valid environment: %+v %v", cfg, err)
	}
	for _, tc := range []struct {
		name, key, value, want string
	}{
		{"no database file", "SHADOW_SYNC_DATABASE_URL_FILE", "", "SHADOW_SYNC_DATABASE_URL_FILE"},
		{"no auth dir", "SHADOW_SYNC_AUTH_DIR", "", "SHADOW_SYNC_AUTH_DIR"},
		{"relative auth dir", "SHADOW_SYNC_AUTH_DIR", "shadow-auth", "SHADOW_SYNC_AUTH_DIR"},
		{"no entitlements", "PLATFORM_ENTITLEMENTS_FILE", "", "PLATFORM_ENTITLEMENTS_FILE"},
		{"no schedule", "SHADOW_SYNC_SCHEDULE", "", "SHADOW_SYNC_SCHEDULE"},
		{"four-field schedule", "SHADOW_SYNC_SCHEDULE", "17 * * *", "SHADOW_SYNC_SCHEDULE"},
		{"no egress", "SHADOW_SYNC_EGRESS_ALLOWED_HOSTS", "", "SHADOW_SYNC_EGRESS_ALLOWED_HOSTS"},
		{"uppercase egress", "SHADOW_SYNC_EGRESS_ALLOWED_HOSTS", "Inventory.example.invalid:443", "SHADOW_SYNC_EGRESS_ALLOWED_HOSTS"},
		{"loopback egress", "SHADOW_SYNC_EGRESS_ALLOWED_HOSTS", "127.0.0.1:443", "SHADOW_SYNC_EGRESS_ALLOWED_HOSTS"},
		{"no principal", "SHADOW_SYNC_PRINCIPAL_ID", "", "SHADOW_SYNC_PRINCIPAL_ID"},
		{"principal not a uuid", "SHADOW_SYNC_PRINCIPAL_ID", "not-a-principal", "SHADOW_SYNC_PRINCIPAL_ID"},
		{"unknown environment", "SHADOW_SYNC_ENVIRONMENT", "elsewhere", "SHADOW_SYNC_ENVIRONMENT"},
	} {
		bad := env(t)
		bad[tc.key] = tc.value
		_, err := loadConfig(nil, getenv(bad))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want one naming %s", tc.name, err, tc.want)
		}
		if tc.value != "" && strings.Contains(err.Error(), tc.value) {
			t.Fatalf("%s: the error echoes the value: %v", tc.name, err)
		}
	}
	for _, args := range [][]string{{"--run-budget", "30s"}, {"--run-budget", "3h"}, {"extra"}, {"--tenant", "x"}} {
		if _, err := loadConfig(args, getenv(m)); err == nil {
			t.Fatalf("arguments %q were accepted", args)
		}
	}
	if cfg, err := loadConfig([]string{"--run-budget", "10m"}, getenv(m)); err != nil || cfg.runBudget.Minutes() != 10 {
		t.Fatalf("--run-budget 10m: %+v %v", cfg, err)
	}
}

// TestInstallEntitlements: the job starts only when the three packs it works under are enabled for the installation.
func TestInstallEntitlements(t *testing.T) {
	dir := t.TempDir()
	ok := writeFile(t, dir, "ok.json", allPacks)
	if ents, err := installEntitlements(ok); err != nil || len(ents) != 3 {
		t.Fatalf("all enabled: %v %v", ents, err)
	}
	for name, body := range map[string]string{
		"core off":      `{"agp.core":"off","agp.shadow":"enabled","agp.shadow.saas_inventory":"enabled"}`,
		"shadow absent": `{"agp.core":"enabled","agp.shadow.saas_inventory":"enabled"}`,
		"saas licensed": `{"agp.core":"enabled","agp.shadow":"enabled","agp.shadow.saas_inventory":"licensed"}`,
		"not an object": `["agp.shadow"]`,
		"not strings":   `{"agp.core":true}`,
	} {
		if _, err := installEntitlements(writeFile(t, dir, "bad.json", body)); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := installEntitlements(filepath.Join(dir, "absent.json")); err == nil {
		t.Fatal("a missing file was accepted")
	}
}

// TestRuntimeAndBuilder: the job builds with the allow-list and the mounted Secret and with no database (the
// registry's own resolver resolves nothing with it); its builder is the registry's Build under the row's tenant: an
// http_inventory row of the tenant is built, a row of another kind, of another tenant's credential namespace or off
// the allow-list is not.
func TestRuntimeAndBuilder(t *testing.T) {
	egress, err := netutil.New(netutil.Config{AllowedHosts: []string{testEgress}})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(nil, getenv(env(t)))
	if err != nil {
		t.Fatal(err)
	}
	rt := runtime(cfg, egress, defaultEdition)
	if rt.DB != nil || rt.Egress != egress || rt.Secrets != shadow.AuthDir(cfg.authDir) {
		t.Fatalf("runtime = %+v; want no database, the allow-list and the Secret at %s", rt, cfg.authDir)
	}
	if got, err := shadow.RegistryResolver(rt)(context.Background(), testTenant); !errors.Is(err, shadow.ErrUnavailable) || got != nil {
		t.Fatalf("the registry resolver over the job's runtime = %v %v; want ErrUnavailable", got, err)
	}
	ref, _ := shadow.AuthRef(testTenant, "feed-ref-a")
	row := shadow.ConnectorConfig{ID: testConnector, Kind: shadow.KindHTTPInventory, Name: "Inventory feed", Enabled: true,
		Config: shadow.ConnectorSettings{Endpoint: testEndpoint}, AuthRef: ref}
	build := builder(rt)
	if c, err := build(testTenant, row); err != nil || c.Descriptor().ID != testConnector {
		t.Fatalf("http_inventory row: %v %v", c, err)
	}
	other, _ := shadow.AuthRef("01999999-0000-7000-8000-0000000000c2", "feed-ref-a")
	for name, mutate := range map[string]func(*shadow.ConnectorConfig){
		"another kind":             func(r *shadow.ConnectorConfig) { r.Kind = shadow.KindCloudAgent },
		"another tenant's ref":     func(r *shadow.ConnectorConfig) { r.AuthRef = other },
		"endpoint off the list":    func(r *shadow.ConnectorConfig) { r.Config.Endpoint = "https://elsewhere.example.invalid/v1/agents" },
		"a disabled row (defence)": func(r *shadow.ConnectorConfig) { r.Enabled = false },
	} {
		bad := row
		mutate(&bad)
		if c, err := build(testTenant, bad); err == nil || c != nil {
			t.Fatalf("%s: built %v", name, c)
		}
	}
}

// TestSummarizeAndExit: counts add up, a connector that could not be built is a failure by code, and the exit status
// is 0 only when nothing failed (a run with nothing to do included).
func TestSummarizeAndExit(t *testing.T) {
	clean, code := summarize(shadow.CronReport{Syncs: 2, Created: 5, NotEntitled: 1, Failures: map[string]int{}, Failed: []shadow.CronFailure{}}, nil, 0)
	if code != 0 || clean.Jobs != 3 || clean.Syncs != 2 || clean.Created != 5 || clean.NotEntitled != 1 || len(clean.Failed) != 0 {
		t.Fatalf("clean pass: %+v exit %d", clean, code)
	}
	if empty, code := summarize(shadow.CronReport{Failures: map[string]int{}, Failed: []shadow.CronFailure{}}, []shadow.CronFailure{}, 0); code != 0 || empty.Jobs != 0 {
		t.Fatalf("nothing to do: %+v exit %d, want exit 0", empty, code)
	}
	failed := shadow.CronFailure{TenantID: testTenant, ConnectorID: testConnector, Code: "ERROR_CODE_V1_UNAVAILABLE"}
	rejected := shadow.CronFailure{TenantID: testTenant, ConnectorID: "01999999-0000-7000-8000-0000000000d2", Code: "ERROR_CODE_V1_INVALID_ARGUMENT"}
	got, code := summarize(shadow.CronReport{Syncs: 1, Failures: map[string]int{failed.Code: 1}, Failed: []shadow.CronFailure{failed}}, []shadow.CronFailure{rejected}, 0)
	if code != exitConnectors || got.Jobs != 3 || len(got.Failed) != 2 || got.Failures[failed.Code] != 1 || got.Failures[rejected.Code] != 1 {
		t.Fatalf("partial pass: %+v exit %d", got, code)
	}
	if _, code := summarize(shadow.CronReport{Failures: map[string]int{}}, []shadow.CronFailure{rejected}, 0); code != exitConnectors {
		t.Fatalf("only a rejected connector: exit %d, want %d", code, exitConnectors)
	}
	if s, code := summarize(shadow.CronReport{NotEntitled: 2, Failures: map[string]int{}, Failed: []shadow.CronFailure{}}, nil, 2); code != exitFailed || s.Unread != 2 {
		t.Fatalf("entitlement reads failed: %+v exit %d, want exit %d", s, code, exitFailed)
	}
}

// TestTenantPacks: a pack is on only when the tenant's row says enabled; a failed read counts as unread (never a
// silent "off"), and a pack off for the installation is off without a read.
func TestTenantPacks(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://app@127.0.0.1:1/shadow?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := entitlement.NewPostgres(db, nil, nil, kernel.Entitlements{shadow.Pack: kernel.PackEnabled})
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	unread := 0
	if tenantPacks(store, &unread, shadow.Pack)(ctx) || unread != 1 {
		t.Fatalf("unreachable entitlements: unread %d, want the pack off and 1 unread", unread)
	}
	if tenantPacks(store, &unread, shadow.SaaSInventoryPack)(ctx) || unread != 1 {
		t.Fatalf("a pack off for the installation: unread %d, want off with no read", unread)
	}
}

// TestActorFor: each job has a valid identity of its own under the one service principal.
func TestActorFor(t *testing.T) {
	cfg, err := loadConfig(nil, getenv(env(t)))
	if err != nil {
		t.Fatal(err)
	}
	a, b := actorFor(cfg.actor)(testTenant, testConnector), actorFor(cfg.actor)(testTenant, testConnector)
	if !shadow.ValidActor(a) || !shadow.ValidActor(b) || a.PrincipalID != testPrincipal || a.Role != "operator" {
		t.Fatalf("actors %+v %+v", a, b)
	}
	if a.RequestID == b.RequestID || a.TraceID == b.TraceID || a.SpanID == b.SpanID {
		t.Fatalf("two jobs share an id: %+v %+v", a, b)
	}
}

// TestRunRefusals: each refusal exits 1 before any connection is opened, names its cause and prints no summary; a
// complete environment gets as far as the database, which is unreachable here.
func TestRunRefusals(t *testing.T) {
	run1 := func(m map[string]string) (int, string, string) {
		var out, errOut bytes.Buffer
		oldOut, oldErr := stdout, stderr
		stdout, stderr = &out, &errOut
		defer func() { stdout, stderr = oldOut, oldErr }()
		return run(nil, getenv(m)), out.String(), errOut.String()
	}
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		mutate func(map[string]string)
		want   string
	}{
		"no principal": {func(m map[string]string) { m["SHADOW_SYNC_PRINCIPAL_ID"] = "" }, "SHADOW_SYNC_PRINCIPAL_ID"},
		"shadow pack off": {func(m map[string]string) {
			m["PLATFORM_ENTITLEMENTS_FILE"] = writeFile(t, dir, "off.json", `{"agp.core":"enabled","agp.shadow":"off","agp.shadow.saas_inventory":"enabled"}`)
		}, "install entitlement agp.shadow is not enabled"},
		"no database file":     {func(m map[string]string) { m["SHADOW_SYNC_DATABASE_URL_FILE"] = filepath.Join(dir, "absent-dsn") }, "SHADOW_SYNC_DATABASE_URL_FILE unreadable"},
		"database unreachable": {func(m map[string]string) {}, "database unavailable"},
	} {
		m := env(t)
		tc.mutate(m)
		code, out, errOut := run1(m)
		if code != exitFailed || out != "" || !strings.HasPrefix(errOut, "shadow-sync: ") || !strings.Contains(errOut, tc.want) {
			t.Fatalf("%s: exit %d stdout %q stderr %q; want exit 1, no summary and a refusal naming %q", name, code, out, errOut, tc.want)
		}
		if strings.Contains(errOut, "example.invalid") || strings.Contains(errOut, "postgres://") {
			t.Fatalf("%s: the refusal carries the endpoint or the DSN: %q", name, errOut)
		}
	}
}

// TestNewRunner: the pass is the observe-only runner over the set's jobs, with no retry of a job inside the pass.
func TestNewRunner(t *testing.T) {
	installOn := func(context.Context) bool { return true }
	r := newRunner(nil, shadow.ScheduledSet{}, "17 */6 * * *", installOn)
	if r.MaxAttempts != 1 || !r.Config.Enabled || r.Config.Schedule != "17 */6 * * *" || r.Pack == nil || r.Jobs == nil {
		t.Fatalf("runner = %+v; want MaxAttempts 1, the schedule and the install pack check", r)
	}
	if got := shadow.DesiredWorkload(r.Pack(context.Background()), r.Config); got != 1 {
		t.Fatalf("desired workload = %d, want 1", got)
	}
}

// TestLoadConfigVendorFeeds: SHADOW_SYNC_VENDOR_FEEDS unset or live builds the vendor connectors live;
// recorded is accepted only with SHADOW_SYNC_ENVIRONMENT=local; any other value, or recorded in another environment,
// is refused naming the setting.
func TestLoadConfigVendorFeeds(t *testing.T) {
	for name, tc := range map[string]struct {
		feeds, environment string
		recorded, refused  bool
	}{
		"unset":                 {"", "staging", false, false},
		"live":                  {"live", "staging", false, false},
		"live, local":           {"live", "local", false, false},
		"recorded, local":       {"recorded", "local", true, false},
		"recorded, staging":     {"recorded", "staging", false, true},
		"recorded, ci":          {"recorded", "ci", false, true},
		"recorded, prod-saas":   {"recorded", "prod-saas", false, true},
		"another value":         {"replay", "local", false, true},
		"upper case":            {"RECORDED", "local", false, true},
		"recorded with a space": {"recorded ", "local", false, true},
	} {
		m := env(t)
		m["SHADOW_SYNC_ENVIRONMENT"] = tc.environment
		if tc.feeds != "" {
			m["SHADOW_SYNC_VENDOR_FEEDS"] = tc.feeds
		}
		cfg, err := loadConfig(nil, getenv(m))
		if tc.refused {
			if err == nil || !strings.Contains(err.Error(), "SHADOW_SYNC_VENDOR_FEEDS") ||
				(tc.feeds != "recorded" && strings.Contains(err.Error(), tc.feeds)) {
				t.Fatalf("%s: %v, want refused naming SHADOW_SYNC_VENDOR_FEEDS", name, err)
			}
			continue
		}
		if err != nil || cfg.vendorRecorded != tc.recorded {
			t.Fatalf("%s: %+v %v, want recorded %t", name, cfg.vendorRecorded, err, tc.recorded)
		}
	}
	// The runtime lists the vendor kinds, in the configured mode.
	cfg, err := loadConfig(nil, getenv(env(t)))
	if err != nil {
		t.Fatal(err)
	}
	egress, err := netutil.New(netutil.Config{AllowedHosts: []string{testEgress}})
	if err != nil {
		t.Fatal(err)
	}
	if rt := runtime(cfg, egress, defaultEdition); len(rt.Kinds) != 2 || rt.Kinds[0].Kind != shadow.KindAWSAgentRegistry ||
		rt.Kinds[1].Kind != shadow.KindGoogleAgentRegistry {
		t.Fatalf("runtime kinds %+v", rt.Kinds)
	}
}
