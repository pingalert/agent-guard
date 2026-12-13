package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
)

// the SIEM export's control-api configuration, Secret directory, routes,
// worker wiring and boot.

func siemBaseEnv() map[string]string {
	return map[string]string{
		envSIEMExport:             "enabled",
		"CONTROL_API_AUDIT_TRAIL": "enabled",
		envSIEMExportHosts:        "splunk.example.com, hec.example.org",
		envSIEMExportSecretDir:    "/var/run/secrets/siem/",
	}
}

func TestSIEMExportConfig(t *testing.T) {
	var off config
	if err := loadSIEMExportConfig(&off, envMap(map[string]string{})); err != nil || off.siemExport.enabled {
		t.Fatalf("unset: %v %+v", err, off.siemExport)
	}
	var c config
	if err := loadSIEMExportConfig(&c, envMap(siemBaseEnv())); err != nil {
		t.Fatal(err)
	}
	want := siemExportConfig{enabled: true, allowedHosts: []string{"splunk.example.com", "hec.example.org"}, secretDir: "/var/run/secrets/siem", maxAttempts: 3}
	if !reflect.DeepEqual(c.siemExport, want) {
		t.Fatalf("base: %+v, want %+v", c.siemExport, want)
	}
	var five config
	if err := loadSIEMExportConfig(&five, envMap(withEnv(siemBaseEnv(), envSIEMExportMaxAttempts, "5"))); err != nil || five.siemExport.maxAttempts != 5 {
		t.Fatalf("attempts 5: %v %+v", err, five.siemExport)
	}
	without := func(k string) map[string]string {
		m := siemBaseEnv()
		delete(m, k)
		return m
	}
	for name, env := range map[string]map[string]string{
		"switch on":          withEnv(siemBaseEnv(), envSIEMExport, "on"),
		"no audit trail":     without("CONTROL_API_AUDIT_TRAIL"),
		"no hosts":           without(envSIEMExportHosts),
		"blank hosts":        withEnv(siemBaseEnv(), envSIEMExportHosts, " , "),
		"uppercase host":     withEnv(siemBaseEnv(), envSIEMExportHosts, "Splunk.example.com"),
		"host with port":     withEnv(siemBaseEnv(), envSIEMExportHosts, "splunk.example.com:8088"),
		"duplicate host":     withEnv(siemBaseEnv(), envSIEMExportHosts, "splunk.example.com,splunk.example.com"),
		"no directory":       without(envSIEMExportSecretDir),
		"relative directory": withEnv(siemBaseEnv(), envSIEMExportSecretDir, "secrets/siem"),
		"attempts 0":         withEnv(siemBaseEnv(), envSIEMExportMaxAttempts, "0"),
		"attempts 6":         withEnv(siemBaseEnv(), envSIEMExportMaxAttempts, "6"),
		"attempts three":     withEnv(siemBaseEnv(), envSIEMExportMaxAttempts, "three"),
	} {
		var c config
		if err := loadSIEMExportConfig(&c, envMap(env)); err == nil || c.siemExport.enabled {
			t.Fatalf("%s: accepted (%v, %+v)", name, err, c.siemExport)
		}
	}
	if _, err := loadConfig(envMap(map[string]string{envSIEMExport: "enabled"})); err == nil {
		t.Fatal("loadConfig with only the switch set succeeded")
	}
	if _, err := loadConfig(envMap(map[string]string{"CONTROL_API_ENVIRONMENT": "local", envSIEMExport: "enabled"})); err == nil ||
		!strings.Contains(err.Error(), envSIEMExport) {
		t.Fatalf("loadConfig local with only the switch: %v", err)
	}
}

func TestSIEMExportSecretDir(t *testing.T) {
	const tn = tenantA
	dir := t.TempDir()
	writeFile(t, dir, tn+".hec", "hec-value\n")
	writeFile(t, dir, tn+".empty", "")
	writeFile(t, dir, "database-url", "postgres://x")
	writeFile(t, dir, tn+".a..b", "dots-value")
	writeFile(t, dir, "hec", "bare-name-value")
	d := siemSecretDir(dir)
	ctx := context.Background()
	v, err := d.Get(ctx, "tenants/"+tn+"/siem-export/hec")
	if err != nil || string(v) != "hec-value" {
		t.Fatalf("resolve: %q %v", v, err)
	}
	prefix := "tenants/" + tn + "/siem-export/"
	for _, name := range []string{"database-url", prefix + "empty", prefix + "missing", prefix + "../database-url", prefix + "a..b",
		"tenants/" + tn + "/event-subscriptions/hec", "tenants/not-a-uuid/siem-export/hec", "../" + tn + ".hec", "x/" + prefix + "hec"} {
		if v, err := d.Get(ctx, name); err == nil || v != nil {
			t.Fatalf("%q resolved to %q", name, v)
		}
	}
	for _, name := range []string{prefix + "hec", "database-url", "hec"} {
		if v, err := siemSecretDir("").Get(ctx, name); err == nil || v != nil {
			t.Fatalf("empty directory resolved %q to %q", name, v)
		}
	}
}

func siemExportBody(host string) string {
	now := time.Now().UTC()
	b, _ := json.Marshal(map[string]string{"kind": "splunk_hec", "endpoint": "https://" + host + ":8088/services/collector/event",
		"index": "ent_audit", "hec_token_secret": "hec", "signing_secret": "hmac",
		"from": now.Add(-25 * time.Hour).Format(time.RFC3339), "to": now.Add(-time.Hour).Format(time.RFC3339)})
	return string(b)
}

type siemErrorV1 struct {
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Details []string `json:"details"`
}

func TestSIEMExportRoutesComposed(t *testing.T) {
	comp, _, _ := testComposition(t, nil)
	absent := do(comp.handler, sessionRequest(http.MethodPost, "/v1/definitely-absent", "", ""))
	wantBody := errorBody(t, absent)
	// Off: an absent route (POST carries CSRF, which the chain checks before any route).
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		csrf := ""
		if method == http.MethodPost {
			csrf = csrfA
		}
		w := do(comp.handler, sessionRequest(method, "/v1/audit/exports", `{}`, csrf))
		if w.Code != http.StatusNotFound {
			t.Fatalf("off %s = %d", method, w.Code)
		}
		got := errorBody(t, w)
		if got["code"] != wantBody["code"] || got["message"] != wantBody["message"] || len(got) != len(wantBody) {
			t.Fatalf("off %s body %v != absent %v", method, got, wantBody)
		}
	}

	on := func(d *deps) {
		d.cfg.siemExport = siemExportConfig{enabled: true, allowedHosts: []string{"splunk.example.com"}, secretDir: "/run/siem", maxAttempts: 3}
		d.sessions = newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "admins"))
	}
	comp, _, _ = testComposition(t, on)
	post := func(host string) *http.Request {
		r := sessionRequest(http.MethodPost, "/v1/audit/exports", siemExportBody(host), csrfA)
		r.Header.Set("Idempotency-Key", "op-1")
		return r
	}
	if w := do(comp.handler, post("splunk.example.com")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("on, valid POST = %d %s", w.Code, w.Body.String())
	}
	w := do(comp.handler, post("other.example.com"))
	var body siemErrorV1
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("other host: %d %s", w.Code, w.Body.String())
	}
	if w.Code != http.StatusBadRequest || len(body.Details) != 1 || body.Details[0] != archive.ReasonEndpointNotAllowed {
		t.Fatalf("other host = %d %+v", w.Code, body)
	}

	comp, _, _ = testComposition(t, func(d *deps) {
		on(d)
		d.db = nil
	})
	if w := do(comp.handler, sessionRequest(http.MethodGet, "/v1/audit/exports", "", "")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("on without a database, GET list = %d %s", w.Code, w.Body.String())
	}
}

func TestSIEMExportWorkerWiring(t *testing.T) {
	db, _ := fakeEntDB(t)
	d := &deps{db: db, cfg: config{siemExport: siemExportConfig{enabled: true, allowedHosts: []string{"splunk.example.com"},
		secretDir: "/run/siem", maxAttempts: 4}}}
	const id = "01900000-0000-7000-8000-0000000000e1"
	w := d.siemExportWorker(id, nil)
	if w.DB != db || w.WorkerID != id || w.Exporter == nil {
		t.Fatalf("worker: %+v", w)
	}
	ledger, ok := w.Exporter.Ledger.(archive.PostgresExportLedger)
	if !ok || ledger.DB != db {
		t.Fatalf("ledger: %#v", w.Exporter.Ledger)
	}
	if s, ok := w.Exporter.Secrets.(siemSecretDir); !ok || s != siemSecretDir("/run/siem") {
		t.Fatalf("secrets: %#v", w.Exporter.Secrets)
	}
	if !reflect.DeepEqual(w.Exporter.AllowedHosts, []string{"splunk.example.com"}) || w.Exporter.MaxAttempts != 4 {
		t.Fatalf("exporter: hosts %v attempts %d", w.Exporter.AllowedHosts, w.Exporter.MaxAttempts)
	}
}

func siemRunSeries(t *testing.T, b *boot) int {
	t.Helper()
	families, err := b.deps.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == "control_api_siem_export_runs_total" {
			return len(f.GetMetric())
		}
	}
	return 0
}

func TestSIEMExportBoot(t *testing.T) {
	prev := siemExportInterval
	siemExportInterval = 10 * time.Millisecond
	t.Cleanup(func() { siemExportInterval = prev })
	dir := t.TempDir()
	base := map[string]string{
		"CONTROL_API_ENVIRONMENT":       "local",
		"CONTROL_API_AUDIT_TRAIL":       "enabled",
		"CONTROL_API_DATABASE_URL_FILE": writeFile(t, dir, "dsn", "postgres://tenancy_app:unused@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"),
	}
	on := withEnv(base, envSIEMExport, "enabled", envSIEMExportHosts, "splunk.example.com", envSIEMExportSecretDir, filepath.Join(dir, "siem"))
	if err := os.Mkdir(filepath.Join(dir, "siem"), 0o700); err != nil {
		t.Fatal(err)
	}

	b, err := newBoot(context.Background(), envMap(on))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := siemRunSeries(t, b); n != len(archive.RunResults) || n != 6 {
		b.close()
		t.Fatalf("series = %d, want 6", n)
	}
	closed := make(chan struct{})
	go func() {
		b.close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not return within 5 s")
	}

	off, err := newBoot(context.Background(), envMap(base))
	if err != nil {
		t.Fatal(err)
	}
	n := siemRunSeries(t, off)
	off.close()
	if n != 0 {
		t.Fatalf("off: %d series", n)
	}

	noTrail := withEnv(on, "CONTROL_API_AUDIT_TRAIL", "")
	if b, err := newBoot(context.Background(), envMap(noTrail)); err == nil || !strings.Contains(err.Error(), envSIEMExport) {
		if b != nil {
			b.close()
		}
		t.Fatalf("switch without the audit trail: %v", err)
	}
}
