package main

// the CLI's --all-tenants form, its refusals and summary, and the per-tenant form's
// refusal of the fixed service principals. No Docker: the only database is an address nothing listens on.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
)

const (
	cliTenant    = "01999999-0000-7000-8000-000000000a01"
	cliPrincipal = "01999999-0000-7000-8000-000000000b01"
)

var archiveEnv = []string{"AUDIT_ARCHIVE_DATABASE_URL_FILE", "AUDIT_ARCHIVE_S3_ACCESS_KEY_FILE", "AUDIT_ARCHIVE_S3_SECRET_KEY_FILE",
	"AUDIT_ARCHIVE_S3_ENDPOINT", "AUDIT_ARCHIVE_S3_BUCKET", "AUDIT_ARCHIVE_S3_REGION", "AUDIT_ARCHIVE_S3_PLAIN_HTTP_HOST", "AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED"}

// cli runs the command with every AUDIT_ARCHIVE_* variable cleared (then env applied) and returns its exit status,
// stderr and stdout.
func cli(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	for _, name := range archiveEnv {
		t.Setenv(name, "")
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	var errOut, out bytes.Buffer
	savedErr, savedOut := stderr, stdout
	stderr, stdout = &errOut, &out
	defer func() { stderr, stdout = savedErr, savedOut }()
	code := run(args)
	return code, errOut.String(), out.String()
}

func expectRefusal(t *testing.T, want string, args ...string) {
	t.Helper()
	code, errText, _ := cli(t, nil, args...)
	if code != 1 || !strings.Contains(errText, want) {
		t.Fatalf("%v: exit %d, stderr %q; want 1 and %q", args, code, errText, want)
	}
}

func TestFleetFlags(t *testing.T) {
	for _, flag := range []string{"tenant", "principal", "from", "to"} {
		value := cliTenant
		if flag == "from" || flag == "to" {
			value = "2026-11-01T00:00:00Z"
		}
		expectRefusal(t, "--"+flag+" is refused with --all-tenants", "export", "--all-tenants", "--"+flag, value)
	}
	expectRefusal(t, "--tenant-budget must be within 1m and 2h", "export", "--all-tenants", "--tenant-budget", "30s")
	expectRefusal(t, "--tenant-budget must be within 1m and 2h", "sweep", "--all-tenants", "--tenant-budget", "3h")
	expectRefusal(t, "--run-budget must be within 0 and 24h", "export", "--all-tenants", "--run-budget", "25h")
	expectRefusal(t, "--lookback must be within 1h and 9600h", "verify", "--all-tenants", "--lookback", "30m")
	expectRefusal(t, "--lookback must be within 1h and 9600h", "verify", "--all-tenants", "--lookback", "9601h")
	expectRefusal(t, "--lookback is for verify only", "export", "--all-tenants", "--lookback", "72h")
	expectRefusal(t, "--segment-size must be at least 1", "export", "--all-tenants", "--segment-size", "0")
	expectRefusal(t, `unknown command "rotate"`, "rotate", "--all-tenants")
	for _, flag := range []string{"tenant-budget", "run-budget", "lookback"} {
		expectRefusal(t, "--"+flag+" needs --all-tenants", "verify", "--tenant", cliTenant, "--principal", cliPrincipal, "--"+flag, "2h")
	}
	// A valid fleet command passes every refusal and stops at the missing DSN.
	expectRefusal(t, "AUDIT_ARCHIVE_DATABASE_URL_FILE is not set", "verify", "--all-tenants", "--tenant-budget", "30m",
		"--run-budget", "6600s", "--lookback", "72h")
}

func TestFleetUnreachableDatabase(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "database-url")
	if err := os.WriteFile(dsn, []byte("postgres://job:nothing@127.0.0.1:1/archive?sslmode=disable&connect_timeout=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"sweep", "export"} {
		code, errText, out := cli(t, map[string]string{"AUDIT_ARCHIVE_DATABASE_URL_FILE": dsn}, command, "--all-tenants")
		if code != 1 || !strings.Contains(errText, "database unavailable") || strings.Contains(errText, "binding refused") {
			t.Fatalf("%s: exit %d, stderr %q", command, code, errText)
		}
		if strings.Contains(errText, "object store") || out != "" {
			t.Fatalf("%s went past the binding check: stderr %q, stdout %q", command, errText, out)
		}
	}
}

func TestFleetEmit(t *testing.T) {
	broken, ok1, ok2 := "01999999-0000-7000-8000-000000000c01", "01999999-0000-7000-8000-000000000c02", "01999999-0000-7000-8000-000000000c03"
	report := archive.FleetReport{Mode: archive.FleetVerify, Tenants: 3, Broken: 1, Outcomes: []archive.TenantOutcome{
		{TenantID: ok1, Outcome: archive.FleetOK, Segments: 2, Events: 10},
		{TenantID: broken, Outcome: archive.FleetBroken, BrokenAt: "segment:1", Reason: "segment digest mismatch"},
		{TenantID: ok2, Outcome: archive.FleetOK, Segments: 1, Events: 3},
	}}
	var out bytes.Buffer
	if code := emitFleet(&out, report); code != 3 {
		t.Fatalf("exit %d, want 3", code)
	}
	text := out.String()
	var summary struct {
		Broken int            `json:"broken"`
		Counts map[string]int `json:"counts"`
		Action []struct {
			TenantID string `json:"tenant_id"`
		} `json:"action"`
	}
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("summary is not JSON: %v: %s", err, text)
	}
	if !strings.Contains(text, `"broken": 1`) || summary.Broken != 1 || len(summary.Counts) != 2 || summary.Counts["broken"] != 1 ||
		summary.Counts["ok"] != 2 || len(summary.Action) != 1 || summary.Action[0].TenantID != broken {
		t.Fatalf("summary = %s", text)
	}
	if strings.Contains(text, ok1) || strings.Contains(text, ok2) {
		t.Fatalf("an ok tenant's id is printed: %s", text)
	}

	allOK := archive.FleetReport{Mode: archive.FleetExport, Tenants: 2, Outcomes: []archive.TenantOutcome{
		{TenantID: ok1, Outcome: archive.FleetOK}, {TenantID: ok2, Outcome: archive.FleetOK}}}
	out.Reset()
	if code := emitFleet(&out, allOK); code != 0 {
		t.Fatalf("all ok: exit %d", code)
	}
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"action": []`) || len(summary.Action) != 0 {
		t.Fatalf("all ok: action not empty: %s", out.String())
	}
}

func TestPerTenantFormUnchanged(t *testing.T) {
	expectRefusal(t, "AUDIT_ARCHIVE_DATABASE_URL_FILE is not set", "export", "--tenant", cliTenant, "--principal", cliPrincipal)
	expectRefusal(t, "invalid --tenant", "export", "--tenant", "not-a-tenant", "--principal", cliPrincipal)
	for _, fixed := range []string{archive.ArchivePrincipalID, "00000000-0000-7000-8000-000000004171", "00000000-0000-7000-8000-000000004177",
		"00000000-0000-7000-8000-000000004178", "00000000-0000-7000-8000-000000004180"} {
		expectRefusal(t, "names a fixed service principal", "export", "--tenant", cliTenant, "--principal", fixed)
	}
}
