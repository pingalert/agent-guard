package main

// the Object Lock check of export and segment-sweep, and its setting. No Docker: the object store is a
// loopback fake and the database an address nothing listens on, so a run that passes the check fails at the database.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
)

const lockGood = `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>365</Days></DefaultRetention></Rule></ObjectLockConfiguration>`

func lockEnv(t *testing.T, status int, body string, extra map[string]string) map[string]string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	files := map[string]string{"dsn": "postgres://u:p@127.0.0.1:1/db?sslmode=disable&connect_timeout=1", "access": "access", "secret": "secret"}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"AUDIT_ARCHIVE_DATABASE_URL_FILE": filepath.Join(dir, "dsn"), "AUDIT_ARCHIVE_S3_ACCESS_KEY_FILE": filepath.Join(dir, "access"),
		"AUDIT_ARCHIVE_S3_SECRET_KEY_FILE": filepath.Join(dir, "secret"), "AUDIT_ARCHIVE_S3_ENDPOINT": server.URL, "AUDIT_ARCHIVE_S3_BUCKET": "archive"}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func TestObjectLockRequiredSetting(t *testing.T) {
	for value, want := range map[string]bool{"": true, "true": true, "false": false} {
		t.Setenv("AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED", value)
		got, err := objectLockRequired()
		if err != nil || got != want {
			t.Fatalf("%q = %v, %v; want %v", value, got, err, want)
		}
	}
	for _, value := range []string{"TRUE", "0", "no", "yes", " false"} {
		t.Setenv("AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED", value)
		if _, err := objectLockRequired(); err == nil {
			t.Fatalf("%q accepted, want an error (fail closed)", value)
		}
	}
}

func TestExportAndSweepRefuseWithoutObjectLock(t *testing.T) {
	missing := `<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>`
	for _, command := range [][]string{
		{"export", "--tenant", cliTenant, "--principal", cliPrincipal},
		{"segment-sweep", "--tenant", cliTenant, "--principal", cliPrincipal},
	} {
		code, errText, _ := cli(t, lockEnv(t, 404, missing, nil), command...)
		if code != 1 || !strings.Contains(errText, "object lock check failed (not_configured)") {
			t.Fatalf("%v: exit %d stderr %q; want 1 and the not_configured refusal", command, code, errText)
		}
		code, errText, _ = cli(t, lockEnv(t, 403, "", nil), command...)
		if code != 1 || !strings.Contains(errText, "object lock check failed (unavailable)") {
			t.Fatalf("%v unreadable: exit %d stderr %q", command, code, errText)
		}
	}
}

// TestFleetStoreChecksObjectLock: the --all-tenants form (every CronJob) checks before export and segment-sweep, not
// before verify.
func TestFleetStoreChecksObjectLock(t *testing.T) {
	missing := `<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>`
	for _, name := range archiveEnv {
		t.Setenv(name, "")
	}
	for name, value := range lockEnv(t, 404, missing, nil) {
		t.Setenv(name, value)
	}
	for _, mode := range []archive.FleetMode{archive.FleetExport, archive.FleetSegmentSweep} {
		if store, err := fleetStore(mode); store != nil || err == nil || !strings.Contains(err.Error(), "object lock check failed (not_configured)") {
			t.Fatalf("%s: store %v err %v; want the not_configured refusal", mode, store, err)
		}
	}
	if store, err := fleetStore(archive.FleetVerify); store == nil || err != nil {
		t.Fatalf("verify: store %v err %v; want the store without a check", store, err)
	}
}

func TestExportWithoutObjectLockWhenNotRequired(t *testing.T) {
	missing := `<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>`
	env := lockEnv(t, 404, missing, map[string]string{"AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED": "false"})
	code, errText, _ := cli(t, env, "export", "--tenant", cliTenant, "--principal", cliPrincipal)
	if !strings.Contains(errText, "warning: object lock not enforced (not_configured)") || strings.Contains(errText, "object lock check failed") {
		t.Fatalf("exit %d stderr %q; want the warning and no refusal", code, errText)
	}
	if code != 1 || !strings.Contains(errText, "export:") {
		t.Fatalf("exit %d stderr %q; want the run to go on and fail at the database", code, errText)
	}
	good := lockEnv(t, 200, lockGood, nil)
	code, errText, _ = cli(t, good, "export", "--tenant", cliTenant, "--principal", cliPrincipal)
	if code != 1 || strings.Contains(errText, "object lock") || !strings.Contains(errText, "export:") {
		t.Fatalf("compliant bucket: exit %d stderr %q; want no lock message and a database failure", code, errText)
	}
	bad := lockEnv(t, 200, lockGood, map[string]string{"AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED": "maybe"})
	code, errText, _ = cli(t, bad, "export", "--tenant", cliTenant, "--principal", cliPrincipal)
	if code != 1 || !strings.Contains(errText, "AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED must be true or false") {
		t.Fatalf("bad setting: exit %d stderr %q", code, errText)
	}
}
