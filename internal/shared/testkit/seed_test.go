package testkit

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Demo identities of the local stack: the OIDC mock's tenant claim and the
// demo organization.
const (
	demoTenant       = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
	demoOrganization = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4f"
)

func seedPlan(t *testing.T) string {
	t.Helper()
	plan, err := exec.Command("bash", "../../../scripts/seed_dev.sh", "--plan").Output()
	if err != nil {
		t.Fatalf("local seed plan unavailable: %v", err)
	}
	return string(plan)
}

// F14: the plan is one transaction that writes only the demo organization and tenant into the
// real tenancy tables, keyed by primary key so a second run changes nothing; it creates, drops,
// updates and deletes nothing.
func TestSeedDevPlanSeedsDemoTenantIdempotently(t *testing.T) {
	sql := seedPlan(t)
	want := "BEGIN;\n" +
		"INSERT INTO organizations (id, name, tenant_id)\n" +
		"VALUES ('" + demoOrganization + "', 'Demo Organization', '" + demoTenant + "') ON CONFLICT (id) DO NOTHING;\n" +
		"INSERT INTO tenants (id, organization_id, slug, state, tenant_id, lifecycle_revision, state_changed_at)\n" +
		"VALUES ('" + demoTenant + "', '" + demoOrganization + "', 'demo', 'active', '" + demoTenant + "', 1, now()) ON CONFLICT (id) DO NOTHING;\n" +
		"COMMIT;\n"
	if sql != want {
		t.Fatalf("seed plan:\n%s\nwant:\n%s", sql, want)
	}
	if regexp.MustCompile(`(?i)\b(create|drop|alter|update|delete|truncate|grant)\b|local_seed_`).MatchString(sql) {
		t.Fatal("seed must only insert into the real tenancy tables")
	}
	// The tenant is the one every static login button carries in its claims, so a signed-in demo admin lands in it.
	page, err := os.ReadFile("../../../deploy/local/oidc-mock/login.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), `&quot;tenant_id&quot;:&quot;`+demoTenant+`&quot;`) {
		t.Fatal("no login button carries the seeded tenant")
	}
	for _, m := range regexp.MustCompile(`&quot;tenant_id&quot;:&quot;([^&]*)&quot;`).FindAllStringSubmatch(string(page), -1) {
		if m[1] != demoTenant {
			t.Fatalf("a login button carries tenant %s, not the seeded tenant", m[1])
		}
	}
	// Primary-key conflict semantics: applying the plan twice leaves one row per table.
	insert := regexp.MustCompile(`(?m)^INSERT INTO (\w+) \(id,[^\n]*\nVALUES \('([0-9a-f-]{36})'[^\n]* ON CONFLICT \(id\) DO NOTHING;$`)
	rows := map[string]map[string]int{}
	for run := 0; run < 2; run++ {
		matches := insert.FindAllStringSubmatch(sql, -1)
		if len(matches) != 2 {
			t.Fatalf("expected two primary-key-idempotent inserts, got %d", len(matches))
		}
		for _, m := range matches {
			if rows[m[1]] == nil {
				rows[m[1]] = map[string]int{}
			}
			if rows[m[1]][m[2]] == 0 { // ON CONFLICT (id) DO NOTHING
				rows[m[1]][m[2]]++
			}
		}
	}
	if len(rows) != 2 || len(rows["organizations"]) != 1 || len(rows["tenants"]) != 1 || rows["tenants"][demoTenant] != 1 {
		t.Fatalf("duplicate seed produced %v", rows)
	}
}

func TestSeedDevRejectsMissingMalformedAndDuplicateEnv(t *testing.T) {
	root := t.TempDir()
	script := filepath.Join(root, "scripts", "seed_dev.sh")
	env := filepath.Join(root, "deploy", "local", ".env")
	for _, parent := range []string{filepath.Dir(script), filepath.Dir(env)} {
		if err := os.MkdirAll(parent, 0700); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile("../../../scripts/seed_dev.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, data, 0700); err != nil {
		t.Fatal(err)
	}
	wrapper, err := os.ReadFile("../../../scripts/local_compose.py")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "local_compose.py"), wrapper, 0700); err != nil {
		t.Fatal(err)
	}
	// init-env reads the demo story's tenant id and copies the static login page to the generated one.
	story, err := os.ReadFile("../../../deploy/local/demo/seed/story.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "deploy", "local", "demo", "seed"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "deploy", "local", "demo", "seed", "story.json"), story, 0600); err != nil {
		t.Fatal(err)
	}
	loginPage, err := os.ReadFile("../../../deploy/local/oidc-mock/login.html")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "deploy", "local", "oidc-mock"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "deploy", "local", "oidc-mock", "login.html"), loginPage, 0600); err != nil {
		t.Fatal(err)
	}
	// init-env runs `go run ./scripts/local/demokeys --dir <dir>`; this root has no Go module, so a
	// fake go on PATH runs the real helper built from the repository.
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(bin, "demokeys")
	if out, err := exec.Command("go", "build", "-o", helper, "../../../scripts/local/demokeys").CombinedOutput(); err != nil {
		t.Fatalf("build demokeys: %v %s", err, out)
	}
	// init-env also runs `go run ./scripts/local/demokeys licence --dir <dir>`.
	shim := "#!/bin/sh\n[ \"$1\" = run ] && [ \"$2\" = ./scripts/local/demokeys ] && [ \"$3\" = --dir ] && [ $# -eq 4 ] && exec " + helper + " --dir \"$4\"\n" +
		"[ \"$1\" = run ] && [ \"$2\" = ./scripts/local/demokeys ] && [ \"$3\" = licence ] && [ \"$4\" = --dir ] && [ $# -eq 5 ] && exec " + helper + " licence --dir \"$5\"\nexit 97\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	path := bin + string(os.PathListSeparator) + os.Getenv("PATH")
	run := func(arg string, success bool) {
		t.Helper()
		cmd := exec.Command("bash", script, arg)
		cmd.Env = append(os.Environ(), "PATH="+path)
		output, err := cmd.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("%s expected success=%v, error=%v, output=%s", arg, success, err, output)
		}
		if strings.Contains(string(output), "LOCAL_POSTGRES_PASSWORD=") {
			t.Fatal("credential appeared in diagnostic")
		}
	}
	run("--check-env", false)
	run("--init-env", true)
	info, err := os.Stat(env)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("generated env mode: %v %v", info, err)
	}
	generated, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSuffix(string(generated), "\n"), "\n"); len(lines) != 10 {
		t.Fatalf("generated .env holds %d credentials, want 10", len(lines))
	}
	for _, name := range []string{".env.kill-signing.pem", ".env.kill-public.pem", ".env.local-issuer.pem", ".env.local-issuer-public.pem"} {
		if info, err := os.Lstat(filepath.Join(filepath.Dir(env), name)); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("generated key file %s: %v %v", name, info, err)
		}
	}
	run("--check-env", true)
	if err := os.Chmod(env, 0644); err != nil {
		t.Fatal(err)
	}
	run("--check-env", false)
	if err := os.Chmod(env, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env, []byte("LOCAL_POSTGRES_PASSWORD=bad\nLOCAL_VALKEY_PASSWORD=bad\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("--init-env", false) // malformed existing file must not be overwritten
	// Eight lines, but the first key twice and the last key missing: refused.
	keys := []string{"LOCAL_POSTGRES_PASSWORD", "LOCAL_POSTGRES_PASSWORD", "LOCAL_VALKEY_PASSWORD", "LOCAL_CLICKHOUSE_PASSWORD",
		"LOCAL_KAFKA_PASSWORD", "LOCAL_TENANCY_APP_PASSWORD", "LOCAL_OIDC_CLIENT_SECRET", "LOCAL_MINIO_PASSWORD"}
	var duplicate strings.Builder
	for i, key := range keys {
		duplicate.WriteString(key + "=" + strings.Repeat(string(rune('a'+i)), 48) + "\n")
	}
	if err := os.WriteFile(env, []byte(duplicate.String()), 0600); err != nil {
		t.Fatal(err)
	}
	run("--check-env", false)
	// A valid eight-key file with the key files present passes; a missing key file is refused.
	if err := os.WriteFile(env, generated, 0600); err != nil {
		t.Fatal(err)
	}
	run("--check-env", true)
	if err := os.Remove(filepath.Join(filepath.Dir(env), ".env.kill-signing.pem")); err != nil {
		t.Fatal(err)
	}
	run("--check-env", false)
}
