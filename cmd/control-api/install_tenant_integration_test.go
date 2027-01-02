//go:build integration

package main

// The install tenant over PostgreSQL 18.6 as tenancy_app, exactly as the binary boots: created once on a database
// holding no other tenant's data, audited, before the role-mapping seed; never created beside another tenant's row,
// kill record or audit event; scoped by RLS; serialized and bounded; its failures named by phase and cause.

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// installAudit appends one login audit event for tenant as tenancy_app, as a sign-in by claim did before the
// install tenant existed: the tenant has data and no tenants row.
func installAudit(t *testing.T, app *sql.DB, tenant string) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: tenant, OccurredAt: time.Now().UTC().Truncate(time.Microsecond),
		Actor: "system:test", Action: "auth.login", Resource: "session", Outcome: "success", PolicyBundle: "p", Payload: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// installKillRecord inserts, as the superuser, one tenant-scope kill record of tenant (no tenants row).
func installKillRecord(t *testing.T, admin *sql.DB, tenant string) {
	t.Helper()
	if _, err := admin.Exec(`INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, actor_principal_id, created_at, idempotency_key,
		request_sha256) VALUES ('01999999-0000-7000-8000-0000000e0ec1', $1::uuid, 'tenant', $1::text, 'drill', $1::uuid, now(), 'install-k1', repeat('0', 64))`, tenant); err != nil {
		t.Fatal(err)
	}
}

// captureLogs sends slog.Default to a buffer for the test.
func captureLogs(t *testing.T) *guardedLog {
	t.Helper()
	logs := &guardedLog{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return logs
}

// logged reports whether a log line has msg and, for each key, the value.
func logged(t *testing.T, logs *guardedLog, msg string, kv ...string) bool {
	t.Helper()
	for _, e := range logs.entries(t) {
		if e["msg"] != msg {
			continue
		}
		ok := true
		for i := 0; i+1 < len(kv); i += 2 {
			ok = ok && e[kv[i]] == kv[i+1]
		}
		if ok {
			return true
		}
	}
	return false
}

// installBootEnv is a ci boot with the install tenant set and the role-map seed file.
func installBootEnv(t *testing.T, appDSN, tenant, organization string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	env := map[string]string{
		"CONTROL_API_ENVIRONMENT":           "ci",
		"CONTROL_API_DATABASE_URL_FILE":     writeFile(t, dir, "database-url", appDSN),
		"PLATFORM_ENTITLEMENTS_FILE":        writeFile(t, dir, "entitlements.json", `{"agp.tools":"enabled"}`),
		"CONTROL_API_ROLE_MAP_FILE":         writeFile(t, dir, "role-map.json", `{"groups":{"admins":"admin"}}`),
		"CONTROL_API_BOOTSTRAP_ADMIN_GROUP": "platform-bootstrap",
		"CONTROL_API_INSTALL_TENANT_ID":     tenant,
	}
	if organization != "" {
		env["CONTROL_API_INSTALL_ORGANIZATION_NAME"] = organization
	}
	return env
}

// installState counts, as the superuser, the rows the install tenant's creation writes.
func installState(t *testing.T, admin *sql.DB) (tenants, organizations, audits, seeds int) {
	t.Helper()
	for _, q := range []struct {
		dst   *int
		query string
	}{
		{&tenants, "SELECT count(*) FROM tenants"},
		{&organizations, "SELECT count(*) FROM organizations"},
		{&audits, "SELECT count(*) FROM audit_events WHERE action = 'tenant.install_created'"},
		{&seeds, "SELECT count(*) FROM role_mappings WHERE source = 'seed'"},
	} {
		if err := admin.QueryRow(q.query).Scan(q.dst); err != nil {
			t.Fatal(err)
		}
	}
	return tenants, organizations, audits, seeds
}

// TestBootCreatesInstallTenant: the first boot on an empty database creates tenant A (slug default, active,
// revision 1), its organization and one audit row by system:control-api, and the role-mapping seed of the same boot
// covers it; a second boot with another organization name changes nothing.
func TestBootCreatesInstallTenant(t *testing.T) {
	admin, appDSN, app := cxPostgres(t)
	b, err := newBoot(context.Background(), envMap(installBootEnv(t, appDSN, tenantA, "Acme Research")))
	if err != nil {
		t.Fatalf("boot refused: %v", err)
	}
	t.Cleanup(b.close)
	if tenants, orgs, audits, seeds := installState(t, admin); tenants != 1 || orgs != 1 || audits != 1 || seeds != 1 {
		t.Fatalf("after the first boot: %d tenants, %d organizations, %d audit rows, %d seeds (want 1 each)", tenants, orgs, audits, seeds)
	}
	var slug, state, actor, resource, outcome string
	var revision int64
	if err := admin.QueryRow(`SELECT slug, state, lifecycle_revision FROM tenants WHERE id = $1 AND tenant_id = $1`, tenantA).Scan(&slug, &state, &revision); err != nil ||
		slug != "default" || state != "active" || revision != 1 {
		t.Fatalf("tenant A row: %q %q %d (%v)", slug, state, revision, err)
	}
	if err := admin.QueryRow(`SELECT actor, resource, outcome FROM audit_events WHERE tenant_id = $1 AND action = 'tenant.install_created'`, tenantA).
		Scan(&actor, &resource, &outcome); err != nil || actor != "system:control-api" || resource != "tenant" || outcome != "success" {
		t.Fatalf("audit row: %q %q %q (%v)", actor, resource, outcome, err)
	}
	if name, err := readTenantName(context.Background(), app, tenantA); err != nil || name != "Acme Research" {
		t.Fatalf("tenant A's organization as tenancy_app: %q %v", name, err)
	}
	if err := admin.QueryRow(`SELECT count(*) FROM role_mappings WHERE tenant_id = $1 AND source = 'seed'`, tenantA).Scan(&revision); err != nil || revision != 1 {
		t.Fatalf("tenant A was not seeded at the boot that created it: %d (%v)", revision, err)
	}

	logs := captureLogs(t)
	second, err := newBoot(context.Background(), envMap(installBootEnv(t, appDSN, tenantA, "Another Name")))
	if err != nil {
		t.Fatalf("second boot refused: %v", err)
	}
	t.Cleanup(second.close)
	if tenants, orgs, audits, seeds := installState(t, admin); tenants != 1 || orgs != 1 || audits != 1 || seeds != 1 {
		t.Fatalf("after the second boot: %d tenants, %d organizations, %d audit rows, %d seeds (want 1 each)", tenants, orgs, audits, seeds)
	}
	if name, err := readTenantName(context.Background(), app, tenantA); err != nil || name != "Acme Research" {
		t.Fatalf("the second boot renamed the organization: %q %v", name, err)
	}
	if !logged(t, logs, "install_tenant.name_ignored", "variable", "CONTROL_API_INSTALL_ORGANIZATION_NAME") ||
		strings.Contains(logs.buf.String(), "Another Name") {
		t.Fatalf("the ignored organization name was not logged by variable only: %s", logs.buf.String())
	}
	if logged(t, logs, "install_tenant.created") {
		t.Fatal("the second boot logged a creation")
	}
}

// TestBootRefusesInstallTenantBesideOthers: with tenant B already in the database, an install tenant A without a
// row stops the boot and writes nothing; naming tenant B (the existing install tenant) boots and writes nothing.
func TestBootRefusesInstallTenantBesideOthers(t *testing.T) {
	admin, appDSN, _ := cxPostgres(t)
	seedKillTenants(t, admin, tenantB)
	_, err := newBoot(context.Background(), envMap(installBootEnv(t, appDSN, tenantA, "")))
	if !errors.Is(err, errInstallTenantOthers) {
		t.Fatalf("boot with a new install tenant beside tenant B: %v, want the refusal", err)
	}
	if strings.Contains(err.Error(), tenantA) || strings.Contains(err.Error(), tenantB) {
		t.Fatalf("the refusal names a tenant: %v", err)
	}
	if tenants, orgs, audits, _ := installState(t, admin); tenants != 1 || orgs != 1 || audits != 0 {
		t.Fatalf("after the refused boot: %d tenants, %d organizations, %d audit rows (want 1, 1, 0)", tenants, orgs, audits)
	}
	b, err := newBoot(context.Background(), envMap(installBootEnv(t, appDSN, tenantB, "")))
	if err != nil {
		t.Fatalf("boot naming the existing tenant B refused: %v", err)
	}
	t.Cleanup(b.close)
	if tenants, orgs, audits, _ := installState(t, admin); tenants != 1 || orgs != 1 || audits != 0 {
		t.Fatalf("after adopting tenant B: %d tenants, %d organizations, %d audit rows (want 1, 1, 0)", tenants, orgs, audits)
	}
	var seeds int
	if err := admin.QueryRow(`SELECT count(*) FROM role_mappings WHERE tenant_id = $1 AND source = 'seed'`, tenantB).Scan(&seeds); err != nil || seeds != 1 {
		t.Fatalf("the adopted tenant B was not seeded at the boot that adopted it: %d (%v)", seeds, err)
	}
}

// TestBootRefusesInstallTenantBesideRowlessData: tenant B signed in by claim before the upgrade, so it has audit
// events and no tenants row. A boot with install tenant A is refused and writes nothing (B's data would be
// stranded); a boot naming B creates B's row over its data and seeds it.
func TestBootRefusesInstallTenantBesideRowlessData(t *testing.T) {
	admin, appDSN, app := cxPostgres(t)
	installAudit(t, app, tenantB)
	_, err := newBoot(context.Background(), envMap(installBootEnv(t, appDSN, tenantA, "")))
	if !errors.Is(err, errInstallTenantOthers) {
		t.Fatalf("boot with install tenant A beside rowless tenant B's data: %v, want the refusal", err)
	}
	if tenants, orgs, audits, seeds := installState(t, admin); tenants != 0 || orgs != 0 || audits != 0 || seeds != 0 {
		t.Fatalf("after the refused boot: %d tenants, %d organizations, %d audit rows, %d seeds (want 0 each)", tenants, orgs, audits, seeds)
	}
	b, err := newBoot(context.Background(), envMap(installBootEnv(t, appDSN, tenantB, "")))
	if err != nil {
		t.Fatalf("boot naming rowless tenant B refused: %v", err)
	}
	t.Cleanup(b.close)
	var rows, seeds int
	if err := admin.QueryRow(`SELECT (SELECT count(*) FROM tenants WHERE id = $1), (SELECT count(*) FROM role_mappings WHERE tenant_id = $1 AND source = 'seed')`,
		tenantB).Scan(&rows, &seeds); err != nil || rows != 1 || seeds != 1 {
		t.Fatalf("tenant B after its boot: %d rows, %d seeds (%v), want 1, 1", rows, seeds, err)
	}
}

// TestBootAdoptsInstallTenantKillRecords: install tenant A has a kill record and no row (its own data, not another
// tenant's): the boot with A creates A's row and one audit row; a boot with B is still refused.
func TestBootAdoptsInstallTenantKillRecords(t *testing.T) {
	admin, appDSN, _ := cxPostgres(t)
	installKillRecord(t, admin, tenantA)
	b, err := newBoot(context.Background(), envMap(installBootEnv(t, appDSN, tenantA, "")))
	if err != nil {
		t.Fatalf("boot with install tenant A over its own kill record refused: %v", err)
	}
	t.Cleanup(b.close)
	if tenants, orgs, audits, _ := installState(t, admin); tenants != 1 || orgs != 1 || audits != 1 {
		t.Fatalf("after A's boot: %d tenants, %d organizations, %d audit rows (want 1 each)", tenants, orgs, audits)
	}
	if _, err := newBoot(context.Background(), envMap(installBootEnv(t, appDSN, tenantB, ""))); !errors.Is(err, errInstallTenantOthers) {
		t.Fatalf("boot with tenant B beside A: %v, want the refusal", err)
	}
}

// TestInstallTenantRowsAreTenantScoped: as tenancy_app, a transaction bound to tenant B (added later, as an
// enterprise onboarding would) sees neither tenant A's row nor its organization.
func TestInstallTenantRowsAreTenantScoped(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx := context.Background()
	if created, err := createInstallTenant(ctx, app, tenantA, "Acme Research", time.Now()); err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	if _, err := admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ('01999999-0000-7000-8000-0000000e0eb1', 'org b', $1)`, tenantB); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, '01999999-0000-7000-8000-0000000e0eb1', 'b', 'active', $1)`, tenantB); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ bound, other string }{{tenantB, tenantA}, {tenantA, tenantB}} {
		tctx, err := tenancy.WithTenant(ctx, tc.bound)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := app.BeginTx(tctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tenancy.BindTx(tctx, tx); err != nil {
			t.Fatal(err)
		}
		var tenants, orgs int
		if err := tx.QueryRow(`SELECT (SELECT count(*) FROM tenants WHERE id = $1), (SELECT count(*) FROM organizations WHERE tenant_id = $1)`, tc.other).Scan(&tenants, &orgs); err != nil {
			t.Fatal(err)
		}
		renamed, err := tx.Exec(`UPDATE organizations SET name = 'x' WHERE tenant_id = $1`, tc.other)
		if err != nil {
			t.Fatal(err)
		}
		suspended, err := tx.Exec(`UPDATE tenants SET state = 'suspended' WHERE id = $1`, tc.other)
		if err != nil {
			t.Fatal(err)
		}
		_ = tx.Rollback()
		r, _ := renamed.RowsAffected()
		s, _ := suspended.RowsAffected()
		if tenants != 0 || orgs != 0 || r != 0 || s != 0 {
			t.Fatalf("bound to %s, tenancy_app sees %d tenant and %d organization rows of %s and changes %d and %d", tc.bound, tenants, orgs, tc.other, r, s)
		}
	}
}

// TestConcurrentBootsCreateOneInstallTenant: replicas that start together create the install tenant once.
func TestConcurrentBootsCreateOneInstallTenant(t *testing.T) {
	admin, _, app := cxPostgres(t)
	const replicas = 4
	var wg sync.WaitGroup
	results := make(chan error, replicas)
	created := make(chan bool, replicas)
	for i := 0; i < replicas; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			ok, err := createInstallTenant(ctx, app, tenantA, "Acme Research", time.Now())
			results <- err
			created <- ok
		}()
	}
	wg.Wait()
	close(results)
	close(created)
	for err := range results {
		if err != nil {
			t.Fatalf("a replica failed: %v", err)
		}
	}
	n := 0
	for ok := range created {
		if ok {
			n++
		}
	}
	if tenants, orgs, audits, _ := installState(t, admin); n != 1 || tenants != 1 || orgs != 1 || audits != 1 {
		t.Fatalf("%d replicas created it; %d tenants, %d organizations, %d audit rows (want 1 each)", n, tenants, orgs, audits)
	}
}

// TestInstallTenantWaitsForTheBootLock: while another replica holds the install-tenant lock, a boot does not create
// the tenant; it does once the lock is released.
func TestInstallTenantWaitsForTheBootLock(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx := context.Background()
	conn, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock(hashtextextended($1, 0))", installTenantLock); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		_, err := createInstallTenant(cctx, app, tenantA, "Acme Research", time.Now())
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the install tenant was created while another replica held the lock (%v)", err)
	case <-time.After(2 * time.Second):
	}
	if tenants, _, _, _ := installState(t, admin); tenants != 0 {
		t.Fatalf("%d tenants while the lock was held, want 0", tenants)
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock(hashtextextended($1, 0))", installTenantLock); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("after the lock was released: %v", err)
		}
	case <-time.After(45 * time.Second):
		t.Fatal("the boot did not finish after the lock was released")
	}
	if tenants, orgs, audits, _ := installState(t, admin); tenants != 1 || orgs != 1 || audits != 1 {
		t.Fatalf("after the lock: %d tenants, %d organizations, %d audit rows (want 1 each)", tenants, orgs, audits)
	}
}

// TestInstallTenantRaceOfTwoIDs: two boots with different ids (two releases on one database, or a rename during a
// rollout) wait on the lock together, on a server whose default isolation is REPEATABLE READ: exactly one creates
// its tenant and the other is refused, because the transaction is READ COMMITTED whatever the default.
func TestInstallTenantRaceOfTwoIDs(t *testing.T) {
	admin, appDSN, _ := cxPostgres(t)
	ctx := context.Background()
	rr, err := sql.Open("postgres", appDSN+"&default_transaction_isolation=repeatable%20read")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rr.Close() })
	var level string
	if err := rr.QueryRow("SHOW default_transaction_isolation").Scan(&level); err != nil || level != "repeatable read" {
		t.Fatalf("default isolation %q (%v), want repeatable read", level, err)
	}
	conn, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock(hashtextextended($1, 0))", installTenantLock); err != nil {
		t.Fatal(err)
	}
	type result struct {
		created bool
		err     error
	}
	results := make(chan result, 2)
	for _, id := range []string{tenantA, tenantB} {
		go func(id string) {
			cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			created, err := createInstallTenant(cctx, rr, id, "Acme Research", time.Now())
			results <- result{created, err}
		}(id)
	}
	deadline := time.Now().Add(30 * time.Second)
	for waiting := 0; waiting < 2; {
		if time.Now().After(deadline) {
			t.Fatalf("%d boots waiting on the lock, want 2", waiting)
		}
		if err := admin.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock(hashtextextended($1, 0))", installTenantLock); err != nil {
		t.Fatal(err)
	}
	created, refused := 0, 0
	for i := 0; i < 2; i++ {
		r := <-results
		switch {
		case r.err == nil && r.created:
			created++
		case errors.Is(r.err, errInstallTenantOthers):
			refused++
		default:
			t.Errorf("a boot ended with %v (created %t)", r.err, r.created)
		}
	}
	if tenants, orgs, audits, _ := installState(t, admin); created != 1 || refused != 1 || tenants != 1 || orgs != 1 || audits != 1 {
		t.Fatalf("two ids raced: %d created, %d refused; %d tenants, %d organizations, %d audit rows (want 1 each)", created, refused, tenants, orgs, audits)
	}
}

// TestEnsureInstallTenantLockHeldPastTimeout: a peer holding the lock past installTenantTimeout ends the boot with
// errInstallTenantFailed (phase lock, cause timeout), rolled back with nothing written; the next boot creates it.
func TestEnsureInstallTenantLockHeldPastTimeout(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx := context.Background()
	previous := installTenantTimeout
	installTenantTimeout = time.Second
	t.Cleanup(func() { installTenantTimeout = previous })
	conn, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock(hashtextextended($1, 0))", installTenantLock); err != nil {
		t.Fatal(err)
	}
	d := &deps{cfg: config{installTenantID: tenantA}, db: app}
	done := make(chan error, 1)
	go func() { done <- d.ensureInstallTenant(ctx, slog.Default()) }()
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		_, _ = conn.ExecContext(ctx, "SELECT pg_advisory_unlock(hashtextextended($1, 0))", installTenantLock)
		<-done
		t.Fatal("the boot behind a held lock did not end within 10 s; installTenantTimeout is 1 s")
	}
	if !errors.Is(err, errInstallTenantFailed) || !strings.HasSuffix(err.Error(), "(phase: lock, cause: timeout)") {
		t.Fatalf("boot behind a held lock: %v, want errInstallTenantFailed (phase: lock, cause: timeout)", err)
	}
	if tenants, orgs, audits, _ := installState(t, admin); tenants != 0 || orgs != 0 || audits != 0 {
		t.Fatalf("after the timeout: %d tenants, %d organizations, %d audit rows (want 0 each)", tenants, orgs, audits)
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock(hashtextextended($1, 0))", installTenantLock); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureInstallTenant(ctx, slog.Default()); err != nil {
		t.Fatalf("the next boot: %v", err)
	}
	if tenants, _, audits, _ := installState(t, admin); tenants != 1 || audits != 1 {
		t.Fatalf("after the next boot: %d tenants, %d audit rows (want 1 each)", tenants, audits)
	}
}

// TestEnsureInstallTenantNamesDatabaseCauses: a schema behind the binary (the check function missing) and a
// role without EXECUTE stop the boot with their cause class, never a value.
func TestEnsureInstallTenantNamesDatabaseCauses(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx := context.Background()
	d := &deps{cfg: config{installTenantID: tenantA}, db: app}
	if _, err := admin.Exec(`REVOKE EXECUTE ON FUNCTION tenancy.holds_other_tenant(uuid) FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	if err := d.ensureInstallTenant(ctx, slog.Default()); !errors.Is(err, errInstallTenantFailed) || !strings.HasSuffix(err.Error(), "(phase: read, cause: permission)") {
		t.Fatalf("without EXECUTE: %v, want (phase: read, cause: permission)", err)
	}
	if _, err := admin.Exec(`DROP FUNCTION tenancy.holds_other_tenant(uuid)`); err != nil {
		t.Fatal(err)
	}
	err := d.ensureInstallTenant(ctx, slog.Default())
	if !errors.Is(err, errInstallTenantFailed) || !strings.HasSuffix(err.Error(), "(phase: read, cause: not_migrated)") {
		t.Fatalf("not migrated: %v, want (phase: read, cause: not_migrated)", err)
	}
	if strings.Contains(err.Error(), tenantA) || strings.Contains(err.Error(), "holds_other_tenant") {
		t.Fatalf("the boot error repeats a value: %v", err)
	}
	if tenants, _, _, _ := installState(t, admin); tenants != 0 {
		t.Fatalf("%d tenants after the failed boots, want 0", tenants)
	}
}
