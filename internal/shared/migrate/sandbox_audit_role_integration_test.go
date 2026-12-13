//go:build integration

package migrate

// (NT3), shared migration 0014_sandbox_audit_writer (I12): the sandbox
// controller's audit role may read and append audit_events and nothing else.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

const (
	sandboxAuditRole   = "sandbox_audit_app"
	sandboxAuditMember = "nt3_sandbox_audit_member"
	sandboxAuditTenant = "01920c3a-7b00-7aaa-8000-0000000000a1"
)

// requireSandboxAuditRole asserts the runner applied the registered 0014 (no direct apply).
func requireSandboxAuditRole(t *testing.T, db *sql.DB) {
	t.Helper()
	var exists, ledger bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)`, sandboxAuditRole).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM public.platform_migration_ledger WHERE module = 'shared' AND version = 14)`).Scan(&ledger); err != nil {
		t.Fatal(err)
	}
	if !exists || !ledger {
		t.Fatalf("shared 0014 not applied by the runner: role %v, ledger %v", exists, ledger)
	}
}

// asMember runs fn in a transaction whose current role is a member of sandbox_audit_app only
// (as the chart's DSN login is), bound to sandboxAuditTenant.
func asMember(t *testing.T, db *sql.DB, fn func(ctx context.Context, tx *sql.Tx) error) error {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), sandboxAuditTenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET LOCAL ROLE ` + sandboxAuditMember); err != nil {
		t.Fatal(err)
	}
	if err := tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func insufficientPrivilege(err error) bool {
	var pe *pq.Error
	return errors.As(err, &pe) && pe.Code == "42501"
}

// TestSandboxAuditRoleLeastPrivilege: sandbox_audit_app is NOLOGIN, not superuser, no
// BYPASSRLS; its only table grants are SELECT and INSERT on audit_events; a member is refused
// on tenants, outbox_events, kill_records and a module table (and UPDATE/DELETE on
// audit_events), while audit.AuditWriter.AppendTx succeeds. The down migration removes the
// role and a second up recreates it (idempotent role creation).
func TestSandboxAuditRoleLeastPrivilege(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	requireSandboxAuditRole(t, db)

	var login, super, bypass, createDB, createRole, replication bool
	if err := db.QueryRow(`SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication FROM pg_catalog.pg_roles WHERE rolname = $1`,
		sandboxAuditRole).Scan(&login, &super, &bypass, &createDB, &createRole, &replication); err != nil {
		t.Fatal(err)
	}
	if login || super || bypass || createDB || createRole || replication {
		t.Fatalf("role attributes login=%v super=%v bypassrls=%v createdb=%v createrole=%v replication=%v", login, super, bypass, createDB, createRole, replication)
	}
	rows, err := db.Query(`SELECT table_schema || '.' || table_name || ':' || privilege_type FROM information_schema.role_table_grants WHERE grantee = $1 ORDER BY 1`, sandboxAuditRole)
	if err != nil {
		t.Fatal(err)
	}
	var grants []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			t.Fatal(err)
		}
		grants = append(grants, g)
	}
	rows.Close()
	if strings.Join(grants, ",") != "public.audit_events:INSERT,public.audit_events:SELECT" {
		t.Fatalf("table grants = %v", grants)
	}
	var routines, columns int
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.role_routine_grants WHERE grantee = $1`, sandboxAuditRole).Scan(&routines); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.role_column_grants WHERE grantee = $1 AND table_name <> 'audit_events'`, sandboxAuditRole).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	var memberships int
	if err := db.QueryRow(`SELECT count(*) FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.member WHERE r.rolname = $1`, sandboxAuditRole).Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	if routines != 0 || columns != 0 || memberships != 0 {
		t.Fatalf("routine grants %d, other column grants %d, role memberships %d", routines, columns, memberships)
	}
	for _, schema := range []string{"kill", "audit_crypto"} {
		var usage bool
		if err := db.QueryRow(`SELECT has_schema_privilege($1, $2, 'USAGE')`, sandboxAuditRole, schema).Scan(&usage); err != nil {
			t.Fatal(err)
		}
		if usage {
			t.Fatalf("%s has USAGE on schema %s", sandboxAuditRole, schema)
		}
	}

	if _, err := db.Exec(`CREATE ROLE ` + sandboxAuditMember + ` NOLOGIN IN ROLE ` + sandboxAuditRole); err != nil {
		t.Fatal(err)
	}
	refused := map[string]string{
		"tenants":                 `SELECT count(*) FROM tenants`,
		"tenants_insert":          `INSERT INTO tenants (id) VALUES ('` + sandboxAuditTenant + `')`,
		"outbox_events":           `SELECT count(*) FROM outbox_events`,
		"outbox_events_insert":    `INSERT INTO outbox_events (id) VALUES ('` + sandboxAuditTenant + `')`,
		"kill_records":            `SELECT count(*) FROM kill_records`,
		"module_table_agents":     `SELECT count(*) FROM agents`,
		"audit_events_update":     `UPDATE audit_events SET actor = 'x'`,
		"audit_events_delete":     `DELETE FROM audit_events`,
		"backlog_count_function":  `SELECT public.platform_outbox_backlog_count()`,
		"kill_tenant_ids":         `SELECT kill.tenant_ids()`,
		"audit_archive_segments":  `SELECT count(*) FROM audit_archive_segments`,
		"platform_migration_ledg": `SELECT count(*) FROM platform_migration_ledger`,
	}
	for name, stmt := range refused {
		t.Run("refused_"+name, func(t *testing.T) {
			err := asMember(t, db, func(_ context.Context, tx *sql.Tx) error {
				_, err := tx.Exec(stmt)
				return err
			})
			if !insufficientPrivilege(err) {
				t.Fatalf("%s: want insufficient_privilege, got %v", stmt, err)
			}
		})
	}

	payload, _ := json.Marshal(map[string]string{"decision": "admitted", "svid_digest": strings.Repeat("a", 64)})
	err = asMember(t, db, func(ctx context.Context, tx *sql.Tx) error {
		for i := 0; i < 2; i++ {
			if _, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{TenantID: sandboxAuditTenant, OccurredAt: time.Now().UTC(),
				Actor: "service:" + strings.Repeat("a", 64), Action: "sandbox.grade_service_call", Resource: "sandbox_grade", Outcome: "admitted",
				RequestID: "nt3-role-test", Payload: payload}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("AppendTx as %s: %v", sandboxAuditRole, err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'sandbox.grade_service_call'`, sandboxAuditTenant).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit rows = %d (%v)", n, err)
	}

	// Down removes the grants and the role (after the test's member role is dropped); up again
	// recreates them.
	if _, err := db.Exec(`DROP ROLE ` + sandboxAuditMember); err != nil {
		t.Fatal(err)
	}
	down, err := EmbeddedSQL("0014_sandbox_audit_writer.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(down)); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)`, sandboxAuditRole).Scan(&exists); err != nil || exists {
		t.Fatalf("role after down: %v %v", exists, err)
	}
	up, err := EmbeddedSQL("0014_sandbox_audit_writer.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := db.Exec(string(up)); err != nil {
			t.Fatalf("up #%d: %v", i+1, err)
		}
	}
	var grants2 int
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = $1`, sandboxAuditRole).Scan(&grants2); err != nil || grants2 != 2 {
		t.Fatalf("grants after re-up = %d (%v)", grants2, err)
	}
}
