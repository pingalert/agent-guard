//go:build integration

package migrate

// shared migration 0024_audit_archive_role: the archive jobs'
// NOLOGIN role holds exactly the spec's grants and two restrictive insert policies; a member bound to
// one tenant sees, writes and deletes nothing of another; the down removes the policies and the role.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	ar069Role    = "audit_archive_app"
	ar069Member  = "ar069_archive_member"
	ar069TenantA = "0199aaab-0000-7000-8000-00000000000a"
	ar069TenantB = "0199aaab-0000-7000-8000-00000000000b"
	ar069Agent   = "0199aaab-0000-7000-8000-0000000000a9"
)

var ar069Seq int

// ar069ID is a fresh UUIDv7-shaped id.
func ar069ID() string {
	ar069Seq++
	return fmt.Sprintf("0199aaab-0000-7000-8000-%012x", 0x100000+ar069Seq)
}

// ar069Tx runs fn in a transaction whose current role is role, bound to tenant (none when tenant is
// empty), and commits when fn succeeds.
func ar069Tx(t *testing.T, db *sql.DB, role, tenant string, fn func(ctx context.Context, tx *sql.Tx) error) error {
	t.Helper()
	ctx := context.Background()
	if tenant != "" {
		var err error
		if ctx, err = tenancy.WithTenant(ctx, tenant); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET LOCAL ROLE ` + role); err != nil {
		t.Fatal(err)
	}
	if tenant != "" {
		if err := tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ar069Audit appends one audit row through the P0 writer.
func ar069Audit(ctx context.Context, tx *sql.Tx, action, resource string, at time.Time) (audit.Event, error) {
	return (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: at, Actor: "principal:" + strings.Repeat("a", 64),
		Action: action, Resource: resource, Outcome: "verified", RequestID: "ar069-role-test", TraceID: strings.Repeat("1", 32),
		PolicyBundle: "rbac.matrix.v2:test", Payload: json.RawMessage(`{"outcome":"verified"}`)})
}

// ar069Event is a valid CloudEvent of tenant, type and idempotency key.
func ar069Event(t *testing.T, tenant, eventType, key string) *platformv1.PlatformCloudEventV1 {
	t.Helper()
	data, err := structpb.NewStruct(map[string]any{"outcome": "verified"})
	if err != nil {
		t.Fatal(err)
	}
	return &platformv1.PlatformCloudEventV1{Specversion: "1.0", Id: ar069ID(), Source: "urn:pingalert:agentguard:audit:archive", Type: eventType,
		Subject: "audit_archive", Time: time.Now().UTC().Format(time.RFC3339Nano), Datacontenttype: "application/json",
		Dataschema: "https://schemas.agentguard.pingalert.io/v1/audit-archive-event.json", Tenantid: tenant, Idempotencykey: key,
		Traceparent: "00-" + strings.Repeat("2", 32) + "-" + strings.Repeat("3", 16) + "-01", Data: data}
}

// ar069Code is the SQLSTATE of err: a *pq.Error, or the outbox writer's "(SQLSTATE x)" text.
func ar069Code(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return string(pqErr.Code)
	}
	if err != nil {
		if i := strings.Index(err.Error(), "SQLSTATE "); i >= 0 && len(err.Error()) >= i+14 {
			return err.Error()[i+9 : i+14]
		}
	}
	return ""
}

func ar069Strings(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.Query(query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, ",")
}

func ar069Count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// TestAuditArchiveRoleLeastPrivilege: audit_archive_app is NOLOGIN with no elevated attribute and no
// membership; its privileges are exactly the spec table (six table grants, four column grants, one
// routine) and its policies exactly the two restrictive insert policies; a member bound to tenant A
// appends the jobs' own audit rows and events, lists every tenant id, and is refused any other action,
// event type, key, column or update; it sees, writes and deletes nothing of tenant B, and nothing with
// no tenant bound; the down drops both policies and the role, and up recreates them.
func TestAuditArchiveRoleLeastPrivilege(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	var exists, ledger bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1),
        EXISTS (SELECT 1 FROM public.platform_migration_ledger WHERE module = 'shared' AND version = 24)`, ar069Role).Scan(&exists, &ledger); err != nil {
		t.Fatal(err)
	}
	if !exists || !ledger {
		t.Fatalf("shared 0024 not applied by the runner: role %v, ledger %v", exists, ledger)
	}

	// Attributes and memberships.
	var login, super, bypass, createDB, createRole, replication bool
	if err := db.QueryRow(`SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication FROM pg_catalog.pg_roles WHERE rolname = $1`,
		ar069Role).Scan(&login, &super, &bypass, &createDB, &createRole, &replication); err != nil {
		t.Fatal(err)
	}
	if login || super || bypass || createDB || createRole || replication {
		t.Fatalf("role attributes login=%v super=%v bypassrls=%v createdb=%v createrole=%v replication=%v", login, super, bypass, createDB, createRole, replication)
	}
	if n := ar069Count(t, db, `SELECT count(*) FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.member WHERE r.rolname = $1`, ar069Role); n != 0 {
		t.Fatalf("%s is a member of %d roles", ar069Role, n)
	}

	// The privilege matrix.
	for _, c := range []struct {
		query string
		want  bool
	}{
		{`SELECT has_schema_privilege($1, 'public', 'USAGE')`, true},
		{`SELECT has_schema_privilege($1, 'kill', 'USAGE')`, true},
		{`SELECT has_function_privilege($1, 'kill.tenant_ids()', 'EXECUTE')`, true},
		{`SELECT has_table_privilege($1, 'audit_events', 'SELECT')`, true},
		{`SELECT has_table_privilege($1, 'audit_events', 'INSERT')`, true},
		{`SELECT has_table_privilege($1, 'audit_archive_segments', 'SELECT')`, true},
		{`SELECT has_table_privilege($1, 'audit_archive_segments', 'INSERT')`, true},
		{`SELECT has_table_privilege($1, 'agent_trail_events', 'DELETE')`, true},
		{`SELECT has_column_privilege($1, 'agent_trail_events', 'tenant_id', 'SELECT')`, true},
		{`SELECT has_column_privilege($1, 'agent_trail_events', 'occurred_at', 'SELECT')`, true},
		{`SELECT has_column_privilege($1, 'tenants', 'id', 'SELECT')`, true},
		{`SELECT has_column_privilege($1, 'tenants', 'legal_hold', 'SELECT')`, true},
		{`SELECT has_table_privilege($1, 'outbox_events', 'INSERT')`, true},
		{`SELECT has_table_privilege($1, 'audit_events', 'UPDATE')`, false},
		{`SELECT has_table_privilege($1, 'audit_events', 'DELETE')`, false},
		{`SELECT has_table_privilege($1, 'audit_events', 'TRUNCATE')`, false},
		{`SELECT has_table_privilege($1, 'audit_archive_segments', 'UPDATE')`, false},
		{`SELECT has_table_privilege($1, 'audit_archive_segments', 'DELETE')`, false},
		{`SELECT has_table_privilege($1, 'audit_archive_segments', 'TRUNCATE')`, false},
		{`SELECT has_column_privilege($1, 'agent_trail_events', 'agent_id', 'SELECT')`, false},
		{`SELECT has_table_privilege($1, 'agent_trail_events', 'INSERT')`, false},
		{`SELECT has_table_privilege($1, 'agent_trail_events', 'UPDATE')`, false},
		{`SELECT has_column_privilege($1, 'tenants', 'tenant_id', 'SELECT')`, false},
		{`SELECT has_column_privilege($1, 'tenants', 'slug', 'SELECT')`, false},
		{`SELECT has_column_privilege($1, 'tenants', 'state', 'SELECT')`, false},
		{`SELECT has_column_privilege($1, 'tenants', 'legal_hold_reason', 'SELECT')`, false},
		{`SELECT has_table_privilege($1, 'tenants', 'UPDATE')`, false},
		{`SELECT has_table_privilege($1, 'tenants', 'INSERT')`, false},
		{`SELECT has_table_privilege($1, 'outbox_events', 'SELECT')`, false},
		{`SELECT has_table_privilege($1, 'outbox_events', 'UPDATE')`, false},
		{`SELECT has_table_privilege($1, 'outbox_events', 'DELETE')`, false},
		{`SELECT has_schema_privilege($1, 'audit_crypto', 'USAGE')`, false},
		{`SELECT has_schema_privilege($1, 'audit_archive', 'USAGE')`, false},
	} {
		var got bool
		if err := db.QueryRow(c.query, ar069Role).Scan(&got); err != nil {
			t.Fatalf("%s: %v", c.query, err)
		}
		if got != c.want {
			t.Errorf("%s = %v, want %v", c.query, got, c.want)
		}
	}
	for _, table := range []string{"kill_records", "organizations", "audit_trail_exports", "policy_decisions", "entitlements"} {
		var anyTable, anyColumn bool
		if err := db.QueryRow(`SELECT has_table_privilege($1, $2, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),
            has_any_column_privilege($1, $2, 'SELECT,INSERT,UPDATE,REFERENCES')`, ar069Role, table).Scan(&anyTable, &anyColumn); err != nil {
			t.Fatal(err)
		}
		if anyTable || anyColumn {
			t.Errorf("%s holds a privilege on %s (table %v, column %v)", ar069Role, table, anyTable, anyColumn)
		}
	}
	if got := ar069Strings(t, db, `SELECT table_schema || '.' || table_name || ':' || privilege_type FROM information_schema.role_table_grants
        WHERE grantee = $1 ORDER BY 1`, ar069Role); got != "public.agent_trail_events:DELETE,public.audit_archive_segments:INSERT,"+
		"public.audit_archive_segments:SELECT,public.audit_events:INSERT,public.audit_events:SELECT,public.outbox_events:INSERT" {
		t.Fatalf("table grants = %s", got)
	}
	if got := ar069Strings(t, db, `SELECT DISTINCT c.relname || '.' || a.attname FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c ON c.oid = a.attrelid CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) x
        WHERE a.attacl IS NOT NULL AND x.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1) ORDER BY 1`, ar069Role); got !=
		"agent_trail_events.occurred_at,agent_trail_events.tenant_id,tenants.id,tenants.legal_hold" {
		t.Fatalf("column grants = %s", got)
	}
	if got := ar069Strings(t, db, `SELECT DISTINCT routine_schema || '.' || routine_name FROM information_schema.role_routine_grants
        WHERE grantee = $1 ORDER BY 1`, ar069Role); got != "kill.tenant_ids" {
		t.Fatalf("routine grants = %s", got)
	}
	wantPolicies := "audit_events:audit_events_archive_app_insert:RESTRICTIVE:INSERT,outbox_events:outbox_events_archive_app_insert:RESTRICTIVE:INSERT"
	policies := func() string {
		return ar069Strings(t, db, `SELECT tablename || ':' || policyname || ':' || permissive || ':' || cmd FROM pg_catalog.pg_policies
            WHERE $1::name = ANY (roles) ORDER BY 1`, ar069Role)
	}
	if got := policies(); got != wantPolicies {
		t.Fatalf("policies = %s", got)
	}

	wantChecks := map[string]string{
		"audit_events_archive_app_insert":  "((action = ANY (ARRAY['platform.audit.archive_export'::text, 'platform.audit.retention_sweep'::text, 'platform.audit.archive_verify'::text])) AND (resource = ANY (ARRAY['audit_archive'::text, 'agent_trail'::text])))",
		"outbox_events_archive_app_insert": "((event_type = ANY (ARRAY['platform.audit.archive-export'::text, 'platform.audit.archive-verify'::text])) AND (idempotency_key ~ '^(archive|verify):'::text))",
	}
	for name, want := range wantChecks {
		var roles, check string
		if err := db.QueryRow(`SELECT roles::text, with_check FROM pg_catalog.pg_policies WHERE policyname = $1`, name).Scan(&roles, &check); err != nil {
			t.Fatalf("policy %s: %v", name, err)
		}
		if roles != "{"+ar069Role+"}" || check != want {
			t.Errorf("policy %s: roles = %s, with_check = %s; want {%s} and %s", name, roles, check, ar069Role, want)
		}
	}

	// Tenants A and B: chains through tenancy_app; B also holds a segment row and a 40-day-old trail link.
	for i, tenant := range []string{ar069TenantA, ar069TenantB} {
		org := fmt.Sprintf("0199aaab-0000-7000-8000-0000000000f%d", i)
		if _, err := db.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'org', $2)`, org, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1)`, tenant, org, fmt.Sprintf("ar069-%d", i)); err != nil {
			t.Fatal(err)
		}
		if err := ar069Tx(t, db, "tenancy_app", tenant, func(ctx context.Context, tx *sql.Tx) error {
			for j := 0; j < 2; j++ {
				if _, err := ar069Audit(ctx, tx, "dataset.sync", "dataset", time.Now().UTC()); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed chain of %s: %v", tenant, err)
		}
	}
	if err := ar069Tx(t, db, "tenancy_app", ar069TenantB, func(ctx context.Context, tx *sql.Tx) error {
		e, err := ar069Audit(ctx, tx, "agent.run.start", "agent_run", time.Now().UTC().Add(-40*24*time.Hour))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO agent_trail_events (tenant_id, agent_id, audit_event_id, occurred_at) VALUES ($1, $2, $3, $4)`,
			ar069TenantB, ar069Agent, e.ID, e.OccurredAt); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO audit_archive_segments (tenant_id, segment_index, object_key, first_sequence, last_sequence, first_occurred_at,
            last_occurred_at, event_count, previous_hash, last_event_hash, segment_sha256, retention_class, retain_until, created_at)
            VALUES ($1, 0, $2, 1, 1, now(), now(), 1, repeat('0', 64), repeat('a', 64), repeat('b', 64), 'audit_events', now() + interval '400 days', now())`,
			ar069TenantB, "tenants/"+ar069TenantB+"/audit-archive/2026/11/000000000000-00000000000000000001.json")
		return err
	}); err != nil {
		t.Fatalf("seed B's segment and trail link: %v", err)
	}
	for _, q := range []string{
		`SELECT count(*) FROM audit_events WHERE tenant_id = $1`,
		`SELECT count(*) FROM audit_archive_segments WHERE tenant_id = $1`,
		`SELECT count(*) FROM agent_trail_events WHERE tenant_id = $1`,
		`SELECT count(*) FROM tenants WHERE id = $1`,
	} {
		if ar069Count(t, db, q, ar069TenantB) == 0 {
			t.Fatalf("seed: %s is 0 for B", q)
		}
	}

	if _, err := db.Exec(`CREATE ROLE ` + ar069Member + ` NOLOGIN IN ROLE ` + ar069Role); err != nil {
		t.Fatal(err)
	}
	asMember := func(tenant string, fn func(ctx context.Context, tx *sql.Tx) error) error {
		t.Helper()
		return ar069Tx(t, db, ar069Member, tenant, fn)
	}

	// Allowed: the jobs' own audit row and event, and the tenant id list.
	if err := asMember(ar069TenantA, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := ar069Audit(ctx, tx, "platform.audit.archive_verify", "audit_archive", time.Now().UTC()); err != nil {
			return fmt.Errorf("audit row: %w", err)
		}
		if err := (events.OutboxWriter{}).AddTx(ctx, tx, ar069Event(t, ar069TenantA, "platform.audit.archive-verify", "verify:"+ar069ID())); err != nil {
			return fmt.Errorf("outbox event: %w", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("archive_verify row and event as a member: %v", err)
	}
	var ids []string
	if err := asMember(ar069TenantA, func(ctx context.Context, tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id::text FROM kill.tenant_ids() AS id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("kill.tenant_ids() as a member: %v", err)
	}
	if !slices.Equal(ids, []string{ar069TenantA, ar069TenantB}) {
		t.Fatalf("kill.tenant_ids() = %v", ids)
	}

	// Refused with 42501: another action, resource, event type or key; another column or table; an update.
	refused := []struct {
		name string
		fn   func(ctx context.Context, tx *sql.Tx) error
	}{
		{"audit action platform.tenant.updated", func(ctx context.Context, tx *sql.Tx) error {
			_, err := ar069Audit(ctx, tx, "platform.tenant.updated", "audit_archive", time.Now().UTC())
			return err
		}},
		{"audit resource tenant", func(ctx context.Context, tx *sql.Tx) error {
			_, err := ar069Audit(ctx, tx, "platform.audit.archive_verify", "tenant", time.Now().UTC())
			return err
		}},
		{"outbox type platform.hitl.approved", func(ctx context.Context, tx *sql.Tx) error {
			if _, err := ar069Audit(ctx, tx, "platform.audit.archive_verify", "audit_archive", time.Now().UTC()); err != nil {
				return fmt.Errorf("the allowed audit row was refused: %w", err)
			}
			return (events.OutboxWriter{}).AddTx(ctx, tx, ar069Event(t, ar069TenantA, "platform.hitl.approved", "verify:"+ar069ID()))
		}},
		{"outbox key hitl:", func(ctx context.Context, tx *sql.Tx) error {
			if _, err := ar069Audit(ctx, tx, "platform.audit.archive_verify", "audit_archive", time.Now().UTC()); err != nil {
				return fmt.Errorf("the allowed audit row was refused: %w", err)
			}
			return (events.OutboxWriter{}).AddTx(ctx, tx, ar069Event(t, ar069TenantA, "platform.audit.archive-verify", "hitl:"+ar069ID()))
		}},
		{"outbox key hitl:verify:", func(ctx context.Context, tx *sql.Tx) error {
			if _, err := ar069Audit(ctx, tx, "platform.audit.archive_verify", "audit_archive", time.Now().UTC()); err != nil {
				return fmt.Errorf("the allowed audit row was refused: %w", err)
			}
			return (events.OutboxWriter{}).AddTx(ctx, tx, ar069Event(t, ar069TenantA, "platform.audit.archive-verify", "hitl:verify:"+ar069ID()))
		}},
		{"SELECT slug FROM tenants", func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `SELECT slug FROM tenants`)
			return err
		}},
		{"SELECT payload FROM outbox_events", func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `SELECT payload FROM outbox_events`)
			return err
		}},
		{"UPDATE audit_events", func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE audit_events SET outcome = 'x'`)
			return err
		}},
	}
	for _, c := range refused {
		if err := asMember(ar069TenantA, c.fn); ar069Code(err) != "42501" {
			t.Errorf("%s: want SQLSTATE 42501, got %v", c.name, err)
		}
	}

	// Cross-tenant, bound to A: B's rows are invisible, and writes carrying B's id are refused.
	for _, q := range []string{
		`SELECT count(*) FROM audit_events WHERE tenant_id = $1`,
		`SELECT count(*) FROM audit_archive_segments WHERE tenant_id = $1`,
		`SELECT count(*) FROM agent_trail_events WHERE tenant_id = $1`,
		`SELECT count(*) FROM tenants WHERE id = $1`,
	} {
		var n int
		if err := asMember(ar069TenantA, func(ctx context.Context, tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, q, ar069TenantB).Scan(&n)
		}); err != nil || n != 0 {
			t.Errorf("bound to A, %s for B = %d (%v), want 0", q, n, err)
		}
	}
	crossTenant := []struct {
		name, code string
		fn         func(ctx context.Context, tx *sql.Tx) error
	}{
		{"audit_events insert of B", "23514", func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO audit_events (id, tenant_id, occurred_at, actor, action, resource, outcome, request_id, trace_id,
                policy_bundle, payload_redacted, previous_hash, event_hash) VALUES ($1, $2, now(), 'principal:x', 'platform.audit.archive_verify',
                'audit_archive', 'verified', 'r', 't', 'p', '{}', repeat('0', 64), repeat('1', 64))`, ar069ID(), ar069TenantB)
			return err
		}},
		{"audit_archive_segments insert of B", "42501", func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO audit_archive_segments (tenant_id, segment_index, object_key, first_sequence, last_sequence,
                first_occurred_at, last_occurred_at, event_count, previous_hash, last_event_hash, segment_sha256, retention_class, retain_until, created_at)
                VALUES ($1, 1, $2, 9, 9, now(), now(), 1, repeat('a', 64), repeat('c', 64), repeat('d', 64), 'audit_events', now() + interval '400 days', now())`,
				ar069TenantB, "tenants/"+ar069TenantB+"/audit-archive/2026/11/000000000001-00000000000000000009.json")
			return err
		}},
		{"outbox_events insert of B", "23514", func(ctx context.Context, tx *sql.Tx) error {
			id := ar069ID()
			payload, _ := json.Marshal(map[string]any{"id": id, "tenantid": ar069TenantB, "idempotencykey": "verify:" + id,
				"type": "platform.audit.archive-verify", "subject": "audit_archive", "specversion": "1.0", "datacontenttype": "application/json",
				"source": "urn:pingalert:agentguard:audit:archive", "time": time.Now().UTC().Format(time.RFC3339Nano),
				"dataschema":  "https://schemas.agentguard.pingalert.io/v1/audit-archive-event.json",
				"traceparent": "00-" + strings.Repeat("2", 32) + "-" + strings.Repeat("3", 16) + "-01", "data": map[string]string{"outcome": "verified"}})
			_, err := tx.ExecContext(ctx, `INSERT INTO outbox_events (id, tenant_id, event_type, aggregate_type, aggregate_id, payload, idempotency_key)
                VALUES ($1, $2, 'platform.audit.archive-verify', 'platform.audit.archive-verify', 'audit_archive', $3, $4)`, id, ar069TenantB, payload, "verify:"+id)
			return err
		}},
	}
	for _, c := range crossTenant {
		if err := asMember(ar069TenantA, c.fn); ar069Code(err) != c.code {
			t.Errorf("bound to A, %s: want SQLSTATE %s, got %v", c.name, c.code, err)
		}
	}
	var deleted int64
	if err := asMember(ar069TenantA, func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM agent_trail_events WHERE tenant_id = $1`, ar069TenantB)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	}); err != nil || deleted != 0 {
		t.Errorf("bound to A, DELETE of B's trail links = %d (%v), want 0", deleted, err)
	}
	if n := ar069Count(t, db, `SELECT count(*) FROM agent_trail_events WHERE tenant_id = $1`, ar069TenantB); n != 1 {
		t.Errorf("B's trail links after the cross-tenant delete = %d, want 1", n)
	}
	for _, table := range []string{"audit_events", "audit_archive_segments", "agent_trail_events", "tenants"} {
		var n int
		if err := asMember("", func(ctx context.Context, tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&n)
		}); err != nil || n != 0 {
			t.Errorf("no tenant bound, %s rows = %d (%v), want 0", table, n, err)
		}
	}

	// Down removes both policies and the role (after the test's member role is dropped); up recreates them.
	if _, err := db.Exec(`DROP ROLE ` + ar069Member); err != nil {
		t.Fatal(err)
	}
	down, err := EmbeddedSQL("0024_audit_archive_role.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if n := ar069Count(t, db, `SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = $1`, ar069Role); n != 0 {
		t.Fatal("role remains after down")
	}
	if n := ar069Count(t, db, `SELECT count(*) FROM pg_catalog.pg_policies WHERE policyname IN ('audit_events_archive_app_insert', 'outbox_events_archive_app_insert')`); n != 0 {
		t.Fatalf("%d policies remain after down", n)
	}
	up, err := EmbeddedSQL("0024_audit_archive_role.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(up)); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got := policies(); got != wantPolicies {
		t.Fatalf("policies after re-up = %s", got)
	}
	if n := ar069Count(t, db, `SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = $1`, ar069Role); n != 6 {
		t.Fatalf("table grants after re-up = %d", n)
	}
}
