//go:build integration

package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"
)

// installFixture records the selected migrations as applied, as an older release would have.
func installFixture(t *testing.T, r Runner, selected func(Migration) bool) {
	t.Helper()
	ctx := context.Background()
	if err := r.withLock(ctx, func(conn *sql.Conn, all []Migration, _ map[string]int) error {
		for _, m := range all {
			if !selected(m) {
				continue
			}
			body, err := fs.ReadFile(r.files(), m.sqlPath("up"))
			if err != nil {
				return err
			}
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, string(body)); err == nil {
				_, err = tx.ExecContext(ctx, "INSERT INTO public.platform_migration_ledger (module,version,checksum) VALUES ($1,$2,$3)", m.Module, m.Version, m.Checksum)
			}
			if err != nil {
				_ = tx.Rollback()
				return err
			}
			if err = tx.Commit(); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal("fixture could not be installed")
	}
}

func assertVersions(t *testing.T, r Runner, want string) {
	t.Helper()
	versions, err := r.Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(versions); got != want {
		t.Fatalf("versions = %s, want %s", got, want)
	}
}

func TestMigrateFromNMinusTwo(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db, source: moduleFixture(t, nil)}
	// N-2: shared 1-3 and governance 1 applied.
	installFixture(t, r, func(m Migration) bool {
		return (m.Module == "shared" && m.Version <= 3) || (m.Module == "governance" && m.Version == 1)
	})
	assertVersions(t, r, "[{shared 3} {governance 1}]")
	if err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}
	assertVersions(t, r, "[{shared 36} {governance 3}]")
	var revision bool
	if err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='entitlements' AND column_name='revision')").Scan(&revision); err != nil || !revision {
		t.Fatalf("N-2 revision missing: %v", err)
	}
	var label, legacy bool
	if err := db.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='fixture_governance_items' AND column_name='label'),
		EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='fixture_governance_items' AND column_name='legacy')`).Scan(&label, &legacy); err != nil || !label || legacy {
		t.Fatalf("N-2 module expand/contract not applied: label=%v legacy=%v err=%v", label, legacy, err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE platform_migration_ledger SET checksum='tampered' WHERE module='shared' AND version=3"); err != nil {
		t.Fatal(err)
	}
	if err := r.Up(ctx); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("checksum drift accepted: %v", err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE platform_migration_ledger SET dirty=true WHERE module='shared' AND version=3"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Version(ctx); err == nil {
		t.Fatal("dirty version accepted")
	}
}

func TestModuleMigrationsExecute(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	var log []string
	r := Runner{DB: db, source: moduleFixture(t, nil), Log: func(module string, version int, checksum string, _ time.Duration, result string) {
		log = append(log, fmt.Sprintf("%s/%d:%s", module, version, result))
	}}
	if err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}
	want := "[shared/1:applied shared/2:applied shared/3:applied shared/4:applied shared/5:applied shared/6:applied shared/7:applied shared/8:applied shared/9:applied shared/10:applied shared/11:applied shared/12:applied shared/13:applied shared/14:applied shared/15:applied shared/16:applied shared/17:applied shared/18:applied shared/19:applied shared/20:applied shared/21:applied shared/22:applied shared/23:applied shared/24:applied shared/25:applied shared/26:applied shared/27:applied shared/28:applied shared/29:applied shared/30:applied shared/31:applied shared/32:applied shared/33:applied shared/34:applied shared/35:applied shared/36:applied governance/1:applied governance/2:applied governance/3:applied]"
	if got := fmt.Sprint(log); got != want {
		t.Fatalf("execution order = %s, want %s", got, want)
	}
	assertVersions(t, r, "[{shared 36} {governance 3}]")
	var rows int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM platform_migration_ledger WHERE module = 'governance' AND length(checksum)=64 AND NOT dirty").Scan(&rows); err != nil || rows != 3 {
		t.Fatalf("module ledger rows = %d: %v", rows, err)
	}
	log = nil
	if err := r.Up(ctx); err != nil || len(log) != 0 {
		t.Fatalf("idempotent up re-applied %v: %v", log, err)
	}
	if err := r.Down(ctx, "local", true, true); err == nil {
		t.Fatal("down accepted with module migrations applied")
	}

	// A failing module migration rolls back with its ledger row and stops later migrations.
	failing := emptyDB(t)
	log = nil
	f := Runner{DB: failing, Log: r.Log, source: moduleFixture(t, map[string]string{"sql/modules/governance/0002_labels.up.sql": "ALTER TABLE missing_table ADD COLUMN label text;"})}
	if err := f.Up(ctx); err == nil || !strings.Contains(err.Error(), "governance/2") || strings.Contains(err.Error(), "missing_table") {
		t.Fatalf("failing module migration result = %v", err)
	}
	if got := fmt.Sprint(log[len(log)-2:]); got != "[governance/1:applied governance/2:failed]" {
		t.Fatalf("failure log = %s", got)
	}
	assertVersions(t, f, "[{shared 36} {governance 1}]")

	// Down safeguards cover modules: shared 1 with a module applied is refused.
	early := emptyDB(t)
	e := Runner{DB: early, source: moduleFixture(t, map[string]string{"manifests/governance.yaml": "module: governance\nmigrations:\n  - {version: 1, name: items, phase: expand}\n"})}
	installFixture(t, e, func(m Migration) bool {
		return (m.Module == "shared" && m.Version == 1) || (m.Module == "governance" && m.Version == 1)
	})
	if err := e.Down(ctx, "local", true, true); err == nil || !strings.Contains(err.Error(), "module") {
		t.Fatalf("down with applied module migration = %v", err)
	}
	assertVersions(t, e, "[{shared 1} {governance 1}]")
}

func TestModuleChecksumDriftRefused(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db, source: moduleFixture(t, nil)}
	if err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}
	// Source drift: an applied module migration's released SQL changed.
	drifted := Runner{DB: db, source: moduleFixture(t, map[string]string{"sql/modules/governance/0002_labels.up.sql": "ALTER TABLE fixture_governance_items ADD COLUMN label varchar;"})}
	if err := drifted.Up(ctx); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("module source drift accepted: %v", err)
	}
	for name, tc := range map[string]struct{ corrupt, restore string }{
		"ledger checksum": {"UPDATE platform_migration_ledger SET checksum='tampered' WHERE module='governance' AND version=2", "UPDATE platform_migration_ledger SET checksum=$1 WHERE module='governance' AND version=2"},
		"dirty":           {"UPDATE platform_migration_ledger SET dirty=true WHERE module='governance' AND version=1", "UPDATE platform_migration_ledger SET dirty=false WHERE module='governance' AND version=1 AND $1<>''"},
		"unknown version": {"INSERT INTO platform_migration_ledger (module,version,checksum) VALUES ('governance',4,'x')", "DELETE FROM platform_migration_ledger WHERE module='governance' AND version=4 AND $1<>''"},
		"unknown module":  {"INSERT INTO platform_migration_ledger (module,version,checksum) VALUES ('billing',1,'x')", "DELETE FROM platform_migration_ledger WHERE module='billing' AND $1<>''"},
		"version gap":     {"DELETE FROM platform_migration_ledger WHERE module='governance' AND version=1", "INSERT INTO platform_migration_ledger (module,version,checksum) VALUES ('governance',1,$1)"},
	} {
		var sum string
		if err := db.QueryRowContext(ctx, "SELECT checksum FROM platform_migration_ledger WHERE module='governance' AND version=2").Scan(&sum); err != nil {
			t.Fatal(err)
		}
		if name == "version gap" {
			if err := db.QueryRowContext(ctx, "SELECT checksum FROM platform_migration_ledger WHERE module='governance' AND version=1").Scan(&sum); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.ExecContext(ctx, tc.corrupt); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := r.Up(ctx); err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("%s accepted by up: %v", name, err)
		}
		if _, err := r.Versions(ctx); err == nil {
			t.Fatalf("%s accepted by version", name)
		}
		if _, err := db.ExecContext(ctx, tc.restore, sum); err != nil {
			t.Fatalf("%s restore: %v", name, err)
		}
		if _, err := r.Versions(ctx); err != nil {
			t.Fatalf("%s restore incomplete: %v", name, err)
		}
	}
}

func TestConcurrentMigrationLock(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", lockKey); err != nil {
		t.Fatal(err)
	}
	r := Runner{DB: db, LockTimeout: 150 * time.Millisecond}
	if err := r.Up(ctx); err != ErrLockTimeout {
		t.Fatalf("held lock result = %v, want timeout", err)
	}
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockKey); err != nil {
		t.Fatal(err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	if err := r.withLock(canceled, func(_ *sql.Conn, _ []Migration, _ map[string]int) error {
		cancel()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	probe, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	var free bool
	if err := probe.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", lockKey).Scan(&free); err != nil || !free {
		t.Fatalf("canceled context leaked migration lock: free=%v err=%v", free, err)
	}
	if _, err := probe.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", lockKey); err != nil {
		t.Fatal(err)
	}
}

func TestMissingOrEmptyLedgerRefusesExistingControlData(t *testing.T) {
	for _, state := range []string{"missing", "empty"} {
		t.Run(state, func(t *testing.T) {
			db := emptyDB(t)
			ctx := context.Background()
			r := Runner{DB: db}
			if err := r.Up(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, "INSERT INTO organizations(id,name,tenant_id) VALUES ('018f63ee-79b0-7000-8000-000000000001','keep-me','018f63ee-79b0-7000-8000-000000000001')"); err != nil {
				t.Fatal(err)
			}
			if state == "missing" {
				if _, err := db.ExecContext(ctx, "DROP TABLE platform_migration_ledger"); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := db.ExecContext(ctx, "DELETE FROM platform_migration_ledger"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.Version(ctx); err == nil {
				t.Fatal("version accepted incomplete ledger")
			}
			if err := r.Up(ctx); err == nil {
				t.Fatal("up accepted incomplete ledger")
			}
			var name string
			if err := db.QueryRowContext(ctx, "SELECT name FROM organizations WHERE id='018f63ee-79b0-7000-8000-000000000001'").Scan(&name); err != nil || name != "keep-me" {
				t.Fatalf("control data changed: %q %v", name, err)
			}
			if state == "missing" {
				var exists bool
				if err := db.QueryRowContext(ctx, "SELECT to_regclass('public.platform_migration_ledger') IS NOT NULL").Scan(&exists); err != nil || exists {
					t.Fatalf("ledger recreated: %v %v", exists, err)
				}
			}
		})
	}
	db := emptyDB(t)
	r := Runner{DB: db}
	version, err := r.Version(context.Background())
	if err != nil || version != 0 {
		t.Fatalf("fresh version=%d err=%v", version, err)
	}
	if err := r.Up(context.Background()); err != nil {
		t.Fatalf("fresh up: %v", err)
	}
}

// F4: the workforce originator lookup joins audit_events on (tenant_id, trace_id); shared
// 0011 indexes that pair so the lookup stays inside its 2s budget on large tenants.
func TestAuditEventsTenantTraceIndex(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db, LockTimeout: time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	var def string
	if err := db.QueryRowContext(ctx, "SELECT indexdef FROM pg_indexes WHERE tablename='audit_events' AND indexname='audit_events_tenant_trace'").Scan(&def); err != nil {
		t.Fatalf("audit_events_tenant_trace missing: %v", err)
	}
	if !strings.Contains(def, "(tenant_id, trace_id)") {
		t.Fatalf("index definition = %s", def)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "SET LOCAL enable_seqscan = off"); err != nil {
		t.Fatal(err)
	}
	// On an empty table the planner likes audit_events_tenant_time (0035) as much. Without it, for this transaction only,
	// the plan shows whether the lookup can use the pair.
	if _, err := tx.ExecContext(ctx, "DROP INDEX audit_events_tenant_time"); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(ctx, "EXPLAIN SELECT actor FROM audit_events WHERE tenant_id = '01999999-0000-7000-8000-000000000001' AND trace_id = '0123456789abcdef0123456789abcdef'")
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	rows.Close()
	// End the EXPLAIN transaction now: its lock on audit_events would block the DROP INDEX below.
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(plan, "\n"), "audit_events_tenant_trace") {
		t.Fatalf("lookup does not use the index:\n%s", strings.Join(plan, "\n"))
	}
	// The down file drops the index; the up file is re-runnable (IF NOT EXISTS).
	for _, step := range []struct{ file, wantCount string }{{"sql/0011_audit_trace_index.down.sql", "0"}, {"sql/0011_audit_trace_index.up.sql", "1"}, {"sql/0011_audit_trace_index.up.sql", "1"}} {
		body, err := migrationFiles.ReadFile(step.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", step.file, err)
		}
		var n string
		if err := db.QueryRowContext(ctx, "SELECT count(*)::text FROM pg_indexes WHERE tablename='audit_events' AND indexname='audit_events_tenant_trace'").Scan(&n); err != nil || n != step.wantCount {
			t.Fatalf("after %s: index count = %s (%v)", step.file, n, err)
		}
	}
}
