//go:build integration

package migrate

// governance 0048: a database at governance 47 refuses a sentinel subscription; after 48
// it admits sentinel and secops (and nothing else new) and keeps every existing row; the down script, run as
// raw SQL, restores the old CHECK on a database without sink rows and fails while one exists.

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/lib/pq"
)

const (
	sinkTenantA = "01970000-0000-7000-8000-0000000048a1"
	sinkTenantB = "01970000-0000-7000-8000-0000000048b1"
)

// sinkInsert inserts one audit-stream subscription of tenant with format.
func sinkInsert(ctx context.Context, db execer, tenant, format string) error {
	return esInsert(ctx, db, esRow{tenant: tenant, format: format, types: "{platform.audit.recorded}", endpoint: "https://ingest.example.com"})
}

func checkViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23514"
}

// TestEventSubscriptionSinkFormatsMigration: governance 47 to 48; the CHECK's values; down and up as raw SQL.
func TestEventSubscriptionSinkFormatsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	r := Runner{DB: db}
	installFixture(t, r, func(m Migration) bool {
		return m.Module == "shared" || (m.Module == "governance" && m.Version <= 47)
	})
	if ledgerHas(ctx, t, db, "governance", 48) || !ledgerHas(ctx, t, db, "governance", 47) {
		t.Fatal("fixture is not at governance 47")
	}
	if err := sinkInsert(ctx, db, sinkTenantA, "ocsf"); err != nil {
		t.Fatalf("an ocsf row at 47: %v", err)
	}
	if err := sinkInsert(ctx, db, sinkTenantA, "sentinel"); !checkViolation(err) {
		t.Fatalf("a sentinel row at 47: %v, want a check violation", err)
	}
	if err := r.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if !ledgerHas(ctx, t, db, "governance", 48) {
		t.Fatal("ledger lacks governance 48")
	}
	var kept int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM event_subscriptions WHERE tenant_id = $1 AND format = 'ocsf'`, sinkTenantA).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("the ocsf row after the upgrade: %d %v", kept, err)
	}

	// The down script and the up script again, as raw SQL in one transaction, before any sink row exists.
	raw := func(tx *sql.Tx, file string) error {
		body, err := migrationFiles.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, string(body))
		return err
	}
	const (
		down = "sql/modules/governance/0048_event_subscription_sink_formats.down.sql"
		up   = "sql/modules/governance/0048_event_subscription_sink_formats.up.sql"
	)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := raw(tx, down); err != nil {
		t.Fatalf("down without sink rows: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT s`); err != nil {
		t.Fatal(err)
	}
	if err := sinkInsert(ctx, tx, sinkTenantB, "sentinel"); !checkViolation(err) {
		t.Fatalf("a sentinel row after the down: %v, want a check violation", err)
	}
	if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT s`); err != nil {
		t.Fatal(err)
	}
	if err := raw(tx, up); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	for _, format := range []string{"sentinel", "secops", "cloudevents", "ocsf"} {
		if err := sinkInsert(ctx, db, sinkTenantB, format); err != nil {
			t.Fatalf("a %s row at 48: %v", format, err)
		}
	}
	for _, format := range []string{"splunk", "SENTINEL", "sentinel_dcr"} {
		if err := sinkInsert(ctx, db, sinkTenantB, format); !checkViolation(err) {
			t.Fatalf("format %q: %v, want a check violation", format, err)
		}
	}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := raw(tx, down); !checkViolation(err) {
		t.Fatalf("down with sink rows: %v, want a check violation", err)
	}
}
