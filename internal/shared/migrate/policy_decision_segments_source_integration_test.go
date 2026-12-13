//go:build integration

package migrate

// shared migration 0028_policy_decision_segments_source: policy_decisions gains a nullable
// text segments_source, one of 'segments', 'instruction' and 'none' (decisionlog.ValidSegmentsSource), its check added
// NOT VALID; down drops the check and the column, up brings it back empty.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

const ar078Tenant = "0199aaac-0000-7000-8000-00000000078d"

var ar078Seq int

func ar078ID() string {
	ar078Seq++
	return fmt.Sprintf("0199aaac-0000-7000-8000-%012x", 0x780000+ar078Seq)
}

// ar078Insert writes one gateway decision as the application does (its agp.tool.invoke audit row, then the decision
// row) with segments_source (SQL NULL when nil) and returns the insert's SQLSTATE, "" when it was accepted.
func ar078Insert(t *testing.T, db *sql.DB, source *string) string {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), ar078Tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	written, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: at, Actor: "principal:" + strings.Repeat("c", 64),
		Action: "agp.tool.invoke", Resource: "agp.tool", Outcome: "allowed", RequestID: "ar078-" + ar078ID(), TraceID: strings.Repeat("1", 32),
		PolicyBundle: "demo-authz-v1@sha256:" + strings.Repeat("a", 64), Payload: json.RawMessage(`{"capability":"dataset.read","reason":"policy_allow"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var s any
	if source != nil {
		s = *source
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO policy_decisions (id, tenant_id, audit_event_id, occurred_at, outcome, stage, reason, reasons,
		capability, environment, dry_run, principal_type, policy_bundle, request_id, segments_source)
		VALUES ($1, nullif(current_setting('app.tenant_id', true), '')::uuid, $2, $3, 'allowed', 'policy', 'policy_allow',
		ARRAY['policy_allow'], 'dataset.read', 'staging', false, 'agent', 'demo-authz-v1', $4, $5)`,
		ar078ID(), written.ID, written.OccurredAt, written.RequestID, s)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) {
			return string(pqErr.Code)
		}
		t.Fatalf("insert: %v", err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return ""
}

func ar078Count(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func ar078Text(s string) *string { return &s }

// TestPolicyDecisionSegmentsSourceMigration (F7): the column is nullable text with no default; the three values and
// NULL are accepted, anything else (the empty string included) is a 23514; the CHECK and
// decisionlog.ValidSegmentsSource agree on every value tried. Up, down, up: the column comes back empty and every row
// is intact.
func TestPolicyDecisionSegmentsSourceMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	column := func() string {
		var dataType, nullable string
		var def sql.NullString
		err := db.QueryRow(`SELECT data_type, is_nullable, column_default FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'policy_decisions' AND column_name = 'segments_source'`).Scan(&dataType, &nullable, &def)
		if errors.Is(err, sql.ErrNoRows) {
			return "absent"
		}
		if err != nil {
			t.Fatal(err)
		}
		if def.Valid {
			t.Fatalf("segments_source has a default: %s", def.String)
		}
		return dataType + " " + nullable
	}
	const want = "text YES"
	if got := column(); got != want {
		t.Fatalf("column %q, want %q", got, want)
	}
	constraint := `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname = 'policy_decisions_segments_source'`
	if n := ar078Count(t, db, constraint); n != 1 {
		t.Fatalf("constraint count = %d", n)
	}
	if code := ar078Insert(t, db, nil); code != "" {
		t.Fatalf("NULL refused: %s", code)
	}
	inserted := 1
	for _, value := range []string{decisionlog.SegmentsSourceSegments, decisionlog.SegmentsSourceInstruction, decisionlog.SegmentsSourceNone,
		"", "sdk-auto", "caller", "Segments", "segments ", " none", "instructions", "blob"} {
		accepted := decisionlog.ValidSegmentsSource(value)
		code := ar078Insert(t, db, ar078Text(value))
		if code != "" && code != "23514" {
			t.Fatalf("%q: SQLSTATE %q", value, code)
		}
		if accepted != (code == "") {
			t.Errorf("%q: ValidSegmentsSource %v, the CHECK accepted %v", value, accepted, code == "")
		}
		if code == "" {
			inserted++
		}
	}

	// Down drops the check and the column; the decision rows stay. Up brings the column back, empty, and the check.
	rowsBefore := ar078Count(t, db, `SELECT count(*) FROM policy_decisions`)
	if rowsBefore != inserted || rowsBefore != 4 {
		t.Fatalf("rows = %d, want %d and 4", rowsBefore, inserted)
	}
	down, err := EmbeddedSQL("0028_policy_decision_segments_source.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if got := column(); got != "absent" {
		t.Fatalf("column after down: %q", got)
	}
	if n := ar078Count(t, db, constraint); n != 0 {
		t.Fatal("the check remains after down")
	}
	if n := ar078Count(t, db, `SELECT count(*) FROM policy_decisions`); n != rowsBefore {
		t.Fatalf("rows after down = %d, want %d", n, rowsBefore)
	}
	up, err := EmbeddedSQL("0028_policy_decision_segments_source.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(up)); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got := column(); got != want {
		t.Fatalf("column after up again %q", got)
	}
	if n := ar078Count(t, db, `SELECT count(*) FROM policy_decisions WHERE segments_source IS NOT NULL`); n != 0 {
		t.Fatalf("%d rows carry a segments source after up again", n)
	}
	if n := ar078Count(t, db, `SELECT count(*) FROM policy_decisions`); n != rowsBefore {
		t.Fatalf("rows after up again = %d, want %d", n, rowsBefore)
	}
	if code := ar078Insert(t, db, ar078Text("sdk-auto")); code != "23514" {
		t.Fatalf("after up again an unknown source: %q, want 23514", code)
	}
	if code := ar078Insert(t, db, ar078Text(decisionlog.SegmentsSourceNone)); code != "" {
		t.Fatalf("after up again none: %q", code)
	}
}
