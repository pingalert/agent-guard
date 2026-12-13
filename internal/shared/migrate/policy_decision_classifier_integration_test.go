//go:build integration

package migrate

// shared migration 0027_policy_decision_classifier: policy_decisions gains a nullable text
// classifier ('<id>@<version>', guardrail.ParseIdentity's grammar) and a nullable smallint classifier_score (0 to
// 100, only with a classifier), both checks added NOT VALID; down drops the checks and the columns, up brings them
// back empty.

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
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

const ar022Tenant = "0199aaac-0000-7000-8000-00000000022b"

var ar022Seq int

func ar022ID() string {
	ar022Seq++
	return fmt.Sprintf("0199aaac-0000-7000-8000-%012x", 0x220000+ar022Seq)
}

// ar022Insert writes one gateway decision as the application does (its agp.tool.invoke audit row, then the decision
// row) with classifier and score (SQL NULL when nil) and returns the insert's SQLSTATE, "" when it was accepted.
func ar022Insert(t *testing.T, db *sql.DB, classifier *string, score *int) string {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), ar022Tenant)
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
		Action: "agp.tool.invoke", Resource: "agp.tool", Outcome: "denied", RequestID: "ar022-" + ar022ID(), TraceID: strings.Repeat("1", 32),
		PolicyBundle: "demo-authz-v1@sha256:" + strings.Repeat("a", 64), Payload: json.RawMessage(`{"capability":"dataset.read","reason":"recorded"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var c, s any
	if classifier != nil {
		c = *classifier
	}
	if score != nil {
		s = *score
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO policy_decisions (id, tenant_id, audit_event_id, occurred_at, outcome, stage, reason, reasons,
		capability, environment, dry_run, principal_type, policy_bundle, request_id, classifier, classifier_score)
		VALUES ($1, nullif(current_setting('app.tenant_id', true), '')::uuid, $2, $3, 'denied', 'guardrail', 'guardrail_unavailable',
		ARRAY['guardrail_unavailable'], 'dataset.read', 'staging', false, 'agent', 'demo-authz-v1', $4, $5, $6)`,
		ar022ID(), written.ID, written.OccurredAt, written.RequestID, c, s)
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

func ar022Count(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func ar022Text(s string) *string { return &s }
func ar022Int(n int) *int        { return &n }

// TestPolicyDecisionClassifierMigration (F18): both columns are nullable with no default; a raw insert with a
// classifier outside the grammar, a score outside 0..100 or a score without a classifier is a 23514; a valid pair and
// a classifier alone are accepted; the CHECK and guardrail.ParseIdentity agree on every F1 identity string. Up, down,
// up: the columns come back empty and every row is intact.
func TestPolicyDecisionClassifierMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	column := func(name string) (string, string, bool) {
		var dataType, nullable string
		var def sql.NullString
		err := db.QueryRow(`SELECT data_type, is_nullable, column_default FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'policy_decisions' AND column_name = $1`, name).Scan(&dataType, &nullable, &def)
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", false
		}
		if err != nil {
			t.Fatal(err)
		}
		if def.Valid {
			t.Fatalf("%s has a default: %s", name, def.String)
		}
		return dataType, nullable, true
	}
	columns := func() string {
		c, cn, cok := column("classifier")
		s, sn, sok := column("classifier_score")
		return fmt.Sprintf("%s %s %v / %s %s %v", c, cn, cok, s, sn, sok)
	}
	const want = "text YES true / smallint YES true"
	if got := columns(); got != want {
		t.Fatalf("columns %q, want %q", got, want)
	}
	constraints := `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname IN ('policy_decisions_classifier', 'policy_decisions_classifier_score')`
	if n := ar022Count(t, db, constraints); n != 2 {
		t.Fatalf("constraint count = %d", n)
	}
	for name, tc := range map[string]struct {
		classifier *string
		score      *int
	}{
		"a valid pair":       {ar022Text("modelgw:mock-echo@injection-classify.v1"), ar022Int(37)},
		"score 0":            {ar022Text("modelgw:m@v1"), ar022Int(0)},
		"score 100":          {ar022Text("modelgw:m@v1"), ar022Int(100)},
		"a classifier alone": {ar022Text("modelgw:mock-echo@injection-classify.v1"), nil},
		"neither":            {nil, nil},
	} {
		if code := ar022Insert(t, db, tc.classifier, tc.score); code != "" {
			t.Fatalf("%s refused: %s", name, code)
		}
	}
	for name, tc := range map[string]struct {
		classifier *string
		score      *int
	}{
		"a classifier without @":         {ar022Text("modelgw:mock-echo"), nil},
		"an uppercase classifier":        {ar022Text("Modelgw:mock-echo@injection-classify.v1"), nil},
		"a 97-character id":              {ar022Text("a" + strings.Repeat("b", 96) + "@v1"), nil},
		"score 101":                      {ar022Text("modelgw:m@v1"), ar022Int(101)},
		"score -1":                       {ar022Text("modelgw:m@v1"), ar022Int(-1)},
		"a score with a NULL classifier": {nil, ar022Int(40)},
	} {
		if code := ar022Insert(t, db, tc.classifier, tc.score); code != "23514" {
			t.Errorf("%s: SQLSTATE %q, want 23514", name, code)
		}
	}
	// The F1 identity strings of TestIdentityGrammar (internal/shared/guardrail), copied literally: the CHECK and
	// ParseIdentity agree on each.
	identityAccepted := []string{
		"modelgw:mock-echo@injection-classify.v1",
		"a" + strings.Repeat("b", 95) + "@" + strings.Repeat("v", 64),
	}
	identityRefused := []string{
		"Modelgw:mock-echo@injection-classify.v1",
		"modelgw:mock-echo",
		"modelgw:mock@echo@injection-classify.v1",
		"@injection-classify.v1",
		"modelgw:mock-echo@",
		"a" + strings.Repeat("b", 96) + "@v1",
		"modelgw:m@" + strings.Repeat("v", 65),
		"1modelgw:mock-echo@injection-classify.v1",
		"modelgw:mock echo@injection-classify.v1",
	}
	inserted := 5
	for _, list := range [][]string{identityAccepted, identityRefused} {
		for _, s := range list {
			_, parsed := guardrail.ParseIdentity(s)
			code := ar022Insert(t, db, ar022Text(s), nil)
			if code == "" {
				inserted++
			}
			if code != "" && code != "23514" {
				t.Fatalf("%q: SQLSTATE %q", s, code)
			}
			if parsed != (code == "") {
				t.Errorf("%q: ParseIdentity %v, the CHECK accepted %v", s, parsed, code == "")
			}
		}
	}

	// Down drops the checks and the columns; the decision rows stay. Up brings the columns back, empty, and the checks.
	rowsBefore := ar022Count(t, db, `SELECT count(*) FROM policy_decisions`)
	if rowsBefore != inserted || rowsBefore != 7 {
		t.Fatalf("rows = %d, want %d and 7", rowsBefore, inserted)
	}
	down, err := EmbeddedSQL("0027_policy_decision_classifier.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if got := columns(); got != "  false /   false" {
		t.Fatalf("columns after down: %q", got)
	}
	if n := ar022Count(t, db, constraints); n != 0 {
		t.Fatal("a check remains after down")
	}
	if n := ar022Count(t, db, `SELECT count(*) FROM policy_decisions`); n != rowsBefore {
		t.Fatalf("rows after down = %d, want %d", n, rowsBefore)
	}
	up, err := EmbeddedSQL("0027_policy_decision_classifier.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(up)); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got := columns(); got != want {
		t.Fatalf("columns after up again %q", got)
	}
	if n := ar022Count(t, db, `SELECT count(*) FROM policy_decisions WHERE classifier IS NOT NULL OR classifier_score IS NOT NULL`); n != 0 {
		t.Fatalf("%d rows carry a classifier after up again", n)
	}
	if n := ar022Count(t, db, `SELECT count(*) FROM policy_decisions`); n != rowsBefore {
		t.Fatalf("rows after up again = %d, want %d", n, rowsBefore)
	}
	if code := ar022Insert(t, db, nil, ar022Int(40)); code != "23514" {
		t.Fatalf("after up again a score without a classifier: %q, want 23514", code)
	}
	if code := ar022Insert(t, db, ar022Text("modelgw:m@v1"), ar022Int(40)); code != "" {
		t.Fatalf("after up again a valid pair: %q", code)
	}
}
