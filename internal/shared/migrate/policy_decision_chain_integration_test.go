//go:build integration

package migrate

// shared migration 0025_policy_decision_chain_diagnostics: policy_decisions gains a
// nullable jsonb chain_diagnostics whose CHECK (added NOT VALID) binds it to a peer_call deny and to an array of 1 to
// 16 objects of at most 4096 bytes; down drops the check and the column, up brings them back empty.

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
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

const ar082Tenant = "0199aaac-0000-7000-8000-00000000000a"

var ar082Seq int

func ar082ID() string {
	ar082Seq++
	return fmt.Sprintf("0199aaac-0000-7000-8000-%012x", 0x200000+ar082Seq)
}

// ar082Insert writes one gateway decision as the application does (its agp.tool.invoke audit row, then the
// decision row) with chain (SQL NULL when nil) and returns the insert's SQLSTATE, "" when it was accepted.
func ar082Insert(t *testing.T, db *sql.DB, stage, outcome string, chain *string) string {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), ar082Tenant)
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
		Action: "agp.tool.invoke", Resource: "agp.tool", Outcome: outcome, RequestID: "ar082-" + ar082ID(), TraceID: strings.Repeat("1", 32),
		PolicyBundle: "demo-authz-v1@sha256:" + strings.Repeat("a", 64), Payload: json.RawMessage(`{"capability":"github.pr.merge","reason":"recorded"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var value any
	if chain != nil {
		value = *chain
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO policy_decisions (id, tenant_id, audit_event_id, occurred_at, outcome, stage, reason, reasons,
		capability, environment, dry_run, principal_type, policy_bundle, request_id, chain_diagnostics)
		VALUES ($1, nullif(current_setting('app.tenant_id', true), '')::uuid, $2, $3, $4, $5, 'a2a_source_inactive', ARRAY['a2a_source_inactive'],
		'github.pr.merge', 'prod-saas', false, 'agent', 'demo-authz-v1', $6, $7::jsonb)`,
		ar082ID(), written.ID, written.OccurredAt, outcome, stage, written.RequestID, value)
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

func ar082Count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func ar082Text(s string) *string { return &s }

// ar082Links is n link objects, every one ok but the last, each padded with pad extra characters.
func ar082Links(n, pad int) string {
	entries := make([]string, n)
	for i := range entries {
		result := "ok"
		if i == n-1 {
			result = "expired"
		}
		entries[i] = fmt.Sprintf(`{"position":%d,"kind":"delegation","id":"0199aaac-0000-7000-8000-0000000000%02x","result":"%s"}`, i, i, result)
		if pad > 0 {
			entries[i] = fmt.Sprintf(`{"position":%d,"kind":"delegation","result":"%s","note":"%s"}`, i, result, strings.Repeat("x", pad))
		}
	}
	return "[" + strings.Join(entries, ",") + "]"
}

// TestPolicyDecisionChainDiagnosticsMigration (F18): the column is a nullable jsonb with no default; a raw insert of
// a list on another stage, on an allowed outcome, as an object, empty, with 17 entries, over 4096 bytes or with an
// element that is not an object is a 23514; a peer_call deny's list of 1 to 16 objects and NULL on any row are
// accepted. Up, down, up: the column comes back empty and every row is intact.
func TestPolicyDecisionChainDiagnosticsMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	column := func() (string, string, bool) {
		var dataType, nullable string
		var def sql.NullString
		err := db.QueryRow(`SELECT data_type, is_nullable, column_default FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'policy_decisions' AND column_name = 'chain_diagnostics'`).Scan(&dataType, &nullable, &def)
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", false
		}
		if err != nil {
			t.Fatal(err)
		}
		if def.Valid {
			t.Fatalf("chain_diagnostics has a default: %s", def.String)
		}
		return dataType, nullable, true
	}
	if dataType, nullable, ok := column(); !ok || dataType != "jsonb" || nullable != "YES" {
		t.Fatalf("chain_diagnostics = %q nullable %q present %v, want a nullable jsonb", dataType, nullable, ok)
	}
	constraint := `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname = 'policy_decisions_chain_diagnostics'`
	if n := ar082Count(t, db, constraint); n != 1 {
		t.Fatalf("constraint count = %d", n)
	}
	good := `[{"position":0,"kind":"root","id":"0199aaac-0000-7000-8000-0000000000a0","result":"ok"},` +
		`{"position":1,"kind":"agent","id":"0199aaac-0000-7000-8000-0000000000f1","result":"not_live"}]`
	for name, tc := range map[string]struct {
		stage, outcome string
		chain          *string
	}{
		"a peer_call deny's list":  {"peer_call", "denied", ar082Text(good)},
		"16 entries":               {"peer_call", "denied", ar082Text(ar082Links(16, 0))},
		"one entry":                {"peer_call", "denied", ar082Text(`[{"position":0,"kind":"root","result":"is_agent"}]`)},
		"NULL on a policy row":     {"policy", "denied", nil},
		"NULL on an allowed row":   {"policy", "allowed", nil},
		"NULL on a peer_call deny": {"peer_call", "denied", nil},
	} {
		if code := ar082Insert(t, db, tc.stage, tc.outcome, tc.chain); code != "" {
			t.Fatalf("%s refused: %s", name, code)
		}
	}
	if n := len(ar082Links(16, 0)); n > 4096 {
		t.Fatalf("setup: 16 entries are %d bytes", n)
	}
	for name, tc := range map[string]struct {
		stage, outcome string
		chain          string
	}{
		"a list on stage policy":   {"policy", "denied", good},
		"a list on stage kill":     {"kill", "denied", good},
		"a list on an allowed row": {"peer_call", "allowed", good},
		"an object":                {"peer_call", "denied", `{"position":0,"kind":"root","result":"is_agent"}`},
		"a string":                 {"peer_call", "denied", `"root"`},
		"an empty list":            {"peer_call", "denied", `[]`},
		"17 entries":               {"peer_call", "denied", ar082Links(17, 0)},
		"over 4096 bytes":          {"peer_call", "denied", ar082Links(12, 400)},
		"a number element":         {"peer_call", "denied", `[{"position":0,"kind":"root","result":"ok"},7]`},
		"a null element":           {"peer_call", "denied", `[null]`},
	} {
		if code := ar082Insert(t, db, tc.stage, tc.outcome, &tc.chain); code != "23514" {
			t.Errorf("%s: SQLSTATE %q, want 23514", name, code)
		}
	}
	if n := len(ar082Links(12, 400)); n <= 4096 {
		t.Fatalf("setup: the oversized list is %d bytes", n)
	}

	// Down drops the check and the column; the decision rows stay. Up brings the column back, empty, and the check.
	rowsBefore := ar082Count(t, db, `SELECT count(*) FROM policy_decisions`)
	if rowsBefore != 6 {
		t.Fatalf("rows = %d, want 6", rowsBefore)
	}
	down, err := EmbeddedSQL("0025_policy_decision_chain_diagnostics.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if _, _, ok := column(); ok {
		t.Fatal("chain_diagnostics remains after down")
	}
	if n := ar082Count(t, db, constraint); n != 0 {
		t.Fatal("the check remains after down")
	}
	if n := ar082Count(t, db, `SELECT count(*) FROM policy_decisions`); n != rowsBefore {
		t.Fatalf("rows after down = %d, want %d", n, rowsBefore)
	}
	up, err := EmbeddedSQL("0025_policy_decision_chain_diagnostics.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(up)); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if dataType, nullable, ok := column(); !ok || dataType != "jsonb" || nullable != "YES" {
		t.Fatalf("after up again: %q %q %v", dataType, nullable, ok)
	}
	if n := ar082Count(t, db, `SELECT count(*) FROM policy_decisions WHERE chain_diagnostics IS NOT NULL`); n != 0 {
		t.Fatalf("%d rows carry chain_diagnostics after up again", n)
	}
	if n := ar082Count(t, db, `SELECT count(*) FROM policy_decisions`); n != rowsBefore {
		t.Fatalf("rows after up again = %d, want %d", n, rowsBefore)
	}
	if code := ar082Insert(t, db, "policy", "denied", ar082Text(good)); code != "23514" {
		t.Fatalf("after up again a list on stage policy: %q, want 23514", code)
	}
	if code := ar082Insert(t, db, "peer_call", "denied", ar082Text(good)); code != "" {
		t.Fatalf("after up again a peer_call deny's list: %q", code)
	}
}
