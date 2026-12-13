//go:build integration

package migrate

// shared migration 0029_policy_decision_credential_mode: policy_decisions gains a
// nullable text credential_mode, one of 'token_exchange', 'dynamic_secret' and 'static'
// (decisionlog.ValidCredentialMode), and a nullable boolean standing, true for 'static' alone
// (decisionlog.StandingCredential); one check, added NOT VALID, binds them. Down drops the check and both
// columns, up brings them back empty.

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

const ar015Tenant = "0199aaac-0000-7000-8000-00000000015a"

var ar015Seq int

func ar015ID() string {
	ar015Seq++
	return fmt.Sprintf("0199aaac-0000-7000-8000-%012x", 0x150000+ar015Seq)
}

// ar015Insert writes one gateway decision as the application does (its agp.tool.invoke audit row, then the
// decision row) with credential_mode and standing (SQL NULL when nil) and returns the insert's SQLSTATE, ""
// when it was accepted.
func ar015Insert(t *testing.T, db *sql.DB, mode *string, standing *bool) string {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), ar015Tenant)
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
		Action: "agp.tool.invoke", Resource: "agp.tool", Outcome: "allowed", RequestID: "ar015-" + ar015ID(), TraceID: strings.Repeat("1", 32),
		PolicyBundle: "demo-authz-v1@sha256:" + strings.Repeat("a", 64), Payload: json.RawMessage(`{"capability":"dataset.read","reason":"policy_allow"}`)})
	if err != nil {
		t.Fatal(err)
	}
	var m, s any
	if mode != nil {
		m = *mode
	}
	if standing != nil {
		s = *standing
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO policy_decisions (id, tenant_id, audit_event_id, occurred_at, outcome, stage, reason, reasons,
		capability, environment, dry_run, principal_type, policy_bundle, request_id, credential_mode, standing)
		VALUES ($1, nullif(current_setting('app.tenant_id', true), '')::uuid, $2, $3, 'allowed', 'policy', 'policy_allow',
		ARRAY['policy_allow'], 'dataset.read', 'staging', false, 'agent', 'demo-authz-v1', $4, $5, $6)`,
		ar015ID(), written.ID, written.OccurredAt, written.RequestID, m, s)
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

func ar015Count(t *testing.T, db *sql.DB, query string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func ar015Text(s string) *string { return &s }
func ar015Bool(b bool) *bool     { return &b }

// TestPolicyDecisionCredentialModeMigration (F17): credential_mode is nullable text and standing nullable boolean,
// neither with a default; the check accepts NULL with NULL and each mode with its own standing flag only, and
// refuses everything else with 23514; the check and decisionlog.ValidCredentialMode with StandingCredential agree
// on every value tried. Up, down, up: the columns come back empty and every row is intact.
func TestPolicyDecisionCredentialModeMigration(t *testing.T) {
	db := emptyDB(t)
	ctx := context.Background()
	if err := (Runner{DB: db}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	column := func(name string) string {
		var dataType, nullable string
		var def sql.NullString
		err := db.QueryRow(`SELECT data_type, is_nullable, column_default FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'policy_decisions' AND column_name = $1`, name).Scan(&dataType, &nullable, &def)
		if errors.Is(err, sql.ErrNoRows) {
			return "absent"
		}
		if err != nil {
			t.Fatal(err)
		}
		if def.Valid {
			t.Fatalf("%s has a default: %s", name, def.String)
		}
		return dataType + " " + nullable
	}
	columns := func() string { return column("credential_mode") + ", " + column("standing") }
	const want = "text YES, boolean YES"
	if got := columns(); got != want {
		t.Fatalf("columns %q, want %q", got, want)
	}
	constraint := `SELECT count(*) FROM pg_catalog.pg_constraint WHERE conname = 'policy_decisions_credential_mode'`
	if n := ar015Count(t, db, constraint); n != 1 {
		t.Fatalf("constraint count = %d", n)
	}
	if code := ar015Insert(t, db, nil, nil); code != "" {
		t.Fatalf("NULL and NULL refused: %s", code)
	}
	inserted := 1
	// Every value with the standing flag Go would write for it: accepted exactly when Go accepts the mode.
	for _, mode := range []string{decisionlog.CredentialModeTokenExchange, decisionlog.CredentialModeDynamicSecret, decisionlog.CredentialModeStatic,
		"", "standing", "Static", "static ", "token-exchange", "vault"} {
		accepted := decisionlog.ValidCredentialMode(mode)
		code := ar015Insert(t, db, ar015Text(mode), ar015Bool(decisionlog.StandingCredential(mode)))
		if code != "" && code != "23514" {
			t.Fatalf("%q: SQLSTATE %q", mode, code)
		}
		if accepted != (code == "") {
			t.Errorf("%q: ValidCredentialMode %v, the CHECK accepted %v", mode, accepted, code == "")
		}
		if code == "" {
			inserted++
		}
	}
	// A mode with the other standing flag, or one column without the other, is refused.
	for name, pair := range map[string]struct {
		mode     *string
		standing *bool
	}{
		"static not standing":      {ar015Text(decisionlog.CredentialModeStatic), ar015Bool(false)},
		"token exchange standing":  {ar015Text(decisionlog.CredentialModeTokenExchange), ar015Bool(true)},
		"dynamic secret standing":  {ar015Text(decisionlog.CredentialModeDynamicSecret), ar015Bool(true)},
		"standing without a mode":  {nil, ar015Bool(true)},
		"a mode without standing":  {ar015Text(decisionlog.CredentialModeStatic), nil},
		"not standing, no mode":    {nil, ar015Bool(false)},
		"token exchange, no value": {ar015Text(decisionlog.CredentialModeTokenExchange), nil},
	} {
		if code := ar015Insert(t, db, pair.mode, pair.standing); code != "23514" {
			t.Errorf("%s: SQLSTATE %q, want 23514", name, code)
		}
	}

	// Down drops the check and both columns; the decision rows stay. Up brings them back, empty, and the check.
	rowsBefore := ar015Count(t, db, `SELECT count(*) FROM policy_decisions`)
	if rowsBefore != inserted || rowsBefore != 4 {
		t.Fatalf("rows = %d, want %d and 4", rowsBefore, inserted)
	}
	down, err := EmbeddedSQL("0029_policy_decision_credential_mode.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	if got := columns(); got != "absent, absent" {
		t.Fatalf("columns after down: %q", got)
	}
	if n := ar015Count(t, db, constraint); n != 0 {
		t.Fatal("the check remains after down")
	}
	if n := ar015Count(t, db, `SELECT count(*) FROM policy_decisions`); n != rowsBefore {
		t.Fatalf("rows after down = %d, want %d", n, rowsBefore)
	}
	up, err := EmbeddedSQL("0029_policy_decision_credential_mode.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(up)); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got := columns(); got != want {
		t.Fatalf("columns after up again %q", got)
	}
	if n := ar015Count(t, db, `SELECT count(*) FROM policy_decisions WHERE credential_mode IS NOT NULL OR standing IS NOT NULL`); n != 0 {
		t.Fatalf("%d rows carry a credential mode after up again", n)
	}
	if n := ar015Count(t, db, `SELECT count(*) FROM policy_decisions`); n != rowsBefore {
		t.Fatalf("rows after up again = %d, want %d", n, rowsBefore)
	}
	if code := ar015Insert(t, db, ar015Text(decisionlog.CredentialModeStatic), ar015Bool(false)); code != "23514" {
		t.Fatalf("after up again static not standing: %q, want 23514", code)
	}
	if code := ar015Insert(t, db, ar015Text(decisionlog.CredentialModeStatic), ar015Bool(true)); code != "" {
		t.Fatalf("after up again static standing: %q", code)
	}
}
