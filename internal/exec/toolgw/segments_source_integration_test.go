//go:build integration

package toolgw

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/prometheus/client_golang/prometheus"
)

// TestSegmentsSourceReachesTheDecisionRow: against real Postgres (every migration, tenant RLS and the
// signed recorder), a call with declared segments, one with a blob and one with no instruction text write
// policy_decisions.segments_source segments, instruction and none; a capability deny, decided before the instruction
// source is assembled, writes NULL. The rows are the caller's tenant's only (a read bound to tenant B sees none), and
// every row's verdict still verifies: the column is not signed.
func TestSegmentsSourceReachesTheDecisionRow(t *testing.T) {
	resetHooks()
	t.Cleanup(resetHooks)
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err := RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, []toolFixture{{Name: "dataset.read", Description: "ar078d", JSONSchema: readSchema, BaseRisk: "low",
		Reversibility: "reversible", Environments: []string{"staging"}}})
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("7d", 32)))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)},
		Capabilities: PostgresCapabilities{DB: fx.app}, Policy: allowAllPolicy(), Recorder: PostgresRecorder{DB: fx.app, Verdicts: signer},
		PackEnabled: func(context.Context) bool { return true }, Registerer: prometheus.NewRegistry(), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	call := func(capability, key string, fields map[string]any) int {
		t.Helper()
		body := invocation(envelopeFor(tenantA, capability, "staging", "RISK_LEVEL_V1_LOW", key), 1, readArgs, false)
		for k, v := range fields {
			body[k] = v
		}
		return post(t, gw, body).Code
	}
	steps := []struct {
		code   int
		stage  string
		source string // "": NULL
	}{
		{call("dataset.read", "ar078d-segments", map[string]any{"segments": []any{seg("user", "Summarise the attached pages."), seg("web", guardWeb)}}),
			StagePolicy, decisionlog.SegmentsSourceSegments},
		{call("dataset.read", "ar078d-instruction", map[string]any{"instruction": "Summarise the attached pages."}), StagePolicy,
			decisionlog.SegmentsSourceInstruction},
		{call("dataset.read", "ar078d-none", map[string]any{}), StagePolicy, decisionlog.SegmentsSourceNone},
		{call("slack.chat.post_message", "ar078d-early", map[string]any{"instruction": "Post the summary."}), StageCapability, ""},
	}
	if steps[0].code != http.StatusOK || steps[1].code != http.StatusOK || steps[2].code != http.StatusOK || steps[3].code != http.StatusForbidden {
		t.Fatalf("calls %d %d %d %d, want 200 200 200 403", steps[0].code, steps[1].code, steps[2].code, steps[3].code)
	}

	rows, err := fx.admin.Query(`SELECT d.id::text, d.tenant_id::text, d.occurred_at, d.outcome, d.stage, d.policy_bundle, d.input_json::text,
		d.policy_outcome, d.signature, d.key_id, d.alternative_tool, d.alternative_args, d.alternative_reason, d.segments_source
		FROM policy_decisions d ORDER BY d.occurred_at, d.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	i := 0
	for rows.Next() {
		var id, tenant, outcome, stage, bundle string
		var at time.Time
		var input, policyOutcome, signature, keyID, altTool, altArgs, altReason, source sql.NullString
		if err = rows.Scan(&id, &tenant, &at, &outcome, &stage, &bundle, &input, &policyOutcome, &signature, &keyID, &altTool, &altArgs, &altReason,
			&source); err != nil {
			t.Fatal(err)
		}
		if i >= len(steps) {
			t.Fatalf("an extra decision row: %s %s", stage, outcome)
		}
		step := steps[i]
		i++
		if tenant != tenantA || stage != step.stage || source.String != step.source || source.Valid != (step.source != "") {
			t.Fatalf("row %d: tenant %s stage %s segments source %v, want %+v", i, tenant, stage, source, step)
		}
		var canonical []byte
		if input.Valid {
			var ok bool
			if canonical, ok = decisionlog.CanonicalInput([]byte(input.String)); !ok {
				t.Fatalf("row %d: stored input is not canonical", i)
			}
		}
		verdict := decisionlog.NewVerdictWithAlternative(id, tenant, at.UTC(), canonical, bundle, outcome, policyOutcome.String,
			decisionlog.Alternative{Tool: altTool.String, Args: []byte(altArgs.String), Reason: altReason.String})
		if !signature.Valid {
			t.Fatalf("row %d is unsigned", i)
		}
		if result, version := ring.VerifyRow(verdict, stage, keyID.String, signature.String); result != decisionlog.VerdictVerified || version != 2 {
			t.Fatalf("row %d: verdict %s (v%d)", i, result, version)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if i != len(steps) {
		t.Fatalf("decision rows = %d, want %d", i, len(steps))
	}
	// The rows are tenant A's: a read bound to A sees the three with a source, one bound to B sees none.
	bound := func(tenant string) int {
		t.Helper()
		tx, err := fx.app.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err = tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
			t.Fatal(err)
		}
		var n int
		if err = tx.QueryRow(`SELECT count(*) FROM policy_decisions WHERE segments_source IS NOT NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if a, b := bound(tenantA), bound(tenantB); a != 3 || b != 0 {
		t.Fatalf("bound reads: tenant A %d, tenant B %d; want 3 and 0", a, b)
	}
}
