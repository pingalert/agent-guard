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
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/prometheus/client_golang/prometheus"
)

// TestGuardrailFactsReachTheDecisionRow: against real Postgres (every migration, tenant RLS and the
// signed recorder), an allowed call and a guardrail deny write policy_decisions.classifier and classifier_score as the
// gateway's facts say; a call through a gateway with no guardrail writes NULLs. The rows are the caller's tenant's
// only (a read bound to tenant B sees none), and every row's verdict still verifies: the columns are not signed.
func TestGuardrailFactsReachTheDecisionRow(t *testing.T) {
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
	seedTools(t, fx.app, tenantA, []toolFixture{{Name: "dataset.read", Description: "ar022b", JSONSchema: readSchema, BaseRisk: "low",
		Reversibility: "reversible", Environments: []string{"staging"}}})
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("2b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	const unusableMarker = "This page could not be classified."
	g := newKindGuardrail(func(_ context.Context, _ guardrail.Kind, segments []string) (guardrail.Result, error) {
		r := guardrail.Result{Classifier: guardClassifier}
		for _, s := range segments {
			switch {
			case s == unusableMarker:
				r.Findings = append(r.Findings, guardrail.Finding{Unusable: true})
			case s == guardWeb:
				r.Findings = append(r.Findings, guardrail.Finding{Scores: map[string]int{"injection": 12}})
			default:
				r.Findings = append(r.Findings, guardrail.Finding{Scores: map[string]int{"injection": 35, "jailbreak": 9}})
			}
		}
		return r, nil
	})
	gateway := func(gr guardrail.Guardrail) *Gateway {
		t.Helper()
		gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)},
			Capabilities: PostgresCapabilities{DB: fx.app}, Policy: allowAllPolicy(), Recorder: PostgresRecorder{DB: fx.app, Verdicts: signer},
			PackEnabled: func(context.Context) bool { return true }, Registerer: prometheus.NewRegistry(), Logger: quietLogger(), Guardrail: gr})
		if err != nil {
			t.Fatal(err)
		}
		return gw
	}
	call := func(gw *Gateway, key string, segments ...map[string]any) int {
		t.Helper()
		body := invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", key), 1, readArgs, false)
		list := make([]any, len(segments))
		for i, s := range segments {
			list[i] = s
		}
		body["segments"] = list
		return post(t, gw, body).Code
	}
	guarded, plain := gateway(g), gateway(nil)
	steps := []struct {
		code       int
		stage      string
		classifier string
		score      int // -1: NULL
	}{
		{call(guarded, "ar022b-allowed", seg("web", guardWeb), seg("tool_output", guardTool)), StagePolicy, "modelgw:mock-echo@injection-classify.v1", 35},
		{call(guarded, "ar022b-denied", seg("file", unusableMarker), seg("tool_output", guardTool)), StageGuardrail, "modelgw:mock-echo@injection-classify.v1", 35},
		{call(plain, "ar022b-plain", seg("web", guardWeb)), StagePolicy, "", -1},
	}
	if steps[0].code != http.StatusOK || steps[1].code != http.StatusForbidden || steps[2].code != http.StatusOK {
		t.Fatalf("calls %d %d %d, want 200 403 200", steps[0].code, steps[1].code, steps[2].code)
	}

	rows, err := fx.admin.Query(`SELECT d.id::text, d.tenant_id::text, d.occurred_at, d.outcome, d.stage, d.reason, d.policy_bundle, d.input_json::text,
		d.policy_outcome, d.signature, d.key_id, d.alternative_tool, d.alternative_args, d.alternative_reason, d.classifier, d.classifier_score
		FROM policy_decisions d ORDER BY d.occurred_at, d.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	ring := decisionlog.OneKeyVerdictKeyring(signer.PublicKey())
	i := 0
	for rows.Next() {
		var id, tenant, outcome, stage, reason, bundle string
		var at time.Time
		var input, policyOutcome, signature, keyID, altTool, altArgs, altReason, classifier sql.NullString
		var score sql.NullInt64
		if err = rows.Scan(&id, &tenant, &at, &outcome, &stage, &reason, &bundle, &input, &policyOutcome, &signature, &keyID, &altTool, &altArgs, &altReason,
			&classifier, &score); err != nil {
			t.Fatal(err)
		}
		if i >= len(steps) {
			t.Fatalf("an extra decision row: %s %s %s", stage, outcome, reason)
		}
		step := steps[i]
		i++
		if tenant != tenantA || stage != step.stage || classifier.String != step.classifier || classifier.Valid != (step.classifier != "") ||
			score.Valid != (step.score >= 0) || score.Valid && score.Int64 != int64(step.score) {
			t.Fatalf("row %d: tenant %s stage %s classifier %v score %v, want %+v", i, tenant, stage, classifier, score, step)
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
	// The rows are tenant A's: a read bound to A sees the three, one bound to B sees none.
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
		if err = tx.QueryRow(`SELECT count(*) FROM policy_decisions WHERE classifier IS NOT NULL OR classifier_score IS NOT NULL OR stage = 'guardrail'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if a, b := bound(tenantA), bound(tenantB); a != 2 || b != 0 {
		t.Fatalf("bound reads: tenant A %d, tenant B %d; want 2 and 0", a, b)
	}
	if executor.calls.Load() != 2 {
		t.Fatalf("the tool ran %d times, want 2 (never for the guardrail deny)", executor.calls.Load())
	}
}
