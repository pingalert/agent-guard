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

// TestCredentialModeReachesTheDecisionRow: against real Postgres (every migration, tenant RLS and
// the signed recorder), a token_exchange call and a static call write policy_decisions.credential_mode
// token_exchange with standing false and static with standing true on their allowed rows; an executor failure
// writes its failed row with the mode too; a dry run and a capability deny write both columns NULL. The rows are
// the caller's tenant's only (a read bound to tenant B sees none), and every row's verdict still verifies: the
// columns are not signed.
func TestCredentialModeReachesTheDecisionRow(t *testing.T) {
	resetHooks()
	t.Cleanup(resetHooks)
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	listener := newSideEffectListener(t)
	planner := &plannerExecutor{listenerExecutor: &listenerExecutor{url: listener.server.URL}}
	if err := RegisterExecutor(planner); err != nil {
		t.Fatal(err)
	}
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, []toolFixture{{Name: "dataset.read", Description: "ar015a", JSONSchema: readSchema, BaseRisk: "low",
		Reversibility: "reversible", Environments: []string{"staging"}}})
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("15", 32)))
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)},
		Capabilities: PostgresCapabilities{DB: fx.app}, Policy: allowAllPolicy(), Recorder: PostgresRecorder{DB: fx.app, Verdicts: signer},
		PackEnabled: func(context.Context) bool { return true }, Registerer: prometheus.NewRegistry(), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	call := func(capability, key, mode string, fail, dryRun bool) int {
		t.Helper()
		planner.set(func(p *plannerExecutor) { p.mode, p.fail = mode, fail })
		return post(t, gw, invocation(envelopeFor(tenantA, capability, "staging", "RISK_LEVEL_V1_LOW", key), 1, readArgs, dryRun)).Code
	}
	type row struct {
		outcome, stage, mode string // mode "": NULL
	}
	codes := []int{
		call("dataset.read", "ar015a-exchange", decisionlog.CredentialModeTokenExchange, false, false),
		call("dataset.read", "ar015a-static", decisionlog.CredentialModeStatic, false, false),
		call("dataset.read", "ar015a-failed", decisionlog.CredentialModeTokenExchange, true, false),
		call("dataset.read", "ar015a-dry", decisionlog.CredentialModeStatic, false, true),
		call("slack.chat.post_message", "ar015a-early", decisionlog.CredentialModeStatic, false, false),
	}
	want := []row{
		{"allowed", StagePolicy, decisionlog.CredentialModeTokenExchange},
		{"allowed", StagePolicy, decisionlog.CredentialModeStatic},
		{"allowed", StagePolicy, decisionlog.CredentialModeTokenExchange},
		{"failed", StageExecutor, decisionlog.CredentialModeTokenExchange},
		{"allowed", StagePolicy, ""},
		{"denied", StageCapability, ""},
	}
	if codes[0] != http.StatusOK || codes[1] != http.StatusOK || codes[2] != http.StatusServiceUnavailable || codes[3] != http.StatusOK || codes[4] != http.StatusForbidden {
		t.Fatalf("calls %v, want 200 200 503 200 403", codes)
	}

	rows, err := fx.admin.Query(`SELECT d.id::text, d.tenant_id::text, d.occurred_at, d.outcome, d.stage, d.policy_bundle, d.input_json::text,
		d.policy_outcome, d.signature, d.key_id, d.alternative_tool, d.alternative_args, d.alternative_reason, d.credential_mode, d.standing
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
		var input, policyOutcome, signature, keyID, altTool, altArgs, altReason, mode sql.NullString
		var standing sql.NullBool
		if err = rows.Scan(&id, &tenant, &at, &outcome, &stage, &bundle, &input, &policyOutcome, &signature, &keyID, &altTool, &altArgs, &altReason,
			&mode, &standing); err != nil {
			t.Fatal(err)
		}
		if i >= len(want) {
			t.Fatalf("an extra decision row: %s %s", stage, outcome)
		}
		w := want[i]
		i++
		if tenant != tenantA || outcome != w.outcome || stage != w.stage || mode.String != w.mode || mode.Valid != (w.mode != "") ||
			standing.Valid != (w.mode != "") || standing.Bool != (w.mode == decisionlog.CredentialModeStatic) {
			t.Fatalf("row %d: tenant %s %s/%s mode %v standing %v, want %+v", i, tenant, outcome, stage, mode, standing, w)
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
	if i != len(want) {
		t.Fatalf("decision rows = %d, want %d", i, len(want))
	}
	// The rows are tenant A's: a read bound to A sees the four with a mode (one standing), one bound to B none.
	bound := func(tenant string) (int, int) {
		t.Helper()
		tx, err := fx.app.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err = tx.Exec(`SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
			t.Fatal(err)
		}
		var moded, standing int
		if err = tx.QueryRow(`SELECT count(credential_mode), count(*) FILTER (WHERE standing) FROM policy_decisions`).Scan(&moded, &standing); err != nil {
			t.Fatal(err)
		}
		return moded, standing
	}
	if a, aStanding := bound(tenantA); a != 4 || aStanding != 1 {
		t.Fatalf("bound to tenant A: %d with a mode, %d standing; want 4 and 1", a, aStanding)
	}
	if b, bStanding := bound(tenantB); b != 0 || bStanding != 0 {
		t.Fatalf("bound to tenant B: %d with a mode, %d standing; want 0", b, bStanding)
	}
}
