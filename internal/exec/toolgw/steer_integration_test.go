//go:build integration

package toolgw

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/prometheus/client_golang/prometheus"
)

// integration: the steer verdict through the gateway's HTTP path against PostgreSQL 18.6 with
// the real migrations (the tool registry under RLS, the audit chain, policy_decisions with its
// trigger and governance 0021). The entitlement is the tenant's registry: a steer to a live tool
// of the caller's tenant allowed in the call's environment is answered 412 and recorded as one
// steered audit row and its decision row (alternative tool on both); every other steer is a 403
// deny recorded like any policy deny. The original tool never runs.
func TestSteerThroughTheGateway(t *testing.T) {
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
	db := startPostgres(t)
	tool := func(name string, schema json.RawMessage, environments ...string) toolFixture {
		return toolFixture{Name: name, Description: "s2", JSONSchema: schema, BaseRisk: "low", Reversibility: "reversible", Environments: environments}
	}
	seedTools(t, db.app, tenantA, []toolFixture{
		tool("dataset.write", writeSchema, "staging"), tool("dataset.read", readSchema, "staging"), tool("dataset.export", readSchema, "prod-saas"),
	})
	seedTools(t, db.app, tenantB, []toolFixture{tool("crm.export_summary", readSchema, "staging")})

	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("3d", 32)))
	if err != nil {
		t.Fatal(err)
	}
	call := func(steer, key string) (int, map[string]any) {
		t.Helper()
		gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)},
			Capabilities: PostgresCapabilities{DB: db.app}, Policy: steeringPolicy(steer), Recorder: PostgresRecorder{DB: db.app, Verdicts: signer},
			PackEnabled: func(context.Context) bool { return true }, Registerer: prometheus.NewRegistry(), Logger: quietLogger()})
		if err != nil {
			t.Fatal(err)
		}
		env := envelopeFor(tenantA, "dataset.write", "staging", "RISK_LEVEL_V1_LOW", key)
		rec := post(t, gw, invocation(env, 1, map[string]any{"dataset": "support-tickets"}, false))
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	// 1. A steer to an entitled tool: a P0 ErrorV1 412 naming the alternative, nothing invoked.
	code, body := call(`{"tool": "dataset.read", "reason": "Read it; writes need a change ticket.", "args": {"dataset": "support-tickets", "limit": 5}}`, "s2-steer")
	raw, _ := json.Marshal(body)
	parsed, err := contracts.ParseErrorJSON(raw)
	if err != nil || code != http.StatusPreconditionFailed || parsed.Code != platformv1.ErrorCodeV1_ERROR_CODE_V1_FAILED_PRECONDITION ||
		!slices.Equal(parsed.Details, []string{"reason=steer", "tool=dataset.read", "steer_reason=Read it; writes need a change ticket.", `args_json={"dataset":"support-tickets","limit":5}`}) {
		t.Fatalf("steer = %d %v (%v)", code, body, err)
	}
	// 2-5. Steers the gateway cannot stand behind: a tool of another tenant only, a tool not
	// allowed in this environment, no tool at all, and a credential in the args.
	for _, tc := range []struct{ steer, key string }{
		{`{"tool": "crm.export_summary"}`, "s2-other-tenant"},
		{`{"tool": "dataset.export"}`, "s2-environment"},
		{`{"reason": "something else"}`, "s2-no-tool"},
		{`{"tool": "dataset.read", "args": {"api_key": "sk_live_0123456789abcdef"}}`, "s2-screened-args"},
	} {
		if code, body = call(tc.steer, tc.key); code != http.StatusForbidden || body["code"] != "ERROR_CODE_V1_PERMISSION_DENIED" {
			t.Fatalf("%s = %d %v", tc.key, code, body)
		}
		if raw, _ = json.Marshal(body); strings.Contains(string(raw), "sk_live_") || strings.Contains(string(raw), "dataset.read") {
			t.Fatalf("%s disclosed the steer: %s", tc.key, raw)
		}
	}
	if listener.hits.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatalf("the original tool ran: %d executions", executor.calls.Load())
	}

	// The audit rows: one per decision, in order, the steer's naming its alternative.
	rows := auditRows(t, db.admin, tenantA)
	want := []struct{ outcome, reason string }{
		{"steered", "policy_steer"}, {"denied", "policy_steer_target_not_allowed"}, {"denied", "policy_steer_target_not_allowed"}, {"denied", "policy_steer_invalid"},
		{"denied", "policy_steer_invalid"},
	}
	if len(rows) != len(want) {
		t.Fatalf("audit rows %+v", rows)
	}
	for i, w := range want {
		var payload map[string]string
		if err := json.Unmarshal([]byte(rows[i].Payload), &payload); err != nil {
			t.Fatal(err)
		}
		if rows[i].Action != actionInvoke || rows[i].Outcome != w.outcome || rows[i].Reason != w.reason {
			t.Fatalf("audit row %d = %+v, want %s %s", i, rows[i], w.outcome, w.reason)
		}
		if alternative, present := payload["alternative_tool"]; (i == 0) != present || i == 0 && alternative != "dataset.read" {
			t.Fatalf("audit row %d payload %s", i, rows[i].Payload)
		}
		if reason, present := payload["steer_reason"]; (i == 0) != present || i == 0 && reason != "Read it; writes need a change ticket." {
			t.Fatalf("audit row %d steer_reason payload %s", i, rows[i].Payload)
		}
	}
	// The decision rows: same transaction as their audit rows; the steer's carries the
	// alternative tool and the policy's reason "steer".
	decisions := decisionRows(t, db.admin, tenantA)
	if len(decisions) != 5 || decisions[0].Outcome != "steered" || decisions[0].Stage != StagePolicy || decisions[0].Reason != "policy_steer" ||
		decisions[0].Reasons != "steer" || decisions[0].Capability != "dataset.write" || !decisions[0].SameTx {
		t.Fatalf("decision rows %+v", decisions)
	}
	for i, reasons := range []string{"steer_target_not_allowed", "steer_target_not_allowed", "steer_invalid", "steer_invalid"} {
		if d := decisions[i+1]; d.Outcome != "denied" || d.Stage != StagePolicy || d.Reasons != reasons || !d.SameTx {
			t.Fatalf("decision row %d %+v", i+1, d)
		}
	}
	// the steer's arguments (canonical) and reason are on the decision row, and the
	// row's signature covers them.
	var (
		id, bundle, outcome, policyOutcome, args, reason, signature string
		at                                                          time.Time
		input                                                       []byte
	)
	if err = db.admin.QueryRow(`SELECT id::text, occurred_at, policy_bundle, outcome, policy_outcome, input_json::text, alternative_args, alternative_reason, signature
		FROM policy_decisions WHERE tenant_id = $1 AND alternative_tool = 'dataset.read'`, tenantA).Scan(&id, &at, &bundle, &outcome, &policyOutcome, &input, &args, &reason, &signature); err != nil {
		t.Fatal(err)
	}
	if args != `{"dataset":"support-tickets","limit":5}` || reason != "Read it; writes need a change ticket." {
		t.Fatalf("stored steer extras = %q %q", args, reason)
	}
	canonical, ok := decisionlog.CanonicalInput(input)
	if !ok {
		t.Fatal("stored input is not canonical")
	}
	signed := func(a decisionlog.Alternative) bool {
		return decisionlog.VerifyVerdict(signer.PublicKey(), decisionlog.NewVerdictWithAlternative(id, tenantA, at, canonical, bundle, outcome, policyOutcome, a).WithStage(StagePolicy), signature)
	}
	if !signed(decisionlog.Alternative{Tool: "dataset.read", Args: []byte(args), Reason: reason}) || signed(decisionlog.Alternative{Tool: "dataset.read"}) {
		t.Fatal("the signature does not cover the steer's arguments and reason")
	}
	var alternatives []string
	r, err := db.admin.Query(`SELECT coalesce(alternative_tool, '') FROM policy_decisions WHERE tenant_id = $1 ORDER BY occurred_at, id`, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	for r.Next() {
		var a string
		if err = r.Scan(&a); err != nil {
			t.Fatal(err)
		}
		alternatives = append(alternatives, a)
	}
	_ = r.Close()
	if !slices.Equal(alternatives, []string{"dataset.read", "", "", "", ""}) {
		t.Fatalf("alternative tools %q", alternatives)
	}
}
