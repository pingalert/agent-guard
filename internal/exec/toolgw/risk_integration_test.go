//go:build integration

package toolgw

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// integration: High-risk refund.execute -> approval required, against real
// Postgres (governance migrations via the real runner, RLS, the audit chain and the
// outbox guard), the real Postgres capability registry and delegation checker, the real
// policies/governance/risk_map.rego and the Postgres risk.threshold_exceeded emitter.
//
// internal/exec may not import internal/modules, so the Go scorer is the fixture table:
// it returns the recorded score only for the exact factors the gateway must derive, and
// -1 (deny, risk_map_error) for anything else. internal/modules/governance/risk
// TestGatewayRefundFixtureMatchesScore proves each recorded score is Score(factors).

type fixtureContext struct{ byKey map[string]RiskContext }

func (f fixtureContext) RiskContext(_ context.Context, call Call, _ *platformv1.ActionEnvelopeV1) (RiskContext, error) {
	rc, ok := f.byKey[call.Capability+"@"+call.Environment]
	if !ok {
		return RiskContext{}, fmt.Errorf("no risk context for %s", call.Capability)
	}
	return rc, nil
}

func TestHighRiskRefundExecuteRequiresApproval(t *testing.T) {
	resetHooks()
	resetP4Hooks()
	t.Cleanup(func() { resetHooks(); resetP4Hooks() })
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	fx := loadRefundFixture(t)
	var tools []toolFixture
	if err := json.Unmarshal(fx.Tools, &tools); err != nil {
		t.Fatal(err)
	}
	db := startPostgres(t)
	seedTools(t, db.app, tenantA, tools)
	seedAgent(t, db.app, tenantA, fx.AgentID, fx.Sponsor)
	now := time.Now().UTC()
	seedGrant(t, db.app, tenantA, fx.GrantID, fx.Alice, fx.AgentID, "", fx.Sponsor, 1, fx.Delegation.Capabilities, fx.Delegation.Environments, now.Add(-time.Hour), now.Add(time.Hour))
	if err := InstallDelegationChecker(db.app); err != nil {
		t.Fatal(err)
	}

	contexts := fixtureContext{byKey: map[string]RiskContext{}}
	type scored struct {
		factors RiskFactors
		score   int
	}
	var table []scored
	for _, c := range fx.Cases {
		contexts.byKey[c.Capability+"@"+c.Environment] = c.RiskContext
		table = append(table, scored{c.Factors, c.Score})
	}
	var derived []RiskFactors
	scorer := func(f RiskFactors) int {
		derived = append(derived, f)
		for _, row := range table {
			if reflect.DeepEqual(row.factors, f) {
				return row.score
			}
		}
		return -1
	}
	if err := InstallRiskGate(RiskGateHook{Scorer: scorer, Map: loadRiskMap(t), Context: contexts, Emitter: PostgresRiskEmitter{DB: db.app}}); err != nil {
		t.Fatal(err)
	}

	gateway := func(trusted *policy.TrustedContext) (*Gateway, func() int64) {
		gw, executor, listener := newDelegationGateway(t, db, trusted, true)
		return gw, func() int64 { return executor.calls.Load() + listener.hits.Load() }
	}
	agentGW, agentEffects := gateway(trustedAgent(tenantA, fx.AgentID))
	userGW, userEffects := gateway(trustedUser(tenantA, fx.Alice, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW))

	sawApprove := false
	for i, c := range fx.Cases {
		t.Run(c.Name, func(t *testing.T) {
			gw, effects := agentGW, agentEffects
			env := delegatedEnvelope(fx.AgentID, c.Capability, c.Environment, fmt.Sprintf("risk-int-%d", i), fx.Alice)
			if c.Principal == "user" {
				gw, effects = userGW, userEffects
				env = envelopeDoc(c.Capability, c.Environment, "RISK_LEVEL_V1_LOW")
				env["principal"] = map[string]any{"id": fx.Alice, "type": "PRINCIPAL_TYPE_V1_USER"}
				env["idempotency_key"] = fmt.Sprintf("risk-int-%d", i)
			}
			// The caller asserts the lowest risk; the gateway must ignore it.
			env["risk"] = map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 0}
			beforeAudit := len(delegationAudit(t, db.admin, tenantA))
			beforeEvents := riskEvents(t, db, tenantA)
			beforeEffects := effects()
			derived = nil
			rec := post(t, gw, invocation(env, 1, c.Arguments, false))
			if c.Expect.Status == 200 {
				if rec.Code != 200 {
					t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
				}
			} else {
				assertErrorV1(t, rec, c.Expect.Status, c.Expect.Code)
			}
			if len(derived) != 1 || !reflect.DeepEqual(derived[0], c.Factors) {
				t.Fatalf("gateway derived factors %+v, fixture records %+v", derived, c.Factors)
			}
			if got := effects() - beforeEffects; got != c.Expect.SideEffects {
				t.Fatalf("side effects = %d, want %d", got, c.Expect.SideEffects)
			}
			if got := delegationAudit(t, db.admin, tenantA)[beforeAudit:]; strings.Join(got, ",") != strings.Join(c.Expect.Audit, ",") {
				t.Fatalf("audit = %v, want %v", got, c.Expect.Audit)
			}
			if got := riskEvents(t, db, tenantA) - beforeEvents; got != c.Expect.RiskEvents {
				t.Fatalf("risk.threshold_exceeded events = %d, want %d", got, c.Expect.RiskEvents)
			}
			if c.Capability == "payments.refund.execute" && c.Decision == "approve" {
				sawApprove = true
				// the approve band says why, with the score the gate computed (this
				// wiring has no explainer, so no breakdown); the caller-asserted score of 0 is
				// never echoed.
				want := []string{"reason=hitl_required", "risk_score=" + strconv.Itoa(c.Score)}
				if got := detailsOf(t, rec); !reflect.DeepEqual(got, want) {
					t.Fatalf("412 details = %q, want %q", got, want)
				}
			}
		})
	}
	if !sawApprove {
		t.Fatal("fixture has no refund.execute approve case")
	}

	// The deny event and its audit row commit in one transaction and carry no arguments.
	var sameTx bool
	if err := db.admin.QueryRow(`SELECT bool_and(a.xmin = o.xmin) FROM outbox_events o
		JOIN audit_events a ON a.tenant_id = o.tenant_id AND a.action = 'agp.tool.risk.threshold.exceeded' AND a.xmin = o.xmin
		WHERE o.tenant_id = $1 AND o.event_type = 'risk.threshold-exceeded'`, tenantA).Scan(&sameTx); err != nil || !sameTx {
		t.Fatalf("risk event not in its audit transaction: sameTx=%t err=%v", sameTx, err)
	}
	for _, payload := range outboxPayloads(t, db.admin, tenantA) {
		if strings.HasPrefix(payload, EventRiskThresholdExceeded+" ") && (strings.Contains(payload, "rf_100") || strings.Contains(payload, "amount_minor") || !strings.Contains(payload, `"score": "100"`) && !strings.Contains(payload, `"score":"100"`)) {
			t.Fatalf("risk event payload: %s", payload)
		}
	}
}

func riskEvents(t *testing.T, db *pgFixture, tenant string) int {
	t.Helper()
	var n int
	if err := db.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = 'risk.threshold-exceeded'`, tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
