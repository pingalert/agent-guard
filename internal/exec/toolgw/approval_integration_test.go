//go:build integration

package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// integration: the HITL ApprovalGate in front of the real Postgres
// pipeline (governance migrations, capability registry, delegation checker, the real
// risk_map.rego with the refund fixture score, the Postgres audit chain). The token
// redeemer is a one-shot in-memory fake keyed on the exact binding (internal/exec may not
// import internal/modules; the real Valkey-backed redeemer runs in
// internal/modules/governance/hitl TestApproveResumesRun).

type memRedeemer struct {
	mu       sync.Mutex
	bindings map[string]TokenBinding
	used     map[string]bool
}

func (m *memRedeemer) Redeem(_ context.Context, token string, b TokenBinding) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want, ok := m.bindings[token]
	switch {
	case !ok:
		return "approval_invalid", nil
	case !reflect.DeepEqual(want, b):
		return "approval_mismatch", nil
	case m.used[token]:
		return "approval_reused", nil
	}
	m.used[token] = true
	return "", nil
}

func TestApprovalGatePostgresRefund(t *testing.T) {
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
	approveCase := fx.Cases[0]
	if approveCase.Decision != "approve" {
		t.Fatalf("fixture case 0 is %s", approveCase.Decision)
	}
	riskGate := RiskGateHook{
		Scorer: func(f RiskFactors) int {
			if reflect.DeepEqual(f, approveCase.Factors) {
				return approveCase.Score
			}
			return -1
		},
		Map: loadRiskMap(t), Context: fixtureContext{byKey: map[string]RiskContext{approveCase.Capability + "@" + approveCase.Environment: approveCase.RiskContext}},
		Emitter: PostgresRiskEmitter{DB: db.app},
	}
	if err := InstallRiskGate(riskGate); err != nil {
		t.Fatal(err)
	}
	redeemer := &memRedeemer{bindings: map[string]TokenBinding{}, used: map[string]bool{}}
	if err := InstallApprovalGate(ApprovalGateHook{Risk: riskGate, Redeem: redeemer.Redeem}); err != nil {
		t.Fatal(err)
	}
	gw, executor, listener := newDelegationGateway(t, db, trustedAgent(tenantA, fx.AgentID), true)
	handler := WithApprovalToken(gw)
	effects := func() int64 { return executor.calls.Load() + listener.hits.Load() }

	call := func(key, token string) *httptest.ResponseRecorder {
		env := delegatedEnvelope(fx.AgentID, approveCase.Capability, approveCase.Environment, key, fx.Alice)
		raw, err := json.Marshal(invocation(env, 1, approveCase.Arguments, false))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", strings.NewReader(string(raw)))
		if token != "" {
			req.Header.Set(ApprovalTokenHeader, token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	last := func() string {
		audit := delegationAudit(t, db.admin, tenantA)
		return audit[len(audit)-1]
	}

	// No token: 412 hitl_required, audited in Postgres, nothing executes.
	assertErrorV1(t, call("hitl-int-1", ""), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if effects() != 0 || last() != "agp.tool.invoke:denied:hitl_required" {
		t.Fatalf("no token: effects=%d audit=%s", effects(), last())
	}
	// The approved token for exactly this call: executes once through the gateway.
	var compact bytes.Buffer
	if err := json.Compact(&compact, approveCase.Arguments); err != nil {
		t.Fatal(err)
	}
	redeemer.bindings["hitl1.approved.refund"] = TokenBinding{TenantID: tenantA, PrincipalID: fx.AgentID, ActionID: actionID,
		Capability: approveCase.Capability, ToolVersion: 1, ResourceType: "dataset", ResourceID: resourceID, Environment: approveCase.Environment,
		Arguments: compact.Bytes()}
	if rec := call("hitl-int-2", "hitl1.approved.refund"); rec.Code != 200 {
		t.Fatalf("approved token: %d %s", rec.Code, rec.Body.String())
	}
	executed := effects()
	if executed == 0 || last() != "agp.tool.execute:success:executed" {
		t.Fatalf("approved token: effects=%d audit=%s", executed, last())
	}
	// Reuse: 403 approval_reused, audited, no second execution.
	assertErrorV1(t, call("hitl-int-3", "hitl1.approved.refund"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if effects() != executed || last() != "agp.tool.invoke:denied:approval_reused" {
		t.Fatalf("reuse: effects=%d audit=%s", effects(), last())
	}
	// Forged: 403 approval_invalid, no execution; the audit trail never holds a token.
	assertErrorV1(t, call("hitl-int-4", "hitl1.forged.value"), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if effects() != executed || last() != "agp.tool.invoke:denied:approval_invalid" {
		t.Fatalf("forged: effects=%d audit=%s", effects(), last())
	}
	var leaks int
	if err := db.admin.QueryRow(`SELECT (SELECT count(*) FROM audit_events WHERE payload_redacted::text LIKE '%hitl1.%')
		+ (SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%hitl1.%')`).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatal(fmt.Sprintf("token material in audit/outbox: %d %v", leaks, err))
	}
}
