//go:build integration

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// integration (the gateway half): the process assembled as main assembles it, in
// local with the local issuer's public key file and the HITL approval gate (the real hitl
// Tokens over Valkey 9.1.2), against Postgres 18.6. The risk gate, its production explainer
// and fail-closed risk context, the delegation checker and the identity gate are the
// installed ones; the only doubles are the limiter (allow) and the executor (a fixed output).
//
//   - an agent's call in the approve band is 412 and says why: the reason, the score and the
//     breakdown the risk gate computed (C3);
//   - the worker's resume (hitl.HTTPGateway with hitl.LocalResumeAuthorizer, the code
//     cmd/worker-temporal runs) carries a 60 s SVID minted for the stored requester plus the
//     one-shot capability token: the call executes once and the output comes back (C4, C5);
//   - without the minted credential the same resume is 401 (the worker of before);
//   - a credential minted for any other agent, or another tenant, cannot resume this call.

type fixedOutputExecutor struct{ calls atomic.Int64 }

// resumeOutput is what the executor returns; the gateway's sanitizer re-encodes it (sorted
// keys), and that canonical form, resumeOutputOnTheWire, is what the response carries.
const (
	resumeOutput          = `{"customer_id":"cus_42","plan":"team","balance_micros":1250000}`
	resumeOutputOnTheWire = `{"balance_micros":1250000,"customer_id":"cus_42","plan":"team"}`
)

func (e *fixedOutputExecutor) Execute(context.Context, toolgw.Call) (toolgw.Result, error) {
	e.calls.Add(1)
	return toolgw.Result{Output: json.RawMessage(resumeOutput)}, nil
}

func TestLocalIssuerApprovalResume(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	other := seedC2Agent(t, fx.app, c2Tenant)
	grant := seedC2Grant(t, fx.app, c2Tenant, c2Alice, agent, "", 1, []string{"dataset.read"})
	seedC2Grant(t, fx.app, c2Tenant, c2Alice, other, "", 1, []string{"dataset.read"})
	addr, password, _ := startHITLValkey(t)

	keys := newLocalIssuerKeys(t)
	localIssuerEnv(t, keys)
	var secretDir string
	hitlConfigure(addr, password, &secretDir)(t)
	t.Setenv("TOOLGW_DATABASE_URL", fx.dsn)
	t.Setenv("TOOLGW_POLICY_FILE", writeTemp(t, "authz.rego", []byte(c2Policy)))
	proc := mustBoot(t, bootOptions{Gates: gateOptions{Registrars: toolgwRegistrars()}})
	executor := &fixedOutputExecutor{}
	t.Cleanup(func() {
		_ = toolgw.RegisterExecutor(toolgw.InprocStub{})
		_ = toolgw.RegisterA2APack(func(context.Context) bool { return false })
		_ = toolgw.RegisterHybridPack(func(context.Context) bool { return false })
	})
	if err := toolgw.RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	if err := toolgw.RegisterLimiter(itAllowLimiter{}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(proc.Handler)
	t.Cleanup(server.Close)
	h := &c2Harness{fx: fx, proc: proc, url: server.URL}
	tokens := controlAPITokens(t, secretDir, addr, password)

	// 1. The agent's own call, with the token cmd/local-svid mints for the gateway.
	agentToken := keys.mint(t, c2Tenant, agent, 10*time.Minute)
	code, body := h.invoke(t, c2Envelope(c2Tenant, agent, "dataset.read", "resume-refused", nil, c2Alice), bearer(agentToken))
	if code != http.StatusPreconditionFailed {
		t.Fatalf("approve band = %d %s, want 412", code, body)
	}
	var refused struct {
		Code    string   `json:"code"`
		Message string   `json:"message"`
		Details []string `json:"details"`
	}
	if err := json.Unmarshal([]byte(body), &refused); err != nil {
		t.Fatal(err)
	}
	// low (12) + local (0) + worst-case blast 5 (40) + reversible (0) + trust 0 (20) + chain depth 2 (16).
	wantDetails := []string{"reason=hitl_required", "risk_score=88",
		`risk_breakdown=[{"factor":"base_risk","points":12},{"factor":"environment","points":0},{"factor":"blast_radius","points":40},` +
			`{"factor":"reversibility","points":0},{"factor":"trust","points":20},{"factor":"chain_depth","points":16},{"factor":"labels","points":0}]`}
	if refused.Code != "ERROR_CODE_V1_FAILED_PRECONDITION" || refused.Message != "failed precondition" || !reflect.DeepEqual(refused.Details, wantDetails) {
		t.Fatalf("412 body = %s\nwant details %q", body, wantDetails)
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.invoke:denied:hitl_required" || executor.calls.Load() != 0 {
		t.Fatalf("after the 412: audit %s, executions %d", got, executor.calls.Load())
	}
	// A 403 from the same process says nothing.
	code, body = h.invoke(t, c2Envelope(c2Tenant, agent, "dataset.denied", "resume-denied", nil, c2Alice), bearer(agentToken))
	if code != http.StatusForbidden || !strings.Contains(body, `"details":[]`) || strings.Contains(body, "reason=") {
		t.Fatalf("403 body = %d %s", code, body)
	}

	// 2. The worker's resume client.
	td := spiffeid.RequireTrustDomainFromString(testTD)
	authorize, err := hitl.LocalResumeAuthorizer("local", td, localIssuerName, keys.private, nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := hitl.NewHTTPGateway(server.URL+invokePath, nil, func(*http.Request) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	worker := plain.WithSubjectAuthorizer(authorize)
	invocation := func(key string) []byte {
		raw, err := json.Marshal(map[string]any{"envelope": c2Envelope(c2Tenant, agent, "dataset.read", key, nil, c2Alice), "tool_version": 1,
			"arguments": c2Args, "dry_run": false})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	requester := hitl.ResumeSubject{TenantID: c2Tenant, PrincipalID: agent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		RequesterPrincipalID: agent, RequesterPrincipalType: "agent"}
	resume := func(gw *hitl.HTTPGateway, subject hitl.ResumeSubject, key, capability string) hitl.GatewayResponse {
		t.Helper()
		response, err := gw.Resume(context.Background(), hitl.ResumeCall{Subject: subject, Invocation: invocation(key), Token: capability})
		if err != nil {
			t.Fatal(err)
		}
		return response
	}

	// Without the minted credential (the worker of before): 401, nothing audited or run.
	approvalID := itNewUUID(t)
	capability, _, err := tokens.Mint(context.Background(), approvalID, c2Binding(agent, "dataset.read"))
	if err != nil {
		t.Fatal(err)
	}
	if response := resume(plain, requester, "resume-plain-worker", capability); response.Status != http.StatusUnauthorized {
		t.Fatalf("resume without an agent credential = %d, want 401", response.Status)
	}
	// A credential for another agent, or the same agent id in another tenant, with the stored
	// envelope of this one: refused by the gateway's own binding, before the token is spent.
	if response := resume(worker, hitl.ResumeSubject{TenantID: c2Tenant, PrincipalID: other, PrincipalType: requester.PrincipalType, RequesterPrincipalID: other, RequesterPrincipalType: requester.RequesterPrincipalType}, "resume-other-agent", capability); response.Status != http.StatusForbidden {
		t.Fatalf("resume as another agent = %d, want 403", response.Status)
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.invoke:denied:principal_mismatch" {
		t.Fatalf("audit after a resume as another agent = %s", got)
	}
	if response := resume(worker, hitl.ResumeSubject{TenantID: "01999999-0000-7000-8000-000000000c2f", PrincipalID: agent, PrincipalType: requester.PrincipalType, RequesterPrincipalID: agent, RequesterPrincipalType: requester.RequesterPrincipalType}, "resume-other-tenant", capability); response.Status != http.StatusNotFound {
		t.Fatalf("resume as another tenant = %d, want 404", response.Status)
	}
	// The minted credential alone is not an approval: an empty capability header is refused.
	if response := resume(worker, requester, "resume-svid-only", ""); response.Status != http.StatusForbidden {
		t.Fatalf("resume with the credential and no approval = %d, want 403", response.Status)
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.invoke:denied:approval_invalid" {
		t.Fatalf("audit after a resume without an approval = %s", got)
	}
	if executor.calls.Load() != 0 {
		t.Fatalf("a refused resume executed: %d", executor.calls.Load())
	}

	// The real resume: the requester's minted credential and the still unused capability token.
	response := resume(worker, requester, "resume-approved", capability)
	if response.Status != http.StatusOK || response.Truncated {
		t.Fatalf("resume = %d %s", response.Status, response.Body)
	}
	var invoked struct {
		Capability string          `json:"capability"`
		DryRun     bool            `json:"dry_run"`
		Output     json.RawMessage `json:"output"`
	}
	if err = json.Unmarshal(response.Body, &invoked); err != nil || invoked.Capability != "dataset.read" || invoked.DryRun || string(invoked.Output) != resumeOutputOnTheWire {
		t.Fatalf("resume body = %s (%v)", response.Body, err)
	}
	// The output bytes the worker stores are the bytes the gateway digested for its own
	// agp.tool.execute row, so the two audit trails name the same output.
	var audited string
	if err = fx.admin.QueryRow(`SELECT payload_redacted->>'output_sha256' FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.execute'
		ORDER BY sequence DESC LIMIT 1`, c2Tenant).Scan(&audited); err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(invoked.Output); audited != hex.EncodeToString(sum[:]) {
		t.Fatalf("gateway audit output_sha256 = %s, the response output hashes to %s", audited, hex.EncodeToString(sum[:]))
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.execute:success:executed" || executor.calls.Load() != 1 {
		t.Fatalf("after the resume: audit %s, executions %d", got, executor.calls.Load())
	}
	// One shot: the same capability token again is refused.
	if response = resume(worker, requester, "resume-again", capability); response.Status != http.StatusForbidden || executor.calls.Load() != 1 {
		t.Fatalf("second resume = %d, executions %d", response.Status, executor.calls.Load())
	}
	if text := h.auditText(t, c2Tenant); strings.Contains(text, capability) || strings.Contains(text, "eyJ") {
		t.Fatal("a token reached the audit trail")
	}

	// the decision log of the same calls, written by the process as main assembles it
	// (the real hitl Tokens behind hitlRedeemer). The hold names the score and the grant; the
	// resumed call is the approval's, by the id in the verified token; no refused resume names
	// an approval, and a resume with another agent's credential is recorded as that agent's.
	rows, err := fx.admin.Query(`SELECT d.outcome || ':' || d.stage || ':' || d.reason, coalesce(d.agent_id::text, ''), coalesce(d.risk_score::text, ''),
		coalesce(d.risk_decision, ''), coalesce(d.delegation_id::text, ''), coalesce(d.approval_id::text, '')
		FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id AND e.tenant_id = d.tenant_id AND e.xmin = d.xmin
		WHERE d.tenant_id = $1 ORDER BY e.sequence`, c2Tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var decisions [][6]string
	for rows.Next() {
		var d [6]string
		if err = rows.Scan(&d[0], &d[1], &d[2], &d[3], &d[4], &d[5]); err != nil {
			t.Fatal(err)
		}
		decisions = append(decisions, d)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	wantDecisions := [][6]string{
		{"denied:risk:hitl_required", agent, "88", "approve", grant, ""},
		{"denied:policy:policy_unmatched", agent, "", "", "", ""},
		{"denied:identity:principal_mismatch", other, "", "", "", ""},
		{"denied:approval:approval_invalid", agent, "88", "approve", grant, ""},
		{"allowed:approval:policy_allow", agent, "88", "approve", grant, approvalID},
		{"denied:approval:approval_reused", agent, "88", "approve", grant, ""},
	}
	if !reflect.DeepEqual(decisions, wantDecisions) {
		t.Fatalf("decision rows\n got %v\nwant %v", decisions, wantDecisions)
	}
	if text := h.auditText(t, c2Tenant); strings.Contains(text, approvalID) || strings.Contains(text, grant) {
		t.Fatal("a decision-log id reached the audit trail")
	}
}
