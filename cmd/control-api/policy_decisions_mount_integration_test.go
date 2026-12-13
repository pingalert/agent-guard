//go:build integration

// the policy decision log through the composed control API against PostgreSQL and
// Valkey (Testcontainers). The decision is written by the Tool Gateway's own recorder, as
// tool-gw composes it, and read back through the human chain.

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// TestPolicyDecisionsMounted: both routes are served behind the chain under pack agp.policy
// (401 anonymous, 403 without audit.read or agent.manage, 404 with the pack off, 400 for a bad
// parameter); an entitled admin reads the decision the gateway recorded; each successful read
// appends one audit.read row; another tenant's rows are never returned.
func TestPolicyDecisionsMounted(t *testing.T) {
	fx := newCompFx(t, false)
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	newID := func() string {
		id, err := types.NewUUIDv7()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const bundle = "demo-authz-v1@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	requestID := newID()
	if err = (toolgw.PostgresRecorder{DB: fx.app}).Record(ctx, toolgw.AuditRecord{RequestID: requestID, ActionID: newID(), PrincipalID: principalA,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "d16a-mount-1", Capability: "crm.export", ToolVersion: 1,
		Environment: "local", Outcome: "denied", Reason: "policy_unmatched", PolicyBundle: bundle, EnvelopeSHA256: strings.Repeat("a", 64),
		Decision: toolgw.DecisionFacts{Stage: toolgw.StagePolicy, PrincipalType: decisionlog.PrincipalUser, Reasons: []string{"unmatched"}}}); err != nil {
		t.Fatalf("gateway record: %v", err)
	}

	const list, summary = "/v1/policy-decisions", "/v1/policy-decisions/summary?group_by=reason,outcome"
	for _, path := range []string{list, summary} {
		if got := fx.call(t, http.MethodGet, path, "", "", "", ""); got.code != http.StatusUnauthorized {
			t.Errorf("anonymous %s = %d %s", path, got.code, got.body)
		}
		if got := fx.call(t, http.MethodGet, path, "", sessReviewer, "", ""); got.code != http.StatusForbidden {
			t.Errorf("reviewer %s = %d %s", path, got.code, got.body)
		}
		// Tenant B is not entitled to agp.policy: the same 404 as an unknown route.
		if got := fx.call(t, http.MethodGet, path, "", sessB, "", ""); got.code != http.StatusNotFound || !strings.Contains(got.body, "ERROR_CODE_V1_NOT_FOUND") {
			t.Errorf("pack-off %s = %d %s", path, got.code, got.body)
		}
	}
	for _, path := range []string{list + "?outcome=nope", list + "?limit=201", "/v1/policy-decisions/summary", "/v1/policy-decisions/summary?group_by=tool_version"} {
		if got := fx.call(t, http.MethodGet, path, "", sessionA, "", ""); got.code != http.StatusBadRequest || !strings.Contains(got.body, "ERROR_CODE_V1_INVALID_ARGUMENT") {
			t.Errorf("%s = %d %s", path, got.code, got.body)
		}
	}
	if n := fx.countRows(t, `SELECT count(*) FROM audit_events WHERE action = 'audit.read' AND resource LIKE 'policy_decisions%'`); n != 0 {
		t.Fatalf("refused reads appended %d audit rows", n)
	}

	got := fx.call(t, http.MethodGet, list+"?outcome=denied&capability=crm.export", "", sessionA, "", "")
	var page decisionlog.Page
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &page) != nil || len(page.Items) != 1 || page.NextCursor != nil {
		t.Fatalf("list = %d %s", got.code, got.body)
	}
	if d := page.Items[0]; d.Outcome != "denied" || d.Stage != "policy" || d.Reason != "policy_unmatched" || len(d.Reasons) != 1 || d.Reasons[0] != "unmatched" ||
		d.Capability != "crm.export" || d.PrincipalType != "user" || d.PolicyBundle != bundle || d.RequestID != requestID || d.AgentID != nil || d.RiskScore != nil ||
		d.AuditEventID == "" {
		t.Fatalf("decision = %+v", d)
	}
	got = fx.call(t, http.MethodGet, summary, "", sessionA, "", "")
	var counts decisionlog.Summary
	if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &counts) != nil || counts.Total != 1 || len(counts.Groups) != 1 || counts.Groups[0].Denied != 1 ||
		*counts.Groups[0].Keys["reason"] != "policy_unmatched" || *counts.Groups[0].Keys["outcome"] != "denied" {
		t.Fatalf("summary = %d %s", got.code, got.body)
	}
	for resource, want := range map[string]int{"policy_decisions": 1, "policy_decisions_summary": 1} {
		if n := fx.countRows(t, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'audit.read' AND resource = $2 AND outcome = 'allowed'`, tenantA, resource); n != want {
			t.Errorf("audit.read rows on %s = %d, want %d", resource, n, want)
		}
	}
	// The detail route answers the row's own tenant; a reviewer and another tenant do not get it.
	detail := "/v1/policy-decisions/" + page.Items[0].ID
	if got := fx.call(t, http.MethodGet, detail, "", sessionA, "", ""); got.code != http.StatusOK || !strings.Contains(got.body, `"history":[]`) {
		t.Errorf("detail = %d %s", got.code, got.body)
	}
	if got := fx.call(t, http.MethodGet, detail, "", sessReviewer, "", ""); got.code != http.StatusForbidden {
		t.Errorf("reviewer detail = %d %s", got.code, got.body)
	}
	if got := fx.call(t, http.MethodGet, detail, "", sessB, "", ""); got.code != http.StatusNotFound {
		t.Errorf("tenant B detail = %d %s", got.code, got.body)
	}
	// Only GET exists under the prefix.
	for _, probe := range []struct{ method, path string }{{http.MethodPost, detail}, {http.MethodPost, list}, {http.MethodDelete, list}} {
		if got := fx.call(t, probe.method, probe.path, "", sessionA, csrfA, "d16a-probe"); got.code != http.StatusNotFound && got.code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d %s", probe.method, probe.path, got.code, got.body)
		}
	}
	// The pack is listed for the entitled tenant (the decisions page asks for it).
	if packs := fx.call(t, http.MethodGet, "/api/v1/packs", "", sessionA, "", ""); packs.code != http.StatusOK || !strings.Contains(packs.body, `"agp.policy"`) {
		t.Fatalf("packs = %d %s", packs.code, packs.body)
	}
	if packs := fx.call(t, http.MethodGet, "/api/v1/packs", "", sessB, "", ""); strings.Contains(packs.body, `"agp.policy"`) {
		t.Fatalf("tenant B lists agp.policy: %s", packs.body)
	}
}
