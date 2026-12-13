//go:build integration

package decisionlog

import (
	"bytes"
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	tenantChain      = "01999999-0000-7000-8000-0000000000fb"
	tenantChainOther = "01999999-0000-7000-8000-0000000000fc"
)

// TestDecisionDetailShowsChainDiagnostics: the detail of a peer-call deny returns its
// chain_diagnostics, exactly as recorded, to the tenant's auditor (audit.read) and agent-owner (agent.manage); a
// policy row returns []; a reviewer gets 403; another tenant's auditor asking for the id gets 404; the list
// route's bytes are unchanged and never carry the field.
func TestDecisionDetailShowsChainDiagnostics(t *testing.T) {
	fx := mustFixture(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	tier := ChainLink{Position: 2, Kind: LinkPeerCall, ID: "01999999-0000-7000-8000-00000000c901", Result: ResultTier, HaveTier: "internal", NeedTier: "prod-write"}
	links := []ChainLink{{Position: 0, Kind: LinkRoot, ID: "01999999-0000-7000-8000-0000000000a0", Result: ResultOK},
		{Position: 1, Kind: LinkAgent, ID: "01999999-0000-7000-8000-0000000000f1", Result: ResultOK}, tier}
	peer := record(t, fx.app, tenantChain, at.Add(-2*time.Minute), Entry{Outcome: OutcomeDenied, Stage: "peer_call", Reason: "a2a_trust_tier",
		Capability: "github.pr.merge", ToolVersion: 1, Environment: "prod-saas", PrincipalType: PrincipalAgent, PolicyBundle: bundleV1, ChainDiagnostics: links})
	policyRow := record(t, fx.app, tenantChain, at.Add(-time.Minute), Entry{Outcome: OutcomeDenied, Stage: "policy", Reason: "policy_unmatched",
		Capability: "kb.search", ToolVersion: 1, Environment: "local", PrincipalType: PrincipalUser, PolicyBundle: bundleV1})

	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return at })))
	auditor := itContext(t, tenantChain, "auditor")
	listBefore := unitGet(handler, auditor, "/v1/policy-decisions")
	if listBefore.Code != http.StatusOK {
		t.Fatalf("list before = %d %s", listBefore.Code, listBefore.Body.String())
	}
	for _, role := range []string{"auditor", "agent-owner"} {
		got := getOK[DecisionDetail](t, handler, itContext(t, tenantChain, role), "/v1/policy-decisions/"+peer)
		if got.ID != peer || got.Stage != "peer_call" || !reflect.DeepEqual(got.ChainDiagnostics, links) {
			t.Fatalf("%s: detail %+v chain %+v", role, got.Decision, got.ChainDiagnostics)
		}
	}
	raw := unitGet(handler, auditor, "/v1/policy-decisions/"+peer).Body.String()
	for _, want := range []string{`"chain_diagnostics":[`, `"have_tier":"internal"`, `"need_tier":"prod-write"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("detail JSON lacks %s: %s", want, raw)
		}
	}
	plain := unitGet(handler, auditor, "/v1/policy-decisions/"+policyRow)
	if plain.Code != http.StatusOK || !strings.Contains(plain.Body.String(), `"chain_diagnostics":[]`) {
		t.Fatalf("policy row detail = %d %s", plain.Code, plain.Body.String())
	}
	assertError(t, unitGet(handler, itContext(t, tenantChain, "reviewer"), "/v1/policy-decisions/"+peer), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
	assertError(t, unitGet(handler, itContext(t, tenantChainOther, "auditor"), "/v1/policy-decisions/"+peer), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
	listAfter := unitGet(handler, auditor, "/v1/policy-decisions")
	if listAfter.Code != http.StatusOK || !bytes.Equal(listBefore.Body.Bytes(), listAfter.Body.Bytes()) {
		t.Fatalf("list changed after detail reads:\nbefore %s\nafter  %s", listBefore.Body.String(), listAfter.Body.String())
	}
	if strings.Contains(listAfter.Body.String(), "chain_diagnostics") || strings.Contains(listAfter.Body.String(), "need_tier") {
		t.Fatalf("the list carries chain_diagnostics: %s", listAfter.Body.String())
	}
	if page := getOK[Page](t, handler, auditor, "/v1/policy-decisions"); len(page.Items) != 2 {
		t.Fatalf("list items = %d, want 2", len(page.Items))
	}
}
