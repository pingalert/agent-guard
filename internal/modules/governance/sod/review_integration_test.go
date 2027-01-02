//go:build integration

package sod

// The single read's review and names against Postgres 18.6: what an approver is shown is the stored version, class,
// pinned definition, score, attributes and registration of the caller's tenant, read under row-level security. Every
// test uses tenants of its own.

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	rvTenantA = "01900000-0000-7000-8000-0000000079a1"
	rvTenantB = "01900000-0000-7000-8000-0000000079a2"
	rvTenantC = "01900000-0000-7000-8000-0000000079a3"
	rvTenantD = "01900000-0000-7000-8000-0000000079a4"
	rvTenantE = "01900000-0000-7000-8000-0000000079a5"
	rvServer  = "orders.mcp"
)

// seedBoundTool registers a tool bound to the MCP server rvServer of tenant.
func seedBoundTool(t *testing.T, fx *pgFixture, tenant, id, name string) string {
	t.Helper()
	for _, seed := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO mcp_servers (id, tenant_id, name, endpoint_ref, declared_tools, created_at, idempotency_key)
			VALUES (gen_random_uuid(), $1, $2, 'vault:orders', ARRAY[]::text[], now(), 'server-' || $2) ON CONFLICT DO NOTHING`, []any{tenant, rvServer}},
		{`INSERT INTO tools (id, tenant_id, name, description, mcp_server_ref, version, created_at, updated_at, idempotency_key)
			VALUES ($1, $2, $3, 'seeded', $4, 1, now(), now(), 'tool-' || $3)`, []any{id, tenant, name, rvServer}},
	} {
		if err := appExec(fx, tenant, seed.query, seed.args...); err != nil {
			t.Fatalf("seed bound tool %s: %v", name, err)
		}
	}
	return id
}

// seedPin pins a definition to a seeded version (whose description is d and schema an empty object schema).
func seedPin(t *testing.T, fx *pgFixture, tenant, toolID string, ordinal int, definition, digest string) {
	t.Helper()
	if err := appExec(fx, tenant, `INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition,
		definition_sha256, created_at) VALUES ($1, $2, $3, $4, $5::jsonb->>'name', $5::jsonb, $6, now())`,
		tenant, toolID, ordinal, rvServer, definition, digest); err != nil {
		t.Fatalf("seed pin %d: %v", ordinal, err)
	}
}

// reviewed reads one change request as an approver and returns the answer.
func (h *harness) reviewed(t *testing.T, tenant, id string) map[string]any {
	t.Helper()
	code, out := h.do(t, as(t, tenant, "change-approver", approver1), http.MethodGet, "/v1/change-requests/"+id, "")
	if _, present := out["review"]; code != http.StatusOK || !present {
		t.Fatalf("get %s = %d %v, want 200 with a review", id, code, out)
	}
	return out
}

func requireReview(t *testing.T, what string, got any, want string) {
	t.Helper()
	if !reflect.DeepEqual(got, decodeJSON(t, want)) {
		t.Fatalf("%s: review = %v, want %s", what, got, want)
	}
}

// TestToolClassificationReviewShowsPinnedDefinition: the review shows the version's class and state, the class before
// it (high and irreversible while that version is itself pending) and the pinned definition with its digest, score and
// quarantine; a pin without a kept score is scored; a tool without a pin has none, and a deleted tool no review.
func TestToolClassificationReviewShowsPinnedDefinition(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := rvTenantA
	digest := func(hex string) string { return "sha256:" + strings.Repeat(hex, 32) }
	definition := `{"name": "find", "description": "d", "inputSchema": {"type": "object"}}`
	find := seedBoundTool(t, fx, tenant, "01900000-0000-7000-8000-000000007901", "orders.find")
	seedVersion(t, fx, tenant, find, 1, "declared", "high", "irreversible", author1)
	seedVersion(t, fx, tenant, find, 2, "held", "medium", "compensable", author1)
	seedPin(t, fx, tenant, find, 2, definition, digest("a1"))
	if err := appExec(fx, tenant, `INSERT INTO tool_version_mcp_scores (tenant_id, tool_id, ordinal, injection_score, injection_signals, injection_flagged,
		model_status, model_classifier, model_score, scored_at) VALUES ($1, $2, 2, 30, ARRAY['hidden_text'], false, 'scored', 'guard', 80, now())`, tenant, find); err != nil {
		t.Fatalf("seed score: %v", err)
	}
	second := h.create(t, tenant, "operator", operator1, KindToolClassification, classPayload("orders.find", 2, "medium", "compensable"), "")
	requireReview(t, "a pinned version the model flagged", h.reviewed(t, tenant, second)["review"], `{
		"version": {"base_risk": "medium", "reversibility": "compensable", "classification": "pending_classification"},
		"previous": {"tool_version": 1, "base_risk": "high", "reversibility": "irreversible"},
		"mcp": {"server": "orders.mcp", "name": "find", "digest": "`+digest("a1")+`", "definition": `+definition+`,
			"injection": {"score": 30, "signals": ["hidden_text"], "flagged": true}, "quarantined_at": null}}`)

	// Version 3 follows a pending version and pins without a kept score; the gateway quarantined it.
	seedVersion(t, fx, tenant, find, 3, "held", "low", "reversible", author1)
	seedPin(t, fx, tenant, find, 3, definition, digest("a2"))
	if err := appExec(fx, tenant, `INSERT INTO mcp_tool_quarantines (tenant_id, tool_id, ordinal, observed_sha256, request_id, quarantined_at)
		VALUES ($1, $2, 3, $3, gen_random_uuid(), '2026-12-30T10:00:00Z')`, tenant, find, digest("a3")); err != nil {
		t.Fatalf("seed quarantine: %v", err)
	}
	third := h.create(t, tenant, "operator", operator1, KindToolClassification, classPayload("orders.find", 3, "low", "reversible"), "")
	after := func(risk, reversibility string) string {
		return `{"version": {"base_risk": "low", "reversibility": "reversible", "classification": "pending_classification"},
			"previous": {"tool_version": 2, "base_risk": "` + risk + `", "reversibility": "` + reversibility + `"},
			"mcp": {"server": "orders.mcp", "name": "find", "digest": "` + digest("a2") + `", "definition": ` + definition + `,
			"injection": {"score": 0, "signals": [], "flagged": false}, "quarantined_at": "2026-12-30T10:00:00Z"}}`
	}
	requireReview(t, "after a pending version", h.reviewed(t, tenant, third)["review"], after("high", "irreversible"))
	h.mustApprove(t, tenant, second)
	if outcome := h.execute(t, tenant, second); outcome != ExecExecuted {
		t.Fatalf("execute = %s", outcome)
	}
	requireReview(t, "after an approved version", h.reviewed(t, tenant, third)["review"], after("medium", "compensable"))
	version, _ := h.reviewed(t, tenant, second)["review"].(map[string]any)["version"].(map[string]any)
	if version["classification"] != "approved" {
		t.Fatalf("the approved version is shown as %v, want approved", version)
	}

	plain := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007902", "orders.plain")
	seedVersion(t, fx, tenant, plain, 1, "held", "low", "reversible", author1)
	id := h.create(t, tenant, "operator", operator1, KindToolClassification, classPayload("orders.plain", 1, "low", "reversible"), "")
	requireReview(t, "a first version without a pin", h.reviewed(t, tenant, id)["review"],
		`{"version": {"base_risk": "low", "reversibility": "reversible", "classification": "pending_classification"}, "previous": null, "mcp": null}`)
	softDelete(t, fx, plain)
	requireReview(t, "a deleted tool", h.reviewed(t, tenant, id)["review"], `null`)
}

// TestToolAttributesReviewShowsCurrent: the review shows no current attributes while they are unset, and the approved
// ones with their revision afterwards; a deleted tool has no review.
func TestToolAttributesReviewShowsCurrent(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := rvTenantB
	fetch := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007911", "repo.fetch_url")
	seedVersion(t, fx, tenant, fetch, 1, "declared", "high", "irreversible", author1)
	first := h.mustFileAttrs(t, tenant, taAttrs{tool: "repo.fetch_url", version: 1, class: "internal", ingests: true, schema: `{"type":"object"}`})
	requireReview(t, "unset", h.reviewed(t, tenant, first)["review"], `{"current": null}`)
	h.mustApprove(t, tenant, first)
	h.mustExecute(t, tenant, first, ExecExecuted)
	second := h.mustFileAttrs(t, tenant, taAttrs{tool: "repo.fetch_url", version: 1, class: "confidential", reads: true, base: 1})
	requireReview(t, "revision 1", h.reviewed(t, tenant, second)["review"], `{"current": {"output_classification": "internal", "reads_private_data": false,
		"ingests_untrusted_content": true, "external_egress": false, "output_schema": {"type": "object"}, "revision": 1}}`)
	softDelete(t, fx, fetch)
	requireReview(t, "a deleted tool", h.reviewed(t, tenant, second)["review"], `null`)
}

// TestTrustedIssuerReviewShowsCurrent: the review shows no registration for a new name and the registered one, with
// its revision, for a replacement or a removal.
func TestTrustedIssuerReviewShowsCurrent(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := rvTenantC
	agent := seedTIAgent(t, fx, tenant)
	id := h.approveTI(t, tenant, tiPayload("ci", "https://github.com/acme-rv", map[string]any{tiSubject: agent}))
	requireReview(t, "a new name", h.reviewed(t, tenant, id)["review"], `{"current": null}`)
	if outcome := h.executeTI(t, tenant, id); outcome != ExecExecuted {
		t.Fatalf("execute = %s", outcome)
	}
	remove := h.create(t, tenant, "admin", admin1, KindTrustedIssuer, map[string]any{"action": "remove", "name": "ci", "base_revision": 1}, "")
	out := h.reviewed(t, tenant, remove)
	requireReview(t, "a removal", out["review"], `{"current": {"name": "ci", "issuer": "https://idp.example.com/ci", "audience": "https://github.com/acme-rv",
		"jwks_uri": "https://idp.example.com/ci/keys", "agent_claim": "sub", "max_lifetime_seconds": 900, "subjects": {"`+tiSubject+`": "`+agent+`"}, "revision": 1}}`)
	if names, _ := out["names"].(map[string]any); names[agent] != "ti-agent-"+agent {
		t.Fatalf("names = %v, want the agent the registration maps to", names)
	}
}

// TestReviewAndNamesAreTenantScoped: two tenants hold a tool and an issuer of one name; each reads its own, and the
// names of a request never include a person or agent of the other tenant, nor a login stored as a display name.
func TestReviewAndNamesAreTenantScoped(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	mine, other := rvTenantD, rvTenantE
	const maker, foreign = "01900000-0000-7000-8000-0000000079b1", "01900000-0000-7000-8000-0000000079b2"
	for _, person := range [][]any{{maker, mine, "Olivia Park"}, {foreign, other, "Someone Else"}} {
		if _, err := fx.admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active)
			VALUES ($1::uuid, $2, $1::text, 'user', $1::text, $3, true)`, person...); err != nil {
			t.Fatalf("seed principal: %v", err)
		}
	}
	otherTool := seedTool(t, fx, other, "01900000-0000-7000-8000-000000007921", "scoped.tool")
	seedVersion(t, fx, other, otherTool, 1, "declared", "high", "irreversible", author1)
	seedVersion(t, fx, other, otherTool, 2, "held", "low", "reversible", author1)
	myTool := seedTool(t, fx, mine, "01900000-0000-7000-8000-000000007922", "scoped.tool")
	seedVersion(t, fx, mine, myTool, 1, "held", "low", "reversible", author1)
	id := h.create(t, mine, "operator", maker, KindToolClassification, classPayload("scoped.tool", 1, "low", "reversible"), "")
	if code, out := h.decide(t, mine, "change-approver", foreign, id, "approve"); code != http.StatusOK {
		t.Fatalf("approve = %d %v", code, out)
	}
	out := h.reviewed(t, mine, id)
	if review, _ := out["review"].(map[string]any); review == nil || review["previous"] != nil {
		t.Fatalf("review = %v, want this tenant's first version", out["review"])
	}
	if want := map[string]any{maker: "Olivia Park"}; !reflect.DeepEqual(out["names"], want) {
		t.Fatalf("names = %v, want %v and nothing of the other tenant", out["names"], want)
	}
	code, page := h.do(t, as(t, mine, "auditor", auditor1), http.MethodGet, "/v1/change-requests", "")
	if want := map[string]any{maker: "Olivia Park"}; code != http.StatusOK || !reflect.DeepEqual(page["names"], want) {
		t.Fatalf("list = %d names %v, want %v", code, page["names"], want)
	}

	for _, person := range [][]any{{"01900000-0000-7000-8000-0000000079b3", mine, "sam.reed", "Sam.Reed"},
		{"01900000-0000-7000-8000-0000000079b4", mine, "new.name@example.com", "old.name@example.com"}} {
		if _, err := fx.admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active)
			VALUES ($1::uuid, $2, $1::text, 'user', $3, $4, true)`, person...); err != nil {
			t.Fatalf("seed principal: %v", err)
		}
		kill := h.create(t, mine, "operator", person[0].(string), KindKillRecovery, validPayload(KindKillRecovery, time.Now()), "")
		if names := h.reviewed(t, mine, kill)["names"]; !reflect.DeepEqual(names, map[string]any{}) {
			t.Fatalf("names = %v, want no login name", names)
		}
	}

	theirs := seedTIAgent(t, fx, other)
	h.registerTI(t, other, tiPayload("scoped", "https://github.com/scoped-other", map[string]any{tiSubject: theirs}))
	issuer := h.create(t, mine, "admin", admin1, KindTrustedIssuer, tiPayload("scoped", "https://github.com/scoped-mine", map[string]any{tiSubject: seedTIAgent(t, fx, mine)}), "")
	requireReview(t, "another tenant's registration of the name", h.reviewed(t, mine, issuer)["review"], `{"current": null}`)
}
