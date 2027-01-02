package hitl

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"gopkg.in/yaml.v3"
)

// Unit tests of the held-call view (no database): the facts an approver needs, composed by
// withView from what viewFactsOf reads, the consequence source wiring, the agreement of
// co_approvals_needed with the Tool Gateway's two-approver check, what the view never carries
// and the view's contract in api/openapi/platform-v1.yaml. The database reads, tenant RLS and
// every route's answer are in view_integration_test.go.

const (
	viewRequester = "01999999-0000-7000-8000-0000000000f7"
	viewOwner     = "01999999-0000-7000-8000-0000000000e1"
	viewOwnerTwo  = "01999999-0000-7000-8000-0000000000e2"
	viewCoOne     = "01999999-0000-7000-8000-0000000000c1"
	viewCoTwo     = "01999999-0000-7000-8000-0000000000c2"
	viewDecider   = "01999999-0000-7000-8000-0000000000d1"
	viewAgent     = "01999999-0000-7000-8000-0000000000a7"
	viewJTI       = "01999999-0000-7000-8000-00000000077a"
)

func viewRequest() ApprovalRequest {
	created := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	return ApprovalRequest{
		ID: "01999999-0000-7000-8000-00000000a001", TenantID: unitTenant, Kind: KindToolInvoke,
		AgentRunID: "01999999-0000-7000-8000-00000000e501", Capability: "payments.refund.execute", ToolVersion: 1,
		Resource: Resource{Type: "refund", ID: "01999999-0000-7000-8000-00000000d501"}, Environment: "staging",
		ArgsRef: "tenants/" + unitTenant + "/hitl/approvals/01999999-0000-7000-8000-00000000a001/invocation.json", ArgsSHA256: strings.Repeat("a", 64),
		RiskScore: 85, RiskBreakdown: []RiskFactor{{Factor: "base_risk", Points: 12}}, State: StatePending, RequesterPrincipalID: viewRequester,
		CreatedAt: created, ExpiresAt: created.Add(time.Hour), TokenState: TokenNone, ResumeState: ResumeWaiting,
	}
}

func flag(v bool) *bool { return &v }

// viewJSON marshals a view as the handler does and decodes it into a generic object.
func viewJSON(t *testing.T, v ApprovalRequest) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err = json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCoApprovalsNeededMatchesGatewayCheck is the shared case table: for each set of owners and
// recorded co-approvers, co_approvals_needed is what the table says, and it agrees with
// makerCheckerSatisfied, the test MakerCheckerLookup.Decision applies at resume.
//   - Pending: needed 0 means one fresh qualifying approver deciding satisfies the gateway; needed
//     n > 0 means no single decider does (not the requester, an owner, a co-approver or a fresh
//     approver), and n more fresh co-approvals then make it 0 and satisfy it.
//   - Approved: the recorded decider is judged; needed 0 exactly when the gateway check holds.
func TestCoApprovalsNeededMatchesGatewayCheck(t *testing.T) {
	cases := []struct {
		name    string
		state   string
		decider string
		owners  []string
		co      []string
		needed  int
	}{
		{"no co-approval", StatePending, "", []string{viewOwner}, nil, 1},
		{"one qualifying co-approval", StatePending, "", []string{viewOwner}, []string{viewCoOne}, 0},
		{"two qualifying co-approvals", StatePending, "", []string{viewOwner}, []string{viewCoOne, viewCoTwo}, 0},
		{"the owner co-approved (re-sponsored since)", StatePending, "", []string{viewOwner}, []string{viewOwner}, 1},
		{"the second owner co-approved", StatePending, "", []string{viewOwner, viewOwnerTwo}, []string{viewOwnerTwo}, 1},
		{"the requester is listed", StatePending, "", []string{viewOwner}, []string{viewRequester}, 1},
		{"one co-approver twice, other case", StatePending, "", []string{viewOwner}, []string{viewCoOne, strings.ToUpper(viewCoOne)}, 0},
		{"an empty id", StatePending, "", []string{viewOwner}, []string{""}, 1},
		{"no owners recorded", StatePending, "", nil, nil, 1},
		{"approved by a co-approver", StateApproved, viewCoOne, []string{viewOwner}, []string{viewCoOne}, 1},
		{"approved by an owner", StateApproved, viewOwner, []string{viewOwner}, []string{viewCoOne}, 1},
		{"approved by a fresh decider with one qualifying co-approval", StateApproved, viewDecider, []string{viewOwner}, []string{viewCoOne}, 0},
		{"approved with none", StateApproved, viewDecider, []string{viewOwner}, nil, 1},
		{"approved by the owner with none", StateApproved, viewOwner, []string{viewOwner}, nil, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			needed := coApprovalsNeeded(flag(true), c.state, viewRequester, c.owners, c.co, c.decider)
			if needed != c.needed {
				t.Fatalf("co_approvals_needed = %d, want %d", needed, c.needed)
			}
			if c.state == StateApproved {
				if got := makerCheckerSatisfied(viewRequester, c.owners, c.co, c.decider); got != (needed == 0) {
					t.Fatalf("gateway check with the recorded decider = %v, but the view says %d needed", got, needed)
				}
			} else {
				if got := makerCheckerSatisfied(viewRequester, c.owners, c.co, viewDecider); got != (needed == 0) {
					t.Fatalf("gateway check with a fresh decider = %v, but the view says %d co-approvals needed", got, needed)
				}
				if needed > 0 {
					deciders := append([]string{viewRequester, viewDecider}, c.owners...)
					deciders = append(deciders, c.co...)
					for _, d := range deciders {
						if makerCheckerSatisfied(viewRequester, c.owners, c.co, d) {
							t.Fatalf("gateway check satisfied with decider %q while the view says %d co-approvals needed", d, needed)
						}
					}
					more := slices.Clone(c.co)
					for i := range needed {
						more = append(more, fmt.Sprintf("01999999-0000-7000-8000-0000000001%02d", i))
					}
					if after := coApprovalsNeeded(flag(true), c.state, viewRequester, c.owners, more, ""); after != 0 {
						t.Fatalf("after %d more co-approvals the view needs %d", needed, after)
					}
					if !makerCheckerSatisfied(viewRequester, c.owners, more, viewDecider) {
						t.Fatalf("after %d more co-approvals the gateway check still fails", needed)
					}
				}
			}
			for _, high := range []*bool{nil, flag(false)} {
				if got := coApprovalsNeeded(high, c.state, viewRequester, c.owners, c.co, c.decider); got != 0 {
					t.Fatalf("high_consequence %v needs %d co-approvals, want 0", high, got)
				}
			}
		})
	}
}

// TestViewForAgentHidesCoApprovers: an agent reading its own request gets [] co-approver ids and
// keeps the flag and the count; a person gets the view unchanged.
func TestViewForAgentHidesCoApprovers(t *testing.T) {
	view := withView(viewRequest(), viewFacts{agentID: viewAgent, agentName: "refund-agent", owners: owners{ids: []string{viewOwner}},
		coApprovers: []string{viewCoOne}}, flag(true))
	agent := viewJSON(t, viewFor(Actor{PrincipalID: viewRequester, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT}, view))
	if co, ok := agent["co_approver_principal_ids"].([]any); !ok || len(co) != 0 {
		t.Fatalf("agent caller: co_approver_principal_ids = %#v, want []", agent["co_approver_principal_ids"])
	}
	if agent["high_consequence"] != true || agent["co_approvals_needed"] != float64(0) || agent["agent_id"] != viewAgent {
		t.Fatalf("agent caller lost other facts: %v %v %v", agent["high_consequence"], agent["co_approvals_needed"], agent["agent_id"])
	}
	person := viewFor(Actor{PrincipalID: viewDecider, Role: "operator"}, view)
	if !slices.Equal(person.CoApproverPrincipalIDs, []string{viewCoOne}) {
		t.Fatalf("person caller: co-approvers %v, want [%s]", person.CoApproverPrincipalIDs, viewCoOne)
	}
}

// TestViewCarriesRunAgent: the run's agent is named by id and name; a run with no row in the
// request's tenant gives null for both, and no co-approval gives [] (never null).
func TestViewCarriesRunAgent(t *testing.T) {
	got := viewJSON(t, withView(viewRequest(), viewFacts{agentID: viewAgent, agentName: "refund-agent"}, nil))
	if got["agent_id"] != viewAgent || got["agent_name"] != "refund-agent" {
		t.Fatalf("view agent = %v %v, want %s refund-agent", got["agent_id"], got["agent_name"], viewAgent)
	}
	none := viewJSON(t, withView(viewRequest(), viewFacts{}, nil))
	for _, key := range []string{"agent_id", "agent_name"} {
		if value, ok := none[key]; !ok || value != nil {
			t.Fatalf("a run with no agent row: %s = %v (present %v), want null", key, value, ok)
		}
	}
	if co, ok := none["co_approver_principal_ids"].([]any); !ok || len(co) != 0 {
		t.Fatalf("no co-approval: co_approver_principal_ids = %#v, want []", none["co_approver_principal_ids"])
	}
}

// TestViewHighConsequenceNeedsOneCoApproval: a high-consequence call with no co-approval needs one;
// one qualifying co-approval needs none; a co-approver who is (now) an owner does not count.
func TestViewHighConsequenceNeedsOneCoApproval(t *testing.T) {
	high := flag(true)
	none := viewJSON(t, withView(viewRequest(), viewFacts{owners: owners{ids: []string{viewOwner}}}, high))
	if none["high_consequence"] != true || none["co_approvals_needed"] != float64(1) {
		t.Fatalf("high, no co-approval: high_consequence %v, co_approvals_needed %v, want true and 1", none["high_consequence"], none["co_approvals_needed"])
	}
	one := viewJSON(t, withView(viewRequest(), viewFacts{owners: owners{ids: []string{viewOwner}}, coApprovers: []string{viewCoOne}}, high))
	if one["co_approvals_needed"] != float64(0) {
		t.Fatalf("one qualifying co-approval: co_approvals_needed %v, want 0", one["co_approvals_needed"])
	}
	if co, _ := one["co_approver_principal_ids"].([]any); len(co) != 1 || co[0] != viewCoOne {
		t.Fatalf("co_approver_principal_ids = %v, want [%s]", one["co_approver_principal_ids"], viewCoOne)
	}
	owner := viewJSON(t, withView(viewRequest(), viewFacts{owners: owners{ids: []string{viewOwner}}, coApprovers: []string{viewOwner}}, high))
	if owner["co_approvals_needed"] != float64(1) {
		t.Fatalf("an owner's co-approval counted: co_approvals_needed %v, want 1", owner["co_approvals_needed"])
	}
	// A consequence read that failed reads true (the source's worst case): the view needs one,
	// with every other fact intact.
	failed := viewJSON(t, withView(viewRequest(), viewFacts{agentID: viewAgent, agentName: "refund-agent", owners: owners{ids: []string{viewOwner}}}, flag(true)))
	if failed["co_approvals_needed"] != float64(1) || failed["agent_name"] != "refund-agent" || failed["state"] != StatePending {
		t.Fatalf("failed consequence read: %v %v %v, want 1, refund-agent, pending", failed["co_approvals_needed"], failed["agent_name"], failed["state"])
	}
	ordered := withView(viewRequest(), viewFacts{coApprovers: []string{viewCoTwo, viewCoOne}}, high)
	if !slices.Equal(ordered.CoApproverPrincipalIDs, []string{viewCoTwo, viewCoOne}) {
		t.Fatalf("co-approvers reordered: %v", ordered.CoApproverPrincipalIDs)
	}
}

// TestViewOrdinaryCallNeedsNone: high_consequence false (not null) needs no co-approval.
func TestViewOrdinaryCallNeedsNone(t *testing.T) {
	got := viewJSON(t, withView(viewRequest(), viewFacts{owners: owners{ids: []string{viewOwner}}}, flag(false)))
	if value, ok := got["high_consequence"]; !ok || value != false {
		t.Fatalf("ordinary call: high_consequence = %v (present %v), want false", value, ok)
	}
	if got["co_approvals_needed"] != float64(0) {
		t.Fatalf("ordinary call: co_approvals_needed %v, want 0", got["co_approvals_needed"])
	}
}

// TestViewWithoutConsequenceSourceIsNull: with no consequence source (or a nil one) the flag is
// null, never false, and nothing is needed; with one, the flag is the source's answer for the
// request's tenant, capability and tool version.
func TestViewWithoutConsequenceSourceIsNull(t *testing.T) {
	for _, svc := range []*Service{NewService(nil), NewService(nil, WithConsequence(nil))} {
		if got := svc.highConsequence(context.Background(), unitTenant, "payments.refund.execute", 1); got != nil {
			t.Fatalf("no consequence source: flag = %v, want nil", *got)
		}
	}
	got := viewJSON(t, withView(viewRequest(), viewFacts{owners: owners{ids: []string{viewOwner}}}, nil))
	if value, ok := got["high_consequence"]; !ok || value != nil {
		t.Fatalf("no consequence source: high_consequence = %v (present %v), want null", value, ok)
	}
	if got["co_approvals_needed"] != float64(0) {
		t.Fatalf("no consequence source: co_approvals_needed %v, want 0", got["co_approvals_needed"])
	}
	var asked []string
	svc := NewService(nil, WithConsequence(func(_ context.Context, tenantID, capability string, toolVersion int) (bool, error) {
		asked = append(asked, fmt.Sprintf("%s %s %d", tenantID, capability, toolVersion))
		if toolVersion == 5 {
			return false, errScripted
		}
		return toolVersion == 3, nil
	}))
	high := svc.highConsequence(context.Background(), unitTenant, "payments.refund.execute", 3)
	low := svc.highConsequence(context.Background(), unitTenant, "payments.refund.execute", 4)
	if high == nil || !*high || low == nil || *low {
		t.Fatalf("with a consequence source: flags %v %v, want true and false", high, low)
	}
	if unread := svc.highConsequence(context.Background(), unitTenant, "payments.refund.execute", 5); unread == nil || !*unread {
		t.Fatalf("a flag that cannot be read: flag %v, want true", unread)
	}
	if want := unitTenant + " payments.refund.execute 3"; len(asked) != 3 || asked[0] != want {
		t.Fatalf("consequence source asked %v, want first %q", asked, want)
	}
}

// viewKeys are the only keys a held-call view has: the 21 of the P4 view and the five facts.
var viewKeys = []string{"agent_id", "agent_name", "agent_run_id", "args_ref", "args_sha256", "capability", "co_approvals_needed",
	"co_approver_principal_ids", "created_at", "decided_at", "decider_principal_id", "environment", "expires_at", "high_consequence", "id",
	"kind", "requester_principal_id", "resource", "resume_state", "resumed_at", "risk_breakdown", "risk_score", "state", "tenant_id",
	"token_state", "tool_version"}

// walkKeys calls fn with the path of every object key at every depth.
func walkKeys(prefix string, node any, fn func(path, key string)) {
	switch v := node.(type) {
	case map[string]any:
		for key, child := range v {
			fn(prefix, key)
			walkKeys(prefix+"."+key, child, fn)
		}
	case []any:
		for _, child := range v {
			walkKeys(prefix+"[]", child, fn)
		}
	}
}

// TestViewNeverCarriesArguments: a view with every fact filled has exactly viewKeys at the top, no
// arguments, envelope, invocation or token key at any depth, and none of the row's token material
// or recorded requester type in any value.
func TestViewNeverCarriesArguments(t *testing.T) {
	stored := row{ApprovalRequest: viewRequest(), tokenJTI: viewJTI, requesterType: "PRINCIPAL_TYPE_V1_AGENT", runBound: true}
	stored.State, stored.TokenState = StateApproved, TokenIssued
	decider, decided := viewDecider, stored.CreatedAt.Add(time.Minute)
	stored.DeciderPrincipalID, stored.DecidedAt = &decider, &decided
	view := withView(stored.ApprovalRequest, viewFacts{agentID: viewAgent, agentName: "refund-agent", owners: owners{ids: []string{viewOwner}},
		coApprovers: []string{viewCoOne}}, flag(true))
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	got := viewJSON(t, view)
	var top []string
	for key := range got {
		top = append(top, key)
	}
	sort.Strings(top)
	if !slices.Equal(top, viewKeys) {
		t.Fatalf("view keys = %v, want %v", top, viewKeys)
	}
	forbidden := []string{"arguments", "args", "envelope", "invocation", "token", "token_jti", "jti", "capability_token", "requester_principal_type", "run_bound"}
	walkKeys("", got, func(path, key string) {
		if slices.Contains(forbidden, strings.ToLower(key)) {
			t.Fatalf("view carries %s%s", path, "."+key)
		}
		if key == "args_ref" && path != "" {
			t.Fatalf("args_ref below the top level at %s", path)
		}
	})
	for _, secret := range []string{viewJTI, "PRINCIPAL_TYPE_V1_AGENT", "run_bound"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("view carries %q: %s", secret, raw)
		}
	}
}

// viewSpecSchema walks the composed contract to the schema at path.
func viewSpecSchema(t *testing.T, spec map[string]any, path ...string) map[string]any {
	t.Helper()
	node := any(spec)
	for _, key := range path {
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("api/openapi/platform-v1.yaml has no %s (at %v)", key, path)
		}
		node = m[key]
	}
	schema, ok := node.(map[string]any)
	if !ok {
		t.Fatalf("api/openapi/platform-v1.yaml: no schema at %v", path)
	}
	return schema
}

// TestViewMatchesSpec: every answer that carries the view (list items, get, create, approve, deny
// and co-approve) documents exactly the keys the view sends, all required, with the agent and the
// consequence flag nullable and the co-approvers an array.
func TestViewMatchesSpec(t *testing.T) {
	raw, err := os.ReadFile("../../../../api/openapi/platform-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err = yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	answers := map[string][]string{
		"GET /v1/approvals (items)":          {"paths", "/v1/approvals", "get", "responses", "200", "content", "application/json", "schema", "properties", "items", "items"},
		"POST /v1/approvals":                 {"paths", "/v1/approvals", "post", "responses", "201", "content", "application/json", "schema"},
		"GET /v1/approvals/{id}":             {"paths", "/v1/approvals/{id}", "get", "responses", "200", "content", "application/json", "schema"},
		"POST /v1/approvals/{id}/approve":    {"paths", "/v1/approvals/{id}/approve", "post", "responses", "200", "content", "application/json", "schema"},
		"POST /v1/approvals/{id}/deny":       {"paths", "/v1/approvals/{id}/deny", "post", "responses", "200", "content", "application/json", "schema"},
		"POST /v1/approvals/{id}/co-approve": {"paths", "/v1/approvals/{id}/co-approve", "post", "responses", "200", "content", "application/json", "schema"},
	}
	var sent []string
	for key := range viewJSON(t, withView(viewRequest(), viewFacts{agentID: viewAgent, agentName: "refund-agent"}, flag(true))) {
		sent = append(sent, key)
	}
	sort.Strings(sent)
	for name, path := range answers {
		schema := viewSpecSchema(t, spec, path...)
		properties, _ := schema["properties"].(map[string]any)
		var documented, required []string
		for key := range properties {
			documented = append(documented, key)
		}
		listed, _ := schema["required"].([]any)
		for _, key := range listed {
			required = append(required, fmt.Sprint(key))
		}
		sort.Strings(documented)
		sort.Strings(required)
		if !slices.Equal(documented, sent) {
			t.Fatalf("%s documents %v, the view sends %v", name, documented, sent)
		}
		if !slices.Equal(required, sent) {
			t.Fatalf("%s requires %v, the view always sends %v", name, required, sent)
		}
		for key, want := range map[string]string{"agent_id": "[string null]", "agent_name": "[string null]", "high_consequence": "[boolean null]",
			"co_approver_principal_ids": "array", "co_approvals_needed": "integer"} {
			property, _ := properties[key].(map[string]any)
			if got := fmt.Sprint(property["type"]); got != want {
				t.Fatalf("%s: %s has type %s, want %s", name, key, got, want)
			}
		}
	}
}
