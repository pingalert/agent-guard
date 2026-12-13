package policyadvisor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	unitTenant    = "01900000-0000-7000-8000-0000000000a1"
	unitPrincipal = "01900000-0000-7000-8000-0000000000c1"
	unitRequest   = "01900000-0000-7000-8000-0000000000f1"
	unitTrace     = "0af7651916cd43dd8448eb211c80319c"
	unitAgent     = "01900000-0000-7000-8000-0000000000d1"
)

func unitContext(t *testing.T, role string, kind platformv1.PrincipalTypeV1) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: unitPrincipal, Role: role, RequestID: unitRequest, TraceID: unitTrace, PrincipalType: kind})
}

func unitServe(h http.Handler, ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx))
	return rec
}

// The pack is the decision log's: one pack gates the log, the studio and the advisor.
func TestPackIsTheDecisionLogs(t *testing.T) {
	for _, same := range []string{string(decisionlog.Pack), string(policystudio.Pack), "agp.policy"} {
		if string(Pack) != same {
			t.Fatalf("pack %q, want %q", Pack, same)
		}
	}
	if !slices.Equal(Routes, []string{"GET /v1/policy/advisor/proposals", "GET /v1/policy/advisor/proposals/{id}",
		"POST /v1/policy/advisor/proposals/{id}/dismiss", "POST /v1/policy/advisor/proposals/{id}/convert",
		"GET /v1/policy/advisor/status", "POST /v1/policy/advisor/run"}) {
		t.Fatalf("routes %v", Routes)
	}
}

// The fingerprint is a digest of rule, agent, capability, reason and action kind, and of
// nothing else: each field changes it, and no two different tuples collide by concatenation.
func TestFingerprint(t *testing.T) {
	base := Fingerprint(RuleClusteredDenials, unitAgent, "crm.export", "policy_unmatched", ActionOverlayDeny)
	if len(base) != 64 || base != Fingerprint(RuleClusteredDenials, unitAgent, "crm.export", "policy_unmatched", ActionOverlayDeny) {
		t.Fatalf("fingerprint %q is not a stable SHA-256", base)
	}
	seen := map[string]bool{base: true}
	for _, other := range [][5]string{
		{RuleAlwaysApproved, unitAgent, "crm.export", "policy_unmatched", ActionOverlayDeny},
		{RuleClusteredDenials, unitPrincipal, "crm.export", "policy_unmatched", ActionOverlayDeny},
		{RuleClusteredDenials, "", "crm.export", "policy_unmatched", ActionOverlayDeny},
		{RuleClusteredDenials, unitAgent, "crm.exports", "policy_unmatched", ActionOverlayDeny},
		{RuleClusteredDenials, unitAgent, "crm.export", "policy_risk_high", ActionOverlayDeny},
		{RuleClusteredDenials, unitAgent, "crm.export", "", ActionOverlayDeny},
		{RuleClusteredDenials, unitAgent, "crm.export", "policy_unmatched", ActionDelegationRevoke},
		{RuleClusteredDenials, unitAgent, "crm.export.policy_unmatched", "", ActionOverlayDeny},
		{RuleClusteredDenials, unitAgent, "crm", "export", ActionOverlayDeny},
	} {
		got := Fingerprint(other[0], other[1], other[2], other[3], other[4])
		if seen[got] {
			t.Fatalf("%v collides", other)
		}
		seen[got] = true
	}
}

// The cap is twice the busiest day, at least MinPerDay and at most the overlay schema's own
// maximum, which is read from the template the proposal is written into.
func TestCapPerDay(t *testing.T) {
	limit := maxPerDay()
	raw, err := os.ReadFile("../../../../../policies/templates/tool-access/overlay.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err = json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	shipped := schema["properties"].(map[string]any)["pre_approvals"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["max_per_day"].(map[string]any)["maximum"]
	if float64(limit) != shipped || limit != fallbackMaxPerDay {
		t.Fatalf("limit %d, the shipped schema says %v, the fallback %d", limit, shipped, fallbackMaxPerDay)
	}
	for busiest, want := range map[int]int{0: MinPerDay, 1: MinPerDay, 2: MinPerDay, 3: 6, 40: 80, limit / 2: limit, limit/2 + 1: limit, limit: limit, limit * 1000: limit} {
		if got := capPerDay(busiest, limit); got != want {
			t.Fatalf("capPerDay(%d) = %d, want %d", busiest, got, want)
		}
	}
	// The capability grammar the rules filter on is the overlay schema's.
	pattern := schema["$defs"].(map[string]any)["capability"].(map[string]any)
	if pattern["pattern"] != capabilityName.String() || pattern["maxLength"] != float64(128) || !strings.Contains(capabilityFilter, capabilityName.String()) ||
		!strings.Contains(capabilityFilter, "<= 128") {
		t.Fatalf("the capability grammar %v is not the rules' %s", pattern, capabilityName)
	}
	if _, err = policytemplates.Get(OverlayTemplate); err != nil {
		t.Fatalf("the template the overlay kinds are written into is not shipped: %v", err)
	}
}

// Which reasons can make a cluster, as the strings the gateway writes (docs/operator/
// policy-decisions.md lists them by stage): the test names every reason itself and never
// reads one list to check the other.
func TestWhichReasonsCanMakeACluster(t *testing.T) {
	// At the first policy gate a reason clusters only when it is one of these four.
	clusters := []string{"policy_unmatched", "policy_risk_high", "policy_risk_medium", "policy_deny"}
	if !slices.Equal(PolicyClusterReasons, clusters) || PolicyStage != "policy" {
		t.Fatalf("the first policy gate's cluster reasons changed: %v at %q", PolicyClusterReasons, PolicyStage)
	}
	// What that gate also writes and is never the caller's doing: the tenant's published
	// version cannot be enforced, the evaluator failed, the request was malformed, a person
	// must approve, and the reason of an allowed call.
	for _, reason := range []string{
		"policy_version_invalid", "policy_template_unavailable", "policy_version_rewound",
		"policy_evaluator_error", "policy_bundle_missing", "policy_unknown_outcome",
		"policy_invalid_input", "policy_input_not_authorization_subset", "policy_secret_in_input", "policy_sanitized",
		"approval_required", "policy_allow", "policy_capability_allowed",
	} {
		if slices.Contains(PolicyClusterReasons, reason) {
			t.Fatalf("%s would make a cluster at the first policy gate", reason)
		}
	}
	// Left out at every gate.
	for _, reason := range []string{
		// the tenant's published policy version cannot be enforced: a platform fault
		"policy_version_invalid", "policy_template_unavailable", "policy_version_rewound",
		// a hold for a person
		"hitl_required", "step_up_required", "approval_required", "maker_checker_required",
		// a kill
		"kill_switch",
		// a capability token: invalid, reused, expired, for another call
		"approval_invalid", "approval_reused", "approval_expired", "approval_mismatch",
		// a rate limit
		"rate_limited",
		// a dependency or evaluation fault
		"risk_map_error", "risk_gate", "policy_evaluator_error", "policy_bundle_missing", "policy_unknown_outcome", "schema_unusable", "executor_error",
		"output_withheld", "observe_gate",
		// a malformed request
		"policy_invalid_input", "policy_input_not_authorization_subset", "policy_secret_in_input", "policy_sanitized",
		// an input larger than the decision log stores
		"policy_input_too_large",
	} {
		if !slices.Contains(ExcludedDenialReasons, reason) {
			t.Fatalf("%s is not excluded from a cluster", reason)
		}
	}
	if len(ExcludedDenialReasons) != 27 {
		t.Fatalf("%d excluded reasons, want the 27 named above: %v", len(ExcludedDenialReasons), ExcludedDenialReasons)
	}
	// What does mean "this caller is not allowed this" is in neither way left out.
	for _, reason := range []string{"policy_unmatched", "policy_risk_high", "policy_risk_medium", "policy_deny", "no_capability", "environment_not_allowed",
		"risk_exceeded", "delegation_missing", "delegation_expired", "delegation_capability", "delegation_environment", "orphan_sponsor"} {
		if slices.Contains(ExcludedDenialReasons, reason) || regexp.MustCompile(excludedDenialSuffix).MatchString(reason) {
			t.Fatalf("%s can no longer make a cluster", reason)
		}
	}
	if !slices.Equal(ClusterStages, []string{"capability", "policy", "delegation", "risk"}) {
		t.Fatalf("cluster stages changed: %v", ClusterStages)
	}
	// every gate clusters only the reasons its allowlist names.
	wantPairs := []string{"capability:no_capability", "capability:environment_not_allowed",
		"policy:policy_unmatched", "policy:policy_risk_high", "policy:policy_risk_medium", "policy:policy_deny",
		"delegation:delegation_missing", "delegation:delegation_revoked", "delegation:delegation_expired", "delegation:delegation_not_yet_valid",
		"delegation:delegation_capability", "delegation:delegation_environment", "delegation:delegation_chain_invalid", "delegation:delegation_depth_exceeded",
		"delegation:orphan_sponsor",
		"risk:risk_exceeded"}
	if got := clusterPairs(); !slices.Equal(got, wantPairs) {
		t.Fatalf("cluster allowlist %v, want %v", got, wantPairs)
	}
	if len(StageClusterReasons) != len(ClusterStages) {
		t.Fatalf("an allowlist for a stage that is not clustered: %v", StageClusterReasons)
	}
	for _, pair := range wantPairs {
		reason := pair[strings.Index(pair, ":")+1:]
		if slices.Contains(ExcludedDenialReasons, reason) || regexp.MustCompile(excludedDenialSuffix).MatchString(reason) {
			t.Fatalf("%s is both allowed and excluded", pair)
		}
	}
	// Reasons those gates write that are not a refusal of the caller, or not decided yet.
	for _, pair := range []string{"risk:hitl_required", "risk:step_up_required", "risk:risk_map_error", "policy:approval_required",
		"capability:some_future_reason", "risk:some_future_reason", "delegation:some_future_reason"} {
		if slices.Contains(clusterPairs(), pair) {
			t.Fatalf("%s would make a cluster", pair)
		}
	}
	if !strings.Contains(clusteredDenialsSQL, "(stage || ':' || reason) = ANY ($8::text[])") {
		t.Fatal("the clustered denials statement does not match the allowlist")
	}
	if HoldReason != "hitl_required" || NoCapabilityReason != "no_capability" {
		t.Fatalf("the hold is %q, the registry's refusal %q", HoldReason, NoCapabilityReason)
	}
	sorted := slices.Clone(ExcludedDenialReasons)
	slices.Sort(sorted)
	if len(slices.Compact(sorted)) != len(ExcludedDenialReasons) {
		t.Fatal("a reason is listed twice")
	}
	for _, statement := range []string{alwaysApprovedSQL, clusteredDenialsSQL, unusedPermissionSQL} {
		if !strings.Contains(statement, "NOT d.dry_run") || !strings.Contains(statement, "'"+HoldReason+"'") || !strings.Contains(statement, "tenant_id = $1::uuid") ||
			strings.Count(statement, ";") != 0 {
			t.Fatalf("a rule's statement lost a common part:\n%s", statement)
		}
		// Every rule leaves out what a person has decided before it applies its limits.
		if !strings.Contains(statement, "LEFT JOIN policy_advisor_proposals x ON x.tenant_id = $1::uuid") ||
			!strings.Contains(statement, "WHERE x.status IS NULL OR x.status = 'open'") || !strings.Contains(statement, "count(*) OVER () AS total") {
			t.Fatalf("a rule's statement does not leave out decided findings before its limits:\n%s", statement)
		}
	}
	if MaxPerRule != 200 || MaxNewPerAgent != 20 {
		t.Fatalf("limits %d per rule, %d new per agent", MaxPerRule, MaxNewPerAgent)
	}
}

func TestDescribe(t *testing.T) {
	for _, tc := range []struct {
		name  string
		c     candidate
		days  int
		title string
		parts []string
	}{
		{"one approved call, one day", candidate{Rule: RuleAlwaysApproved, Capability: "billing.lookup", AgentID: unitAgent, AgentName: "support-agent", MaxPerDay: 5,
			BusiestDay: 1, Counts: Counts{Approved: 1}}, 1, "billing.lookup is always approved for support-agent",
			[]string{"In the last day, 1 call of billing.lookup by support-agent was held", "capped at 5 calls a day", "(the busiest day had 1)"}},
		{"an agent the registry does not know", candidate{Rule: RuleClusteredDenials, Capability: "crm.export", AgentID: unitAgent, Reason: "policy_unmatched",
			ActionKind: ActionOverlayDeny, Cluster: 1, Counts: Counts{Allowed: 1}}, 7, "crm.export keeps being denied for agent " + unitAgent,
			[]string{"agent " + unitAgent + " was denied crm.export 1 time with the reason policy_unmatched.", "1 call of it was allowed in the same time.", "deny this agent"}},
		{"a long agent name is cut", candidate{Rule: RuleUnusedPermission, Capability: "kb.search", AgentID: unitAgent, AgentName: strings.Repeat("n", 300),
			ActionKind: ActionDelegationNarrow, Counts: Counts{Denied: 1}}, 31, "kb.search is delegated to " + strings.Repeat("n", 79) + "… but not used",
			[]string{"for more than 31 days", "in the last 31 days", "1 call of it was denied."}},
	} {
		title, summary := describe(tc.c, tc.days)
		if title != tc.title {
			t.Fatalf("%s: title %q", tc.name, title)
		}
		for _, part := range tc.parts {
			if !strings.Contains(summary, part) {
				t.Fatalf("%s: summary %q lacks %q", tc.name, summary, part)
			}
		}
		if len([]rune(title)) > 400 || len([]rune(summary)) > 2000 {
			t.Fatalf("%s: the text does not fit its column", tc.name)
		}
	}
}

func TestDecisionsQueryAndCursor(t *testing.T) {
	from, to := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC), time.Date(2026, 10, 8, 9, 0, 0, 500000000, time.FixedZone("x", 3600))
	got := decisionsQuery("crm.export", unitAgent, "denied", "reason", "policy_unmatched", from, to)
	want := "capability=crm.export&agent_id=" + unitAgent + "&outcome=denied&reason=policy_unmatched&from=2026-10-01T09%3A00%3A00Z&to=2026-10-08T08%3A00%3A00.5Z"
	if got != want {
		t.Fatalf("query %q, want %q", got, want)
	}
	// It is a query the decision log's list accepts: only its parameters, times it parses.
	for _, part := range strings.Split(got, "&") {
		if key := strings.SplitN(part, "=", 2)[0]; !slices.Contains([]string{"capability", "agent_id", "outcome", "reason", "stage", "from", "to"}, key) {
			t.Fatalf("parameter %q is not one of the decision log's", key)
		}
	}
	at := time.Date(2026, 10, 8, 9, 0, 0, 123456000, time.UTC)
	gotAt, gotID, err := decodeCursor(encodeCursor(at, unitAgent))
	if err != nil || !gotAt.Equal(at) || gotID != unitAgent {
		t.Fatalf("cursor round trip: %v %v %v", gotAt, gotID, err)
	}
	for _, bad := range []string{"", "x", "djEuMS54", strings.Repeat("a", 200), "djEuMC4wMTkwMDAwMC0wMDAwLTcwMDAtODAwMC0wMDAwMDAwMDAwZDE"} {
		if _, _, err = decodeCursor(bad); err == nil && bad != "" {
			t.Fatalf("cursor %q accepted", bad)
		}
	}
}

func TestValidReason(t *testing.T) {
	for reason, want := range map[string]bool{
		"x": true, "The hold is deliberate.\nSee the ticket.": true, strings.Repeat("é", MaxDismissReason): true,
		"": false, "  \n\t": false, strings.Repeat("x", MaxDismissReason+1): false, "a\x00b": false, "a\x1bb": false, string([]byte{0xff, 0xfe}): false,
	} {
		if validReason(reason) != want {
			t.Fatalf("validReason(%q) = %v", reason, !want)
		}
	}
}

func overlayRow(kind, agent string, perDay int64) row {
	r := row{Capability: "crm.export", ActionKind: kind, MaxPerDay: sql.NullInt64{Int64: perDay, Valid: perDay > 0}}
	if agent != "" {
		r.AgentID = sql.NullString{String: agent, Valid: true}
	}
	return r
}

// amendOverlay adds exactly the proposal's entry, never a second time, and carries everything
// else over.
func TestAmendOverlay(t *testing.T) {
	canonical := func(raw []byte) string {
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(v)
		return string(out)
	}
	for _, tc := range []struct {
		name, overlay string
		p             row
		want          string
	}{
		{"a pre-approval into the default overlay", `{"capabilities":[]}`, overlayRow(ActionCappedPreApproval, unitAgent, 10),
			`{"capabilities":[],"pre_approvals":[{"agent_id":"` + unitAgent + `","capability":"crm.export","max_per_day":10}]}`},
		{"a pre-approval next to others", `{"capabilities":[],"pre_approvals":[{"agent_id":"` + unitAgent + `","capability":"kb.search","max_per_day":3}]}`,
			overlayRow(ActionCappedPreApproval, unitAgent, 10),
			`{"capabilities":[],"pre_approvals":[{"agent_id":"` + unitAgent + `","capability":"kb.search","max_per_day":3},{"agent_id":"` + unitAgent + `","capability":"crm.export","max_per_day":10}]}`},
		{"a pre-approval that exists is updated in place", `{"capabilities":[],"pre_approvals":[{"agent_id":"` + unitAgent + `","capability":"crm.export","max_per_day":3}]}`,
			overlayRow(ActionCappedPreApproval, unitAgent, 10),
			`{"capabilities":[],"pre_approvals":[{"agent_id":"` + unitAgent + `","capability":"crm.export","max_per_day":10}]}`},
		{"a deny for one agent", `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}],"deny_capabilities":["crm.erase"]}`,
			overlayRow(ActionOverlayDeny, unitAgent, 0),
			`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}],"deny_capabilities":["crm.erase"],"deny_agent_capabilities":[{"agent_id":"` + unitAgent + `","capability":"crm.export"}]}`},
		{"a deny for one agent that exists", `{"capabilities":[],"deny_agent_capabilities":[{"agent_id":"` + unitAgent + `","capability":"crm.export"}]}`,
			overlayRow(ActionOverlayDeny, unitAgent, 0), `{"capabilities":[],"deny_agent_capabilities":[{"agent_id":"` + unitAgent + `","capability":"crm.export"}]}`},
		{"a deny for another agent of the same capability is not this one", `{"capabilities":[],"deny_agent_capabilities":[{"agent_id":"` + unitPrincipal + `","capability":"crm.export"}]}`,
			overlayRow(ActionOverlayDeny, unitAgent, 0),
			`{"capabilities":[],"deny_agent_capabilities":[{"agent_id":"` + unitPrincipal + `","capability":"crm.export"},{"agent_id":"` + unitAgent + `","capability":"crm.export"}]}`},
		{"a deny for every caller", `{"capabilities":[],"deny_capabilities":["crm.erase"]}`, overlayRow(ActionOverlayDeny, "", 0),
			`{"capabilities":[],"deny_capabilities":["crm.erase","crm.export"]}`},
		{"a deny for every caller that exists", `{"capabilities":[],"deny_capabilities":["crm.export"]}`, overlayRow(ActionOverlayDeny, "", 0),
			`{"capabilities":[],"deny_capabilities":["crm.export"]}`},
	} {
		got, err := amendOverlay(OverlayTemplate, json.RawMessage(tc.overlay), tc.p)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if canonical(got) != canonical([]byte(tc.want)) {
			t.Fatalf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
		// What comes out is an overlay the template accepts.
		tpl, err := policytemplates.Get(OverlayTemplate)
		if err != nil {
			t.Fatal(err)
		}
		if _, violations, err := tpl.Validate(got); err != nil {
			t.Fatalf("%s: the template refuses the amended overlay: %v %v", tc.name, err, violations)
		}
		// Applying it twice changes nothing more.
		again, err := amendOverlay(OverlayTemplate, got, tc.p)
		if err != nil || canonical(again) != canonical(got) {
			t.Fatalf("%s: a second application changed the overlay: %s (%v)", tc.name, again, err)
		}
	}
	for name, tc := range map[string]struct {
		template, overlay string
		p                 row
		kind              error
		reason            string
	}{
		"another template":         {"another-template", `{"capabilities":[]}`, overlayRow(ActionOverlayDeny, "", 0), ErrPrecondition, ReasonTemplate},
		"not an object":            {OverlayTemplate, `[]`, overlayRow(ActionOverlayDeny, "", 0), ErrPrecondition, ReasonOverlayInvalid},
		"a list that is no list":   {OverlayTemplate, `{"deny_capabilities":"crm.export"}`, overlayRow(ActionOverlayDeny, "", 0), ErrPrecondition, ReasonOverlayInvalid},
		"a delegation kind":        {OverlayTemplate, `{"capabilities":[]}`, overlayRow(ActionDelegationRevoke, unitAgent, 0), ErrConflict, ReasonNotConvertible},
		"another delegation kind":  {OverlayTemplate, `{"capabilities":[]}`, overlayRow(ActionDelegationNarrow, unitAgent, 0), ErrConflict, ReasonNotConvertible},
		"pre-approvals not a list": {OverlayTemplate, `{"pre_approvals":{}}`, overlayRow(ActionCappedPreApproval, unitAgent, 5), ErrPrecondition, ReasonOverlayInvalid},
	} {
		_, err := amendOverlay(tc.template, json.RawMessage(tc.overlay), tc.p)
		var reason *ReasonError
		if !errors.As(err, &reason) || reason.Reason != tc.reason || !errors.Is(err, tc.kind) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

// The view builds the action's params from the typed columns, in the contract's key order, and
// never a null array.
func TestViewParams(t *testing.T) {
	encode := func(r row) string {
		raw, err := json.Marshal(r.view().Action)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	agent, grant := sql.NullString{String: unitAgent, Valid: true}, sql.NullString{String: unitPrincipal, Valid: true}
	for want, r := range map[string]row{
		`{"kind":"capped_pre_approval","convertible":true,"params":{"agent_id":"` + unitAgent + `","capability":"kb.search","max_per_day":12}}`: {
			ActionKind: ActionCappedPreApproval, Capability: "kb.search", AgentID: agent, MaxPerDay: sql.NullInt64{Int64: 12, Valid: true}},
		`{"kind":"overlay_deny","convertible":true,"params":{"capability":"kb.search","agent_id":"` + unitAgent + `"}}`: {
			ActionKind: ActionOverlayDeny, Capability: "kb.search", AgentID: agent},
		`{"kind":"overlay_deny","convertible":true,"params":{"capability":"kb.search","agent_id":null}}`: {ActionKind: ActionOverlayDeny, Capability: "kb.search"},
		`{"kind":"delegation_revoke","convertible":false,"params":{"delegation_id":"` + unitPrincipal + `","capability":"kb.search"}}`: {
			ActionKind: ActionDelegationRevoke, Capability: "kb.search", AgentID: agent, DelegationID: grant},
		`{"kind":"delegation_narrow","convertible":false,"params":{"delegation_id":"` + unitPrincipal + `","capability":"kb.search"}}`: {
			ActionKind: ActionDelegationNarrow, Capability: "kb.search", AgentID: agent, DelegationID: grant},
	} {
		if got := encode(r); got != want {
			t.Fatalf("action:\n got %s\nwant %s", got, want)
		}
	}
	if view := (row{ActionKind: ActionOverlayDeny}).view(); view.Evidence.SampleDecisionIDs == nil {
		t.Fatal("sample_decision_ids would be null")
	}
}

// Without a database the handler still decides what it can: the pack, the caller, the
// capability, the principal type and the request's shape.
func TestHandlerRefusesBeforeTheDatabase(t *testing.T) {
	on := func(context.Context) bool { return true }
	h := NewHandler(NewService(nil, WithPack(on)))
	human, agent := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
	item := "/v1/policy/advisor/proposals/" + unitAgent
	for _, tc := range []struct {
		name, role string
		kind       platformv1.PrincipalTypeV1
		method     string
		path, body string
		want       int
		detail     string
	}{
		{"an auditor lists", "auditor", human, "GET", "/v1/policy/advisor/proposals", "", 503, ""},
		{"a reviewer does not", "reviewer", human, "GET", "/v1/policy/advisor/proposals", "", 403, ""},
		{"an unknown role does not", "nobody", human, "GET", "/v1/policy/advisor/status", "", 403, ""},
		{"an auditor does not dismiss", "auditor", human, "POST", item + "/dismiss", `{"reason":"x"}`, 403, ""},
		{"an agent does not convert", "operator", agent, "POST", item + "/convert", "", 403, ReasonHumanOnly},
		{"an agent does not run", "admin", agent, "POST", "/v1/policy/advisor/run", "", 403, ReasonHumanOnly},
		{"an agent reads", "operator", agent, "GET", item, "", 503, ""},
		{"a dismissal needs a reason", "operator", human, "POST", item + "/dismiss", `{}`, 400, ""},
		{"a bad limit", "operator", human, "GET", "/v1/policy/advisor/proposals?limit=1000", "", 400, ""},
		{"a bad status", "operator", human, "GET", "/v1/policy/advisor/proposals?status=closed", "", 400, ""},
		{"a malformed id is a missing proposal", "operator", human, "POST", "/v1/policy/advisor/proposals/nope/convert", "", 503, ""},
		{"an unknown path", "operator", human, "GET", "/v1/policy/advisor/nope", "", 404, ""},
		{"a wrong method", "operator", human, "DELETE", item, "", 404, ""},
	} {
		rec := unitServe(h, unitContext(t, tc.role, tc.kind), tc.method, tc.path, tc.body)
		var body struct {
			Code, Message, RequestID string
			Details                  []string
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: %v in %s", tc.name, err, rec.Body.String())
		}
		detail := strings.Join(body.Details, ",")
		if rec.Code != tc.want || detail != tc.detail || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s = %d %s", tc.name, rec.Code, rec.Body.String())
		}
		if body.Details == nil {
			t.Fatalf("%s: details is null", tc.name)
		}
	}
	// Pack off (or never supplied): one 404, whatever the path and the caller.
	for _, svc := range []*Service{NewService(nil), NewService(nil, WithPack(func(context.Context) bool { return false }))} {
		off := NewHandler(svc)
		absent := unitServe(off, unitContext(t, "admin", human), "GET", "/v1/elsewhere", "").Body.String()
		for _, route := range Routes {
			method, path, _ := strings.Cut(strings.ReplaceAll(route, "{id}", unitAgent), " ")
			rec := unitServe(off, unitContext(t, "admin", human), method, path, `{"reason":"x"}`)
			if rec.Code != http.StatusNotFound || rec.Body.String() != absent {
				t.Fatalf("%s with the pack off = %d %s", route, rec.Code, rec.Body.String())
			}
		}
	}
}

// A config outside its bounds never reaches a run: the defaults stay.
func TestConfig(t *testing.T) {
	if cfg := DefaultConfig(); !cfg.Valid() || cfg.Enabled || cfg.WindowDays != 7 || cfg.MinApprovals != 5 || cfg.MinDenials != 5 {
		t.Fatalf("defaults %+v", cfg)
	}
	for _, bad := range []Config{{}, {WindowDays: 0, MinApprovals: 5, MinDenials: 5}, {WindowDays: 32, MinApprovals: 5, MinDenials: 5},
		{WindowDays: 7, MinApprovals: 0, MinDenials: 5}, {WindowDays: 7, MinApprovals: 5, MinDenials: MaxThreshold + 1}} {
		if bad.Valid() {
			t.Fatalf("%+v accepted", bad)
		}
		if got := NewService(nil, WithConfig(bad)).cfg; got != DefaultConfig() {
			t.Fatalf("an invalid config replaced the defaults: %+v", got)
		}
	}
	custom := Config{Enabled: true, WindowDays: 31, MinApprovals: 1, MinDenials: MaxThreshold}
	if got := NewService(nil, WithConfig(custom)).cfg; got != custom {
		t.Fatalf("config %+v", got)
	}
}
