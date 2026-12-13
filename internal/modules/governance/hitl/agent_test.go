package hitl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// C3 unit tests: an agent principal is admitted by route, never by role, and what
// it files is bound to it. The database paths are in agent_integration_test.go.

const agentType = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT

// agentCtx is unitCtx for a verified agent principal carrying role.
func agentCtx(t *testing.T, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: unitRequestID, TraceID: "0123456789abcdef0123456789abcdef",
		SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "local", PrincipalType: agentType})
}

// TestAgentIsAdmittedByRouteNotByRole: whatever role string an agent principal carries (the
// composition root gives it one that holds nothing; an agent that somehow carried admin is
// treated the same), it reaches exactly create, get and result, and every other approval
// operation is 403 before the database. Without a database the admitted ones answer 503,
// which shows authorization passed. A human without agent.manage is still 403 everywhere; one
// with it reaches everything except approve and co-approve, which need approval.decide
// (rbac.matrix.v2), and deny, which needs approval.deny: the agent-owner is 403 on approve
// and co-approve and is admitted to deny as a scoped holder.
func TestAgentIsAdmittedByRouteNotByRole(t *testing.T) {
	id := unitApprovalID
	type probe struct {
		method, path string
		body         string
		agent        int // status for an agent
	}
	probes := []probe{
		{"POST", "/v1/approvals", encode(t, agentCreate(t)), 503},
		{"GET", "/v1/approvals/" + id, "", 503},
		{"GET", "/v1/approvals/" + id + "/result", "", 503},
		{"GET", "/v1/approvals", "", 403},
		{"GET", "/v1/approvals?state=pending", "", 403},
		{"GET", "/v1/approvals/" + id + "/arguments", "", 403},
		{"POST", "/v1/approvals/" + id + "/approve", "", 403},
		{"POST", "/v1/approvals/" + id + "/deny", "", 403},
		{"POST", "/v1/approvals/" + id + "/co-approve", "", 403},
	}
	for _, role := range []string{"agent", "admin", "operator", "agent-owner", "auditor", "reviewer"} {
		h, workflows, objects := unitHandler(true)
		for _, p := range probes {
			rec := unitServe(t, h, agentCtx(t, unitTenant, unitRequester, role, "agent-key-1"), p.method, p.path, p.body)
			if rec.Code != p.agent {
				t.Fatalf("agent with role %q: %s %s = %d, want %d: %s", role, p.method, p.path, rec.Code, p.agent, rec.Body.String())
			}
			if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
				t.Fatalf("%s %s: not an ErrorV1: %v", p.method, p.path, err)
			}
		}
		if workflows.starts+workflows.signals+objects.puts != 0 {
			t.Fatalf("role %q: a refused or database-less call had an effect", role)
		}
	}
	// The same routes for a human: agent.manage decides, except approve and co-approve, which
	// approval.decide decides (rbac.matrix.v2), and deny, which approval.deny decides, tenant-wide or
	// scoped.
	for _, role := range []string{"admin", "operator", "agent-owner", "reviewer", "auditor", "agent"} {
		h, _, _ := unitHandler(true)
		for _, p := range probes {
			if p.body != "" {
				p.body = encode(t, validCreate(t)) // a person files a USER-typed envelope
			}
			action := rbac.AgentManage
			if strings.HasSuffix(p.path, "/approve") || strings.HasSuffix(p.path, "/co-approve") {
				action = rbac.ApprovalDecide
			}
			if strings.HasSuffix(p.path, "/deny") {
				action = rbac.ApprovalDeny
			}
			allowed := rbac.Allowed(role, action) || rbac.AllowedScoped(role, action)
			rec := unitServe(t, h, unitCtx(t, unitTenant, unitRequester, role, "human-key-1"), p.method, p.path, p.body)
			if allowed == (rec.Code == 403) {
				t.Fatalf("human role %q: %s %s = %d (%s=%v)", role, p.method, p.path, rec.Code, action, allowed)
			}
		}
	}
	// The agent-owner, by name: 403 on approve and co-approve, admitted on deny as a scoped holder
	//.
	for _, p := range probes[6:] {
		h, _, _ := unitHandler(true)
		rec := unitServe(t, h, unitCtx(t, unitTenant, unitRequester, "agent-owner", "human-key-1"), p.method, p.path, p.body)
		if refused := !strings.HasSuffix(p.path, "/deny"); refused != (rec.Code == 403) {
			t.Fatalf("agent-owner: %s %s = %d", p.method, p.path, rec.Code)
		}
	}
	// An agent with no role string at all is not an actor (401), like any caller.
	h, _, _ := unitHandler(true)
	if rec := unitServe(t, h, agentCtx(t, unitTenant, unitRequester, "", "k"), "GET", "/v1/approvals/"+id, ""); rec.Code != 401 {
		t.Fatalf("agent without a role string: %d", rec.Code)
	}
	// Result takes no parameters and has no other method.
	for _, p := range []probe{{"GET", "/v1/approvals/" + id + "/result?x=1", "", 400}, {"POST", "/v1/approvals/" + id + "/result", "", 404},
		{"DELETE", "/v1/approvals/" + id + "/result", "", 404}, {"GET", "/v1/approvals/" + id + "/result/output", "", 404}} {
		if rec := unitServe(t, h, agentCtx(t, unitTenant, unitRequester, "agent", "k"), p.method, p.path, p.body); rec.Code != p.agent {
			t.Fatalf("%s %s = %d, want %d", p.method, p.path, rec.Code, p.agent)
		}
	}
}

// TestCreateBindsTheEnvelopePrincipal (review F1): every requester files only an
// envelope whose principal is itself, typed as what it was authenticated as. An agent files
// an AGENT-typed envelope and nothing else; a person a USER-typed one and never an
// AGENT-typed one (the worker would mint an agent credential for the person's id); a
// service a SERVICE-typed one. A caller without a type is a person.
func TestCreateBindsTheEnvelopePrincipal(t *testing.T) {
	scope := tenancy.Scope{TenantID: unitTenant}
	build := func(id, kind string) CreateInput {
		doc := validCreate(t)
		doc["invocation"].(map[string]any)["envelope"].(map[string]any)["principal"] = map[string]any{"id": id, "type": kind}
		var in CreateInput
		if err := decode(httptest.NewRequest("POST", "/v1/approvals", strings.NewReader(encode(t, doc))), &in); err != nil {
			t.Fatal(err)
		}
		return in
	}
	agent := Actor{PrincipalID: unitRequester, PrincipalType: agentType}
	human := Actor{PrincipalID: unitRequester, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}
	untyped := Actor{PrincipalID: unitRequester}
	service := Actor{PrincipalID: unitRequester, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE}
	unknown := Actor{PrincipalID: unitRequester, PrincipalType: platformv1.PrincipalTypeV1(99)}
	for _, tc := range []struct {
		name  string
		actor Actor
		id    string
		kind  string
		want  error
	}{
		{"agent_own_envelope", agent, unitRequester, "PRINCIPAL_TYPE_V1_AGENT", nil},
		{"agent_other_agent", agent, unitApprover, "PRINCIPAL_TYPE_V1_AGENT", ErrForbidden},
		{"agent_as_user", agent, unitRequester, "PRINCIPAL_TYPE_V1_USER", ErrForbidden},
		{"agent_as_service", agent, unitRequester, "PRINCIPAL_TYPE_V1_SERVICE", ErrForbidden},
		{"agent_other_user", agent, unitApprover, "PRINCIPAL_TYPE_V1_USER", ErrForbidden},
		{"human_own_envelope_user", human, unitRequester, "PRINCIPAL_TYPE_V1_USER", nil},
		{"human_own_envelope_agent_typed", human, unitRequester, "PRINCIPAL_TYPE_V1_AGENT", ErrForbidden},
		{"human_own_envelope_service_typed", human, unitRequester, "PRINCIPAL_TYPE_V1_SERVICE", ErrForbidden},
		{"human_other", human, unitApprover, "PRINCIPAL_TYPE_V1_USER", ErrForbidden},
		{"human_other_agent_typed", human, unitApprover, "PRINCIPAL_TYPE_V1_AGENT", ErrForbidden},
		{"untyped_own_envelope_user", untyped, unitRequester, "PRINCIPAL_TYPE_V1_USER", nil},
		{"untyped_own_envelope_agent_typed", untyped, unitRequester, "PRINCIPAL_TYPE_V1_AGENT", ErrForbidden},
		{"unknown_type_own_envelope_user", unknown, unitRequester, "PRINCIPAL_TYPE_V1_USER", nil},
		{"unknown_type_own_envelope_agent_typed", unknown, unitRequester, "PRINCIPAL_TYPE_V1_AGENT", ErrForbidden},
		{"service_own_envelope_service", service, unitRequester, "PRINCIPAL_TYPE_V1_SERVICE", nil},
		{"service_own_envelope_agent_typed", service, unitRequester, "PRINCIPAL_TYPE_V1_AGENT", ErrForbidden},
		{"service_own_envelope_user_typed", service, unitRequester, "PRINCIPAL_TYPE_V1_USER", ErrForbidden},
	} {
		_, err := validateCreate(build(tc.id, tc.kind), scope, tc.actor)
		if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
			t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	// The envelope type a requester must file is its authenticated type; only an
	// authenticated agent maps to AGENT.
	for kind, want := range map[platformv1.PrincipalTypeV1]platformv1.PrincipalTypeV1{
		agentType: agentType,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER:        platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE:     platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER,
		platformv1.PrincipalTypeV1(99):                           platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER,
	} {
		if got := requesterPrincipalType(Actor{PrincipalID: unitRequester, PrincipalType: kind}); got != want {
			t.Fatalf("a caller typed %v must file %v, got %v", kind, want, got)
		}
	}
}

// TestHumanFiledAgentTypedEnvelopeNeverMints is the reviewer's chain (review F1), layer
// by layer. A person with agent.manage files an AGENT-typed envelope for their own id: create
// refuses it with 403 before anything is stored, so there is no approval to approve or
// resume. Had such an approval been stored by a person as a person (USER-typed, the only
// envelope create accepts from them), the resume carries no bearer at all. And a row whose
// recorded requester is not the stored envelope's principal never resumes.
func TestHumanFiledAgentTypedEnvelopeNeverMints(t *testing.T) {
	key := resumeKey(t)
	// The wall clock (truncated): go-spiffe checks expiry against it as well as the verifier.
	at := time.Now().UTC().Truncate(time.Second)
	now := func() time.Time { return at }
	authorize, err := LocalResumeAuthorizer("local", spiffeid.RequireTrustDomainFromString(resumeTD), resumeIssuer, key, now)
	if err != nil {
		t.Fatal(err)
	}
	var bearers []string
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearers = append(bearers, r.Header.Values("Authorization")...)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer gateway.Close()
	base, err := NewHTTPGateway(gateway.URL+"/v1/tool-gateway/invoke", gateway.Client(), func(*http.Request) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	gw := base.WithSubjectAuthorizer(authorize)

	filing := func(kind string) map[string]any { return createFor(t, kind) }
	// Layer 1, on the wire: 403, and nothing was stored or started.
	h, workflows, objects := unitHandler(true)
	rec := unitServe(t, h, unitCtx(t, unitTenant, unitRequester, "admin", "human-agent-typed"), "POST", "/v1/approvals", encode(t, filing("PRINCIPAL_TYPE_V1_AGENT")))
	if rec.Code != http.StatusForbidden || workflows.starts != 0 || objects.puts != 0 {
		t.Fatalf("a person filing an AGENT-typed envelope = %d %s (starts %d, puts %d), want 403 and no side effect",
			rec.Code, rec.Body.String(), workflows.starts, objects.puts)
	}

	// resume runs the worker's own path over a stored invocation: resumeInvocation, then the
	// gateway client with the local resume authorizer. It returns the bearers the gateway saw.
	resume := func(doc map[string]any, requester string) ([]string, error) {
		t.Helper()
		bearers = nil
		raw, err := json.Marshal(doc["invocation"])
		if err != nil {
			t.Fatal(err)
		}
		var inv Invocation
		if err = json.Unmarshal(raw, &inv); err != nil {
			t.Fatal(err)
		}
		digest, err := ArgumentsDigest(inv.Arguments)
		if err != nil {
			t.Fatal(err)
		}
		r := row{ApprovalRequest: ApprovalRequest{ID: unitApprovalID, TenantID: unitTenant, Capability: "payments.refund.execute", ToolVersion: 1,
			Resource: Resource{Type: "refund", ID: "01999999-0000-7000-8000-00000000d501"}, Environment: "staging",
			ArgsRef: "tenants/" + unitTenant + "/hitl/approvals/" + unitApprovalID + "/invocation.json", ArgsSHA256: digest,
			State: StateApproved, RequesterPrincipalID: requester}, requesterType: recordedTypeOf(inv.Envelope)}
		svc := argService(&unitArgObjects{body: raw})
		svc.gateway = gw
		call, err := svc.resumeInvocation(context.Background(), r)
		if err != nil {
			return nil, err
		}
		if _, err = svc.resumeAtGateway(context.Background(), call, "one-shot"); err != nil {
			t.Fatal(err)
		}
		return bearers, nil
	}
	// Control: an agent's approval (AGENT-typed envelope, the agent is the recorded
	// requester) is resumed with one credential for that agent.
	got, err := resume(filing("PRINCIPAL_TYPE_V1_AGENT"), unitRequester)
	if err != nil || len(got) != 1 {
		t.Fatalf("an agent's approval: bearers = %d, err = %v, want one credential", len(got), err)
	}
	id, err := verifierFor(t, key, LocalResumeAudience, now).VerifyJWT(strings.TrimPrefix(got[0], "Bearer "))
	if err != nil || id.Workload.TenantID != unitTenant || id.Workload.AgentID != unitRequester {
		t.Fatalf("the agent's credential = %+v %v", id, err)
	}
	// Layer 2: a person's approval, stored as create stores it (USER-typed), is resumed with
	// no bearer; so is a service's.
	for _, kind := range []string{"PRINCIPAL_TYPE_V1_USER", "PRINCIPAL_TYPE_V1_SERVICE"} {
		if got, err = resume(filing(kind), unitRequester); err != nil || len(got) != 0 {
			t.Fatalf("%s approval: bearers = %d, err = %v, want a resume without a bearer", kind, len(got), err)
		}
	}
	// A row whose recorded requester is not the stored envelope's principal is not resumed.
	if got, err = resume(filing("PRINCIPAL_TYPE_V1_AGENT"), unitApprover); !errors.Is(err, ErrInvalid) || len(got) != 0 {
		t.Fatalf("requester != envelope principal: bearers = %d, err = %v, want ErrInvalid and no call", len(got), err)
	}
}

// TestAgentScoreGuard: an agent's filed score below the recomputed one is refused with a
// clear 400; an equal or higher one passes, and what is then stored is the recomputed score
// and breakdown, never the filed ones (review F2). A scorer that is missing, fails,
// answers outside 0..100 or answers a breakdown that is not one for its score is 503 (nothing
// the agent reported is ever the fallback). A human's reported score and breakdown are kept
// without recomputing: that is today's behaviour, pinned here, and the gap the report
// registers (the seeded demo approvals report scores below the recomputed ones).
func TestAgentScoreGuard(t *testing.T) {
	scope := tenancy.Scope{TenantID: unitTenant}
	var in CreateInput
	if err := decode(httptest.NewRequest("POST", "/v1/approvals", strings.NewReader(encode(t, agentCreate(t)))), &in); err != nil {
		t.Fatal(err)
	}
	agent := Actor{PrincipalID: unitRequester, PrincipalType: agentType}
	n, err := validateCreate(in, scope, agent)
	if err != nil {
		t.Fatal(err)
	}
	type seen struct {
		tenant, capability, principal string
		version, asserted             int
	}
	var calls []seen
	lines := func(points ...int) []RiskFactor {
		names := []string{"base_risk", "environment", "trust"}
		out := make([]RiskFactor, 0, len(points))
		for i, p := range points {
			out = append(out, RiskFactor{Factor: names[i], Points: p})
		}
		return out
	}
	answer := func(a RiskAssessment, fail error) RiskScorer {
		return func(_ context.Context, tenantID string, env *platformv1.ActionEnvelopeV1, version int) (RiskAssessment, error) {
			calls = append(calls, seen{tenantID, env.GetCapability(), env.GetPrincipal().GetId(), version, int(env.GetRisk().GetScore())})
			return a, fail
		}
	}
	scorer := func(minimum int, fail error) RiskScorer {
		return answer(RiskAssessment{Score: minimum, Breakdown: lines(minimum)}, fail)
	}
	// What the agent says about its own call: a benign story, whatever the score.
	fabricated := []RiskFactor{{Factor: "base_risk", Points: 2}, {Factor: "trust", Points: -30}}
	for _, tc := range []struct {
		name    string
		filed   int
		scorer  RiskScorer
		want    error
		wantMsg string
		stored  RiskAssessment
	}{
		{"equal", 79, scorer(79, nil), nil, "", RiskAssessment{79, lines(79)}},
		{"equal_split", 79, answer(RiskAssessment{79, lines(40, 30, 9)}, nil), nil, "", RiskAssessment{79, lines(40, 30, 9)}},
		{"higher", 100, scorer(79, nil), nil, "", RiskAssessment{79, lines(79)}},
		{"one_below", 78, scorer(79, nil), errRiskUnderstated, "risk_score_understated", RiskAssessment{}},
		{"zero_filed", 0, scorer(79, nil), errRiskUnderstated, "risk_score_understated", RiskAssessment{}},
		{"zero_minimum", 0, scorer(0, nil), nil, "", RiskAssessment{0, lines(0)}},
		{"maximum", 100, scorer(100, nil), nil, "", RiskAssessment{100, lines(100)}},
		{"maximum_clamped", 100, answer(RiskAssessment{100, lines(90, 60)}, nil), nil, "", RiskAssessment{100, lines(90, 60)}},
		{"minimum_clamped", 0, answer(RiskAssessment{0, lines(10, -30)}, nil), nil, "", RiskAssessment{0, lines(10, -30)}},
		{"below_maximum", 99, scorer(100, nil), errRiskUnderstated, "risk_score_understated", RiskAssessment{}},
		{"no_scorer", 100, nil, ErrUnavailable, "unavailable", RiskAssessment{}},
		{"scorer_error", 100, scorer(0, errors.New("registry down")), ErrUnavailable, "unavailable", RiskAssessment{}},
		{"scorer_negative", 100, scorer(-1, nil), ErrUnavailable, "unavailable", RiskAssessment{}},
		{"scorer_over_scale", 100, scorer(101, nil), ErrUnavailable, "unavailable", RiskAssessment{}},
		{"scorer_no_breakdown", 100, answer(RiskAssessment{Score: 79}, nil), ErrUnavailable, "unavailable", RiskAssessment{}},
		{"scorer_breakdown_disagrees", 100, answer(RiskAssessment{79, lines(40, 30)}, nil), ErrUnavailable, "unavailable", RiskAssessment{}},
		{"scorer_breakdown_bad_factor", 100, answer(RiskAssessment{79, []RiskFactor{{Factor: "Base Risk", Points: 79}}}, nil), ErrUnavailable, "unavailable", RiskAssessment{}},
		{"scorer_breakdown_bad_points", 100, answer(RiskAssessment{100, []RiskFactor{{Factor: "base_risk", Points: 101}}}, nil), ErrUnavailable, "unavailable", RiskAssessment{}},
		{"scorer_breakdown_too_long", 100, answer(RiskAssessment{17, make([]RiskFactor, maxBreakdownFactors+1)}, nil), ErrUnavailable, "unavailable", RiskAssessment{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls = nil
			svc := NewService(nil, WithRiskScorer(tc.scorer))
			filed := n
			filed.riskScore, filed.breakdown = tc.filed, append([]RiskFactor{}, fabricated...)
			got, err := svc.agentScoreGuard(context.Background(), scope, agent, filed)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				// The stored values are the recompute's, whatever was filed.
				if got.riskScore != tc.stored.Score || !reflect.DeepEqual(got.breakdown, tc.stored.Breakdown) || !got.recomputed {
					t.Fatalf("stored = %d %+v (recomputed %v), want the recompute %d %+v", got.riskScore, got.breakdown, got.recomputed, tc.stored.Score, tc.stored.Breakdown)
				}
				if reflect.DeepEqual(got.breakdown, fabricated) {
					t.Fatal("the agent's filed breakdown was stored")
				}
			} else {
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				if got.riskScore != 0 || got.breakdown != nil || got.invocation != nil {
					t.Fatalf("a refused filing returned something to store: %+v", got)
				}
			}
			if tc.scorer != nil && (len(calls) != 1 || calls[0] != (seen{unitTenant, "payments.refund.execute", unitRequester, 1, 0})) {
				t.Fatalf("scorer calls = %+v", calls)
			}
			if tc.want != nil {
				if got := publicMessage(err); got != tc.wantMsg {
					t.Fatalf("message = %q, want %q", got, tc.wantMsg)
				}
			}
			// The same filing by a human is not recomputed: its score and breakdown stay as filed.
			calls = nil
			kept, err := svc.agentScoreGuard(context.Background(), scope, Actor{PrincipalID: unitRequester}, filed)
			if err != nil || len(calls) != 0 || kept.riskScore != tc.filed || !reflect.DeepEqual(kept.breakdown, fabricated) || kept.recomputed {
				t.Fatalf("human requester: err=%v scorer calls=%d stored=%d %+v (the reported score and breakdown must be kept)",
					err, len(calls), kept.riskScore, kept.breakdown)
			}
		})
	}

	// The refusal on the wire: 400 INVALID_ARGUMENT, a fixed message, the reason in details,
	// and no score.
	rec := httptest.NewRecorder()
	writeError(rec, httptest.NewRequest("POST", "/v1/approvals", nil), errRiskUnderstated)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rec.Code)
	}
	parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
	if err != nil || parsed.GetMessage() != "risk_score_understated" || !reflect.DeepEqual(parsed.GetDetails(), []string{"reason=risk_score_understated"}) ||
		parsed.GetCode() != platformv1.ErrorCodeV1_ERROR_CODE_V1_INVALID_ARGUMENT || strings.Contains(parsed.GetMessage()+strings.Join(parsed.GetDetails(), " "), "79") {
		t.Fatalf("body = %s (%v)", rec.Body.String(), err)
	}
}

// TestCallerPrincipalType: the audit envelope of an agent's filing names an agent; every
// other caller is a user there, as before.
func TestCallerPrincipalType(t *testing.T) {
	for kind, want := range map[platformv1.PrincipalTypeV1]platformv1.PrincipalTypeV1{
		agentType: agentType,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER:        platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE:     platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER,
	} {
		if got := callerPrincipalType(Actor{PrincipalID: unitRequester, PrincipalType: kind}); got != want {
			t.Fatalf("type %v audited as %v, want %v", kind, got, want)
		}
	}
	// The two envelopes differ, so the audited digest binds the type.
	svc := NewService(nil)
	actor := Actor{PrincipalID: unitRequester, Role: "agent", RequestID: unitRequestID, TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef",
		IdempotencyKey: "k-1", Environment: "local"}
	for _, kind := range []platformv1.PrincipalTypeV1{agentType, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER} {
		if digest, err := svc.envelope(tenancy.Scope{TenantID: unitTenant}, actor, kind, time.Now().UTC(), unitApprovalID); err != nil || len(digest) != 64 {
			t.Fatalf("envelope for %v: %q %v", kind, digest, err)
		}
	}
}

// TestVisibleTo: an agent sees only what it filed; any other caller is not filtered here.
func TestVisibleTo(t *testing.T) {
	mine := row{ApprovalRequest: ApprovalRequest{RequesterPrincipalID: unitRequester}}
	for _, tc := range []struct {
		actor Actor
		want  bool
	}{
		{Actor{PrincipalID: unitRequester, PrincipalType: agentType}, true},
		{Actor{PrincipalID: unitApprover, PrincipalType: agentType}, false},
		{Actor{PrincipalID: strings.ToUpper(unitRequester), PrincipalType: agentType}, false},
		{Actor{PrincipalID: "", PrincipalType: agentType}, false},
		{Actor{PrincipalID: unitApprover}, true},
		{Actor{PrincipalID: unitApprover, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}, true},
	} {
		if got := visibleTo(tc.actor, mine); got != tc.want {
			t.Fatalf("visibleTo(%+v) = %v", tc.actor, got)
		}
	}
}

// recordedTypeOf is the requester type create records for a filing: the stored envelope's own
// type (create admits no other).
func recordedTypeOf(envelope []byte) string {
	switch {
	case bytes.Contains(envelope, []byte("PRINCIPAL_TYPE_V1_AGENT")):
		return principalTypeAgent
	case bytes.Contains(envelope, []byte("PRINCIPAL_TYPE_V1_SERVICE")):
		return "service"
	}
	return "user"
}

// TestRunNotFoundIsA412WithABoundedReason: the create path's refusal of a run id with no row.
func TestRunNotFoundIsA412WithABoundedReason(t *testing.T) {
	status, code := StatusOf(errRunNotFound)
	if status != 412 || code != "ERROR_CODE_V1_FAILED_PRECONDITION" {
		t.Fatalf("status = %d %s, want 412 failed precondition", status, code)
	}
	if got := publicMessage(errRunNotFound); got != ReasonRunNotFound || ReasonRunNotFound != "run_not_found" {
		t.Fatalf("message = %q", got)
	}
	if got := errorDetails(errRunNotFound); len(got) != 1 || got[0] != "reason=run_not_found" {
		t.Fatalf("details = %v", got)
	}
}
