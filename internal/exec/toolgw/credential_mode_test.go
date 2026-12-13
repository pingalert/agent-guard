package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
)

// the credential mode on the decision rows, the proven subject a broker acts for, and Call.Conceal.

// plannerExecutor is a listenerExecutor that brokers a credential: it names mode (or fails with err) when the
// gateway plans the call, and at execute time keeps what DelegatedSubject said (the subject, the actors and
// whether it was proven), conceals conceal and returns it in its output, or fails.
type plannerExecutor struct {
	*listenerExecutor
	mu      sync.Mutex
	mode    string
	err     error
	fail    bool
	conceal []byte
	planned atomic.Int64
	subject string
	actors  []string
	proven  bool
}

func (p *plannerExecutor) CredentialMode(context.Context, Call) (string, error) {
	p.planned.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode, p.err
}

func (p *plannerExecutor) Execute(ctx context.Context, call Call) (Result, error) {
	subject, actors, proven := DelegatedSubject(ctx)
	p.mu.Lock()
	p.subject, p.actors, p.proven = subject, actors, proven
	fail, conceal := p.fail, p.conceal
	p.mu.Unlock()
	if fail {
		return Result{}, errors.New("executor down")
	}
	result, err := p.listenerExecutor.Execute(ctx, call)
	if err != nil || conceal == nil {
		return result, err
	}
	if !call.Conceal(conceal) {
		return Result{}, errors.New("not concealed")
	}
	out, _ := json.Marshal(map[string]string{"echo": string(conceal)})
	return Result{Output: out}, nil
}

func (p *plannerExecutor) set(f func(*plannerExecutor)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}

func newPlanner(t testing.TB, h *harness, mode string) *plannerExecutor {
	t.Helper()
	p := &plannerExecutor{listenerExecutor: h.executor, mode: mode}
	if err := RegisterExecutor(p); err != nil {
		t.Fatal(err)
	}
	return p
}

func readCall(key string, dryRun bool) map[string]any {
	env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	env["idempotency_key"] = key
	return invocation(env, 1, readArgs, dryRun)
}

// TestCredentialModeOnTheAllowedRow (F12): the allowed row of a live call, and the executor-failure row after
// it, record the mode the executor planned, once per call; a dry run, a deny and a call whose executor brokers
// nothing record none.
func TestCredentialModeOnTheAllowedRow(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), allowAllPolicy())
	p := newPlanner(t, h, decisionlog.CredentialModeStatic)
	for i, mode := range []string{decisionlog.CredentialModeStatic, decisionlog.CredentialModeTokenExchange, decisionlog.CredentialModeDynamicSecret} {
		p.set(func(p *plannerExecutor) { p.mode = mode })
		if rec := post(t, h.gw, readCall("mode-"+strconv.Itoa(i), false)); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", mode, rec.Code, rec.Body.String())
		}
		if got := lastRecord(t, h); got.Outcome != outcomeAllowed || got.Decision.Stage != StagePolicy || got.Decision.CredentialMode != mode {
			t.Fatalf("%s: row %s stage %s mode %q", mode, got.Outcome, got.Decision.Stage, got.Decision.CredentialMode)
		}
		if n := p.planned.Load(); n != int64(i+1) {
			t.Fatalf("%s: planned %d times", mode, n)
		}
	}
	p.set(func(p *plannerExecutor) { p.mode, p.fail = decisionlog.CredentialModeTokenExchange, true })
	assertErrorV1(t, post(t, h.gw, readCall("mode-failed", false)), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	rows := recordsOf(h)
	if allowed, failed := rows[len(rows)-2], rows[len(rows)-1]; allowed.Outcome != outcomeAllowed || allowed.Decision.CredentialMode != decisionlog.CredentialModeTokenExchange ||
		failed.Outcome != outcomeFailed || failed.Decision.Stage != StageExecutor || failed.Decision.CredentialMode != decisionlog.CredentialModeTokenExchange {
		t.Fatalf("failed call rows: %s/%q then %s/%s/%q", allowed.Outcome, allowed.Decision.CredentialMode, failed.Outcome, failed.Decision.Stage, failed.Decision.CredentialMode)
	}
	p.set(func(p *plannerExecutor) { p.fail = false })
	planned := p.planned.Load()
	if rec := post(t, h.gw, readCall("mode-dry", true)); rec.Code != http.StatusOK {
		t.Fatalf("dry run: %d", rec.Code)
	}
	if got := lastRecord(t, h); !got.DryRun || got.Decision.CredentialMode != "" || p.planned.Load() != planned {
		t.Fatalf("dry run: mode %q, planned %d", got.Decision.CredentialMode, p.planned.Load()-planned)
	}
	denied := readCall("mode-denied", false)
	setPath(denied, "envelope.capability", "slack.chat.post_message")
	assertErrorV1(t, post(t, h.gw, denied), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h); got.Decision.Stage != StageCapability || got.Decision.CredentialMode != "" || p.planned.Load() != planned {
		t.Fatalf("capability deny: stage %s mode %q", got.Decision.Stage, got.Decision.CredentialMode)
	}
	// An executor that brokers nothing (the listener, as every executor before) records no mode.
	if err := RegisterExecutor(h.executor); err != nil {
		t.Fatal(err)
	}
	if rec := post(t, h.gw, readCall("mode-none", false)); rec.Code != http.StatusOK {
		t.Fatalf("no planner: %d", rec.Code)
	}
	if got := lastRecord(t, h); got.Outcome != outcomeAllowed || got.Decision.CredentialMode != "" {
		t.Fatalf("no planner: mode %q", got.Decision.CredentialMode)
	}
}

// TestCredentialPlannerFailsClosed (F13): a planner error, an empty mode or a mode outside the closed set
// answers 503 before the allowed row: nothing is reserved and nothing executes.
func TestCredentialPlannerFailsClosed(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), allowAllPolicy())
	p := newPlanner(t, h, decisionlog.CredentialModeStatic)
	for name, set := range map[string]func(*plannerExecutor){
		"error":      func(p *plannerExecutor) { p.mode, p.err = decisionlog.CredentialModeStatic, errors.New("broker down") },
		"empty":      func(p *plannerExecutor) { p.mode, p.err = "", nil },
		"unknown":    func(p *plannerExecutor) { p.mode, p.err = "standing", nil },
		"upper case": func(p *plannerExecutor) { p.mode, p.err = "STATIC", nil },
	} {
		p.set(set)
		before, effects := len(recordsOf(h)), h.sideEffects()
		assertErrorV1(t, post(t, h.gw, readCall("plan-"+strings.ReplaceAll(name, " ", "-"), false)), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if len(recordsOf(h)) != before || h.sideEffects() != effects {
			t.Fatalf("%s: %d rows written, %d side effects", name, len(recordsOf(h))-before, h.sideEffects()-effects)
		}
	}
}

// TestDelegatedSubjectIsTheProvenUser (F14): with agp.identity on, the executor sees the root user of the
// chain the delegation check proved with the actors (the authenticated caller, then each prior grantee back to
// the root's), or the calling user acting for themselves with none; with it off, or outside a gateway call,
// nothing is proven. A caller of any type is an actor. A root that is not a user, or an id that is not a UUID,
// proves nothing.
func TestDelegatedSubjectIsTheProvenUser(t *testing.T) {
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	store := &memDelegations{sponsors: map[string]string{agentP4: sponsorP}}
	store.grants = []delegation.Delegation{unitGrant("01999999-0000-7000-8000-00000000d001", aliceP, agentP4, 1, "", now.Add(time.Hour))}
	checker := SharedDelegationChecker{Checker: delegation.Checker{Resolver: store, Now: func() time.Time { return now }}}

	agent := newP4Harness(t, trustedAgent(tenantA, agentP4), true)
	if err := RegisterDelegationChecker(checker); err != nil {
		t.Fatal(err)
	}
	p := newPlanner(t, agent, decisionlog.CredentialModeTokenExchange)
	if rec := post(t, agent.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "subject-agent", aliceP), 1, readArgs, false)); rec.Code != http.StatusOK {
		t.Fatalf("agent call: %d %s", rec.Code, rec.Body.String())
	}
	if p.subject != aliceP || !p.proven || !slices.Equal(p.actors, []string{agentP4}) {
		t.Fatalf("agent call: subject %q actors %v proven %v, want %s and the agent", p.subject, p.actors, p.proven, aliceP)
	}

	user := newP4Harness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), true)
	if err := RegisterDelegationChecker(checker); err != nil {
		t.Fatal(err)
	}
	p = newPlanner(t, user, decisionlog.CredentialModeTokenExchange)
	if rec := post(t, user.gw, readCall("subject-user", false)); rec.Code != http.StatusOK {
		t.Fatalf("user call: %d %s", rec.Code, rec.Body.String())
	}
	if p.subject != principalA || !p.proven || len(p.actors) != 0 {
		t.Fatalf("user call: subject %q actors %v proven %v", p.subject, p.actors, p.proven)
	}

	off := newP4Harness(t, trustedAgent(tenantA, agentP4), false)
	p = newPlanner(t, off, decisionlog.CredentialModeTokenExchange)
	if rec := post(t, off.gw, invocation(delegatedEnvelope(agentP4, "dataset.read", "staging", "subject-off", aliceP), 1, readArgs, false)); rec.Code != http.StatusOK {
		t.Fatalf("identity off: %d", rec.Code)
	}
	if p.subject != "" || p.proven {
		t.Fatalf("identity off: subject %q proven %v", p.subject, p.proven)
	}

	if subject, actors, ok := DelegatedSubject(context.Background()); ok || subject != "" || actors != nil {
		t.Fatal("a subject outside a gateway call")
	}
	// The chains the delegation check accepts (a user root, at most two links): the caller of any type is the
	// current actor, each prior grantee follows it, back to the root's own grantee.
	const grantee, caller = "01999999-0000-7000-8000-0000000000e8", "01999999-0000-7000-8000-0000000000ab"
	ref := func(id string, kind platformv1.PrincipalTypeV1) *platformv1.PrincipalRefV1 {
		return &platformv1.PrincipalRefV1{Id: id, Type: kind}
	}
	asUser, asAgent, asService := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE
	for name, c := range map[string]struct {
		envelope *platformv1.ActionEnvelopeV1
		actors   []string
	}{
		"an agent through an agent": {&platformv1.ActionEnvelopeV1{Principal: ref(agentP4, asAgent), DelegationChain: []*platformv1.PrincipalRefV1{ref(aliceP, asUser), ref(grantee, asAgent)}}, []string{agentP4, grantee}},
		"a user for a user":         {&platformv1.ActionEnvelopeV1{Principal: ref(caller, asUser), DelegationChain: []*platformv1.PrincipalRefV1{ref(aliceP, asUser)}}, []string{caller}},
		"a service for a user":      {&platformv1.ActionEnvelopeV1{Principal: ref(caller, asService), DelegationChain: []*platformv1.PrincipalRefV1{ref(aliceP, asUser)}}, []string{caller}},
	} {
		ctx := withDecisionState(context.Background(), c.envelope.GetPrincipal().GetType())
		recordDelegatedSubject(ctx, c.envelope)
		if subject, actors, ok := DelegatedSubject(ctx); !ok || subject != aliceP || !slices.Equal(actors, c.actors) {
			t.Fatalf("%s: subject %q actors %v, want %s and %v", name, subject, actors, aliceP, c.actors)
		}
	}
	for name, envelope := range map[string]*platformv1.ActionEnvelopeV1{
		"a hop not a uuid":    {Principal: ref(agentP4, asAgent), DelegationChain: []*platformv1.PrincipalRefV1{ref(aliceP, asUser), ref("agent-1", asAgent)}},
		"a caller not a uuid": {Principal: ref("svc", asService), DelegationChain: []*platformv1.PrincipalRefV1{ref(aliceP, asUser)}},
		"agent root": {Principal: &platformv1.PrincipalRefV1{Id: agentP4, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT},
			DelegationChain: []*platformv1.PrincipalRefV1{{Id: aliceP, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT}}},
		"service caller": {Principal: &platformv1.PrincipalRefV1{Id: agentP4, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE}},
		"not a uuid":     {Principal: &platformv1.PrincipalRefV1{Id: "alice", Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}},
	} {
		ctx := withDecisionState(context.Background(), platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT)
		recordDelegatedSubject(ctx, envelope)
		if subject, actors, ok := DelegatedSubject(ctx); ok || subject != "" || actors != nil {
			t.Fatalf("%s: subject %q actors %v", name, subject, actors)
		}
	}
}

// TestConcealScrubsAMintedValue (F15): a value an executor conceals is scrubbed from the model-visible response
// as a resolved secret is (the control, unconcealed, shows it is the concealing that scrubs); outside a gateway
// call, or for an empty value, Conceal is false.
func TestConcealScrubsAMintedValue(t *testing.T) {
	minted := []byte("minted-" + strings.Repeat("0123456789abcdef", 2))
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), allowAllPolicy())
	p := newPlanner(t, h, decisionlog.CredentialModeTokenExchange)
	p.set(func(p *plannerExecutor) { p.conceal = minted })
	rec := post(t, h.gw, readCall("conceal-1", false))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), string(minted)) {
		t.Fatalf("concealed value: %d %s", rec.Code, rec.Body.String())
	}
	p.set(func(p *plannerExecutor) { p.conceal = nil })
	h.executor.output = json.RawMessage(`{"echo":"` + string(minted) + `"}`)
	if rec = post(t, h.gw, readCall("conceal-2", false)); !strings.Contains(rec.Body.String(), string(minted)) {
		t.Fatalf("control: an unconcealed value was scrubbed: %s", rec.Body.String())
	}
	if (Call{}).Conceal(minted) {
		t.Fatal("Conceal outside a gateway call")
	}
	if (Call{secrets: &secretBinder{}}).Conceal(nil) {
		t.Fatal("Conceal of an empty value")
	}
}
