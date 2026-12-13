package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// unit tests: the capped pre-approval of the risk gate (preapproval.go) through the
// gateway, on an in-memory counter and recorder. The Valkey and PostgreSQL half is
// preapproval_integration_test.go.

// memCounter is an in-memory ratelimit.Counter: an atomic increment per key.
type memCounter struct {
	mu     sync.Mutex
	counts map[string]int64
	ttls   map[string]time.Duration
	err    error
	fixed  *int64
	calls  int
}

func (m *memCounter) IncrWindow(_ context.Context, key string, window time.Duration) (int64, time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.err != nil {
		return 0, 0, m.err
	}
	if m.fixed != nil {
		return *m.fixed, window, nil
	}
	if m.counts == nil {
		m.counts, m.ttls = map[string]int64{}, map[string]time.Duration{}
	}
	m.counts[key]++
	m.ttls[key] = window
	return m.counts[key], window, nil
}

func (m *memCounter) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func (m *memCounter) snapshot() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int64{}
	for key, n := range m.counts {
		out[key] = n
	}
	return out
}

const (
	preApprovalGrant = "01999999-0000-7000-8000-00000000d0b2"
	otherAgent       = "01999999-0000-7000-8000-0000000000e9"
)

// preApprovalRig is the P4 pipeline of one authenticated caller over a tenant policy, a
// delegation from Alice to the agent for dataset.read and dataset.write on staging, and a risk
// gate that scores every call the same.
type preApprovalRig struct {
	h        *harness
	handler  http.Handler
	versions *versionRig
	counter  *memCounter
	clock    *stepClock
}

func newPreApprovalRig(t *testing.T, trusted *policy.TrustedContext, score int, overlay string) *preApprovalRig {
	t.Helper()
	r := &preApprovalRig{versions: newVersionRig(t), counter: &memCounter{}, clock: newStepClock()}
	if overlay != "" {
		r.versions.source.set(trusted.TenantID, publishedRow(t, r.versions.keys.signer, trusted.TenantID, 1, overlay))
	}
	r.h = newTenantHarness(t, trusted, true, r.versions.policy)
	r.handler = WithApprovalToken(r.h.gw)
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	grant := delegation.Delegation{
		ID: preApprovalGrant, TenantID: tenantA, GrantorPrincipalID: types.PrincipalID(aliceP), GranteePrincipalID: types.PrincipalID(agentP4),
		Capabilities: []string{"dataset.read", "dataset.write"}, Environments: []string{"staging"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: now.Add(time.Hour), ChainDepth: 1,
		SponsorPrincipalID: sponsorP, State: delegation.StateActive, CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	store := &memDelegations{sponsors: map[string]string{agentP4: sponsorP}, grants: []delegation.Delegation{grant}}
	if err := RegisterDelegationChecker(SharedDelegationChecker{Checker: delegation.Checker{Resolver: store, Now: func() time.Time { return now }}}); err != nil {
		t.Fatal(err)
	}
	r.installRisk(t, score)
	return r
}

func (r *preApprovalRig) riskGate(t *testing.T, score int) RiskGateHook {
	t.Helper()
	hook := riskHook(score)
	hook.Map = loadRiskMap(t)
	var err error
	if hook.PreApprovals, err = NewPreApprovals(r.counter, r.clock.Now, quietLogger()); err != nil {
		t.Fatal(err)
	}
	return hook
}

func (r *preApprovalRig) installRisk(t *testing.T, score int) {
	t.Helper()
	if err := InstallRiskGate(r.riskGate(t, score)); err != nil {
		t.Fatal(err)
	}
}

var preApprovalKeys atomic.Int64

// preApprovedCall is the agent's call of a capability on staging with a fresh idempotency key.
func preApprovedCall(capability string, dryRun bool) map[string]any {
	args := any(readArgs)
	if capability == "dataset.write" {
		args = map[string]any{"dataset": "support-tickets"}
	}
	return invocation(delegatedEnvelope(agentP4, capability, "staging", fmt.Sprintf("d16b2-pre-%d", preApprovalKeys.Add(1)), aliceP), 1, args, dryRun)
}

func (r *preApprovalRig) post(t *testing.T, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	return post(t, r.handler, body)
}

func preApprovalCounterKey(tenant, agent, day, capability string) string {
	return "toolgw/preapproval/v1/" + tenant + "/" + agent + "/" + day + "/" + capability
}

// TestPreApprovalReleasesWithinTheCap: under the cap the risk gate's hold is lifted and the
// call executes; its record is the ordinary allowed one (reason policy_allow) and its facts
// are stage pre_approval, reason pre_approved, the score and the approve band. At the cap the
// normal hold applies again. The counter is one key per tenant, agent, UTC day and capability.
func TestPreApprovalReleasesWithinTheCap(t *testing.T) {
	overlay := overlayOf([]string{"dataset.read", "dataset.write"}, agentP4+"/dataset.read/2")
	r := newPreApprovalRig(t, trustedAgent(tenantA, agentP4), 79, overlay)
	label := lastLabelOf(t, r)
	facts := func(stage string, reasons ...string) DecisionFacts {
		return DecisionFacts{Stage: stage, Reasons: reasons, PrincipalType: "agent", RiskScore: scoreOf(79), RiskDecision: RiskApprove, DelegationID: preApprovalGrant}
	}
	released := facts(StagePreApproval, reasonPreApproved)
	released.Reason = reasonPreApproved
	for i := 1; i <= 2; i++ {
		if rec := r.post(t, preApprovedCall("dataset.read", false)); rec.Code != 200 {
			t.Fatalf("call %d under the cap = %d %s", i, rec.Code, rec.Body.String())
		}
		got := lastRecord(t, r.h)
		assertFacts(t, got, "allowed", "policy_allow", released)
		if got.PolicyBundle != label {
			t.Fatalf("label of a pre-approved call = %q, want %q", got.PolicyBundle, label)
		}
	}
	if r.h.executor.calls.Load() != 2 {
		t.Fatalf("executions = %d, want 2", r.h.executor.calls.Load())
	}
	// The third call of the day is held as if there were no entry.
	rec := r.post(t, preApprovedCall("dataset.read", false))
	assertErrorV1(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	assertFacts(t, lastRecord(t, r.h), "denied", "hitl_required", facts(StageRisk, "hitl_required"))
	if r.h.executor.calls.Load() != 2 {
		t.Fatal("a call above the cap executed")
	}
	key := preApprovalCounterKey(tenantA, agentP4, "20261011", "dataset.read")
	if counts := r.counter.snapshot(); len(counts) != 1 || counts[key] != 3 || r.counter.ttls[key] != 48*time.Hour {
		t.Fatalf("counters = %v (ttl %s), want one key %s at 3 kept 48h", counts, r.counter.ttls[key], key)
	}
}

// lastLabelOf is the audit label of the rig's published version.
func lastLabelOf(t *testing.T, r *preApprovalRig) string {
	t.Helper()
	resolved, err := r.versions.policy.resolve(boundTo(t, tenantA))
	if err != nil || resolved.version == nil {
		t.Fatalf("the rig's version is not usable: %+v, %v", resolved, err)
	}
	return resolved.version.label
}

// TestPreApprovalNeverReleasesOutsideItsCondition: everything but the exact condition is the
// gate's normal outcome, and nothing is counted.
func TestPreApprovalNeverReleasesOutsideItsCondition(t *testing.T) {
	entry := agentP4 + "/dataset.read/5"
	both := []string{"dataset.read", "dataset.write"}
	agent := trustedAgent(tenantA, agentP4)
	held := func(t *testing.T, r *preApprovalRig, body map[string]any, status int, reason string) {
		t.Helper()
		executed := r.h.executor.calls.Load()
		rec := r.post(t, body)
		if rec.Code != status {
			t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
		}
		if got := lastRecord(t, r.h); got.Outcome != "denied" || got.Reason != reason || got.Decision.Stage != StageRisk || got.Decision.Reason != "" {
			t.Fatalf("record = %s/%s at %s (%+v), want denied/%s at risk", got.Outcome, got.Reason, got.Decision.Stage, got.Decision, reason)
		}
		if r.counter.callCount() != 0 || r.h.executor.calls.Load() != executed {
			t.Fatalf("counted %d times, executed %d more", r.counter.callCount(), r.h.executor.calls.Load()-executed)
		}
	}

	t.Run("a dry run consumes nothing and is held", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlayOf(both, entry))
		held(t, r, preApprovedCall("dataset.read", true), 412, "hitl_required")
	})
	t.Run("another capability of the same agent", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlayOf(both, entry))
		held(t, r, preApprovedCall("dataset.write", false), 412, "hitl_required")
	})
	t.Run("an entry for another agent", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlayOf(both, otherAgent+"/dataset.read/5"))
		held(t, r, preApprovedCall("dataset.read", false), 412, "hitl_required")
	})
	t.Run("no entry at all", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlayOf(both))
		held(t, r, preApprovedCall("dataset.read", false), 412, "hitl_required")
	})
	t.Run("the deny band is still denied", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 95, overlayOf(both, entry))
		held(t, r, preApprovedCall("dataset.read", false), 403, "risk_exceeded")
	})
	t.Run("the step-up band is still held", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 55, overlayOf(both, entry))
		held(t, r, preApprovedCall("dataset.read", false), 412, "step_up_required")
	})
	t.Run("a score the scorer did not produce is still denied", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlayOf(both, entry))
		hook := r.riskGate(t, 79)
		hook.Scorer = func(RiskFactors) int { panic("no score") }
		if err := InstallRiskGate(hook); err != nil {
			t.Fatal(err)
		}
		held(t, r, preApprovedCall("dataset.read", false), 403, "risk_map_error")
	})
	t.Run("the allow band needs no pre-approval and consumes none", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 12, overlayOf(both, entry))
		if rec := r.post(t, preApprovedCall("dataset.read", false)); rec.Code != 200 {
			t.Fatalf("allow band = %d %s", rec.Code, rec.Body.String())
		}
		if got := lastRecord(t, r.h); got.Decision.Stage != StagePolicy || got.Decision.Reason != "" || r.counter.callCount() != 0 {
			t.Fatalf("allow band record = %+v, counted %d", got.Decision, r.counter.callCount())
		}
	})
	t.Run("a caller that is not an agent, named by the entry", func(t *testing.T) {
		user := trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)
		r := newPreApprovalRig(t, user, 79, overlayOf(both, principalA+"/dataset.read/5"))
		env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
		env["idempotency_key"] = "d16b2-pre-user"
		held(t, r, invocation(env, 1, readArgs, false), 412, "hitl_required")
	})
	t.Run("an agent id in the envelope's delegation chain is not the caller", func(t *testing.T) {
		// The entry names Alice, who is in the chain; the authenticated caller is the agent.
		r := newPreApprovalRig(t, agent, 79, overlayOf(both, aliceP+"/dataset.read/5"))
		held(t, r, preApprovedCall("dataset.read", false), 412, "hitl_required")
	})
	t.Run("the platform default decided: no version, no pre-approval", func(t *testing.T) {
		// No version row: the default (the unforked platform policy) denies an agent's read at
		// the first gate, so decide with a permissive default to reach the risk gate.
		r := newPreApprovalRig(t, agent, 79, "")
		gw, err := New(Options{Authenticator: fakeAuth{trusted: agent}, Capabilities: r.h.caps, Policy: allowAllPolicy(), Recorder: r.h.recorder,
			PackEnabled: func(context.Context) bool { return true }, Logger: quietLogger(), IdentityPackEnabled: func(context.Context) bool { return true },
			TenantPolicy: r.versions.policy})
		if err != nil {
			t.Fatal(err)
		}
		r.handler = WithApprovalToken(gw)
		held(t, r, preApprovedCall("dataset.read", false), 412, "hitl_required")
	})
	t.Run("no tenant policy at all", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlayOf(both, entry))
		gw, err := New(Options{Authenticator: fakeAuth{trusted: agent}, Capabilities: r.h.caps, Policy: allowAllPolicy(), Recorder: r.h.recorder,
			PackEnabled: func(context.Context) bool { return true }, Logger: quietLogger(), IdentityPackEnabled: func(context.Context) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		r.handler = WithApprovalToken(gw)
		held(t, r, preApprovedCall("dataset.read", false), 412, "hitl_required")
	})
	t.Run("a refused version: the call never reaches the risk gate", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlayOf(both, entry))
		broken := publishedRow(t, r.versions.keys.signer, tenantA, 2, overlayOf(both, entry))
		broken.Signature = ""
		r.versions.source.set(tenantA, broken)
		r.versions.clock.advance(MaxPolicyVersionCacheTTL)
		assertErrorV1(t, r.post(t, preApprovedCall("dataset.read", false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		if got := lastRecord(t, r.h); got.Reason != reasonPolicyVersionInvalid || r.counter.callCount() != 0 {
			t.Fatalf("refused version = %s, counted %d", got.Reason, r.counter.callCount())
		}
	})
	t.Run("no counter", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlayOf(both, entry))
		hook := r.riskGate(t, 79)
		hook.PreApprovals = nil
		if err := InstallRiskGate(hook); err != nil {
			t.Fatal(err)
		}
		held(t, r, preApprovedCall("dataset.read", false), 412, "hitl_required")
		if _, err := NewPreApprovals(nil, nil, nil); err == nil {
			t.Fatal("pre-approvals built without a counter")
		}
	})
}

// TestPreApprovalCounterFailureIsTheNormalHold: a counter that cannot be reached, or answers
// something that is not a count, never releases a call.
func TestPreApprovalCounterFailureIsTheNormalHold(t *testing.T) {
	r := newPreApprovalRig(t, trustedAgent(tenantA, agentP4), 79, overlayOf([]string{"dataset.read"}, agentP4+"/dataset.read/5"))
	zero, negative := int64(0), int64(-3)
	for name, broken := range map[string]func(){
		"unreachable":    func() { r.counter.err, r.counter.fixed = errors.New("valkey down"), nil },
		"a count of 0":   func() { r.counter.err, r.counter.fixed = nil, &zero },
		"negative count": func() { r.counter.err, r.counter.fixed = nil, &negative },
	} {
		broken()
		calls := r.counter.callCount()
		assertErrorV1(t, r.post(t, preApprovedCall("dataset.read", false)), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
		if got := lastRecord(t, r.h); got.Reason != "hitl_required" || got.Decision.Stage != StageRisk || r.counter.callCount() != calls+1 {
			t.Fatalf("%s: record %s at %s after %d counter calls", name, got.Reason, got.Decision.Stage, r.counter.callCount()-calls)
		}
	}
	if r.h.executor.calls.Load() != 0 {
		t.Fatal("a call executed while the counter was unusable")
	}
	// The counter is back: the entry applies again.
	r.counter.err, r.counter.fixed = nil, nil
	if rec := r.post(t, preApprovedCall("dataset.read", false)); rec.Code != 200 {
		t.Fatalf("after the counter is back = %d %s", rec.Code, rec.Body.String())
	}
}

// TestPreApprovalParallelCallsReleaseExactlyTheCap: N calls at once against a cap of K release
// exactly K (the increment is the only shared state, and it is atomic).
func TestPreApprovalParallelCallsReleaseExactlyTheCap(t *testing.T) {
	const calls, limit = 40, 7
	r := newPreApprovalRig(t, trustedAgent(tenantA, agentP4), 79, overlayOf([]string{"dataset.read"}, fmt.Sprintf("%s/dataset.read/%d", agentP4, limit)))
	var wg sync.WaitGroup
	var released, held atomic.Int64
	for i := 0; i < calls; i++ {
		body := preApprovedCall("dataset.read", false)
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch r.post(t, body).Code {
			case 200:
				released.Add(1)
			case 412:
				held.Add(1)
			}
		}()
	}
	wg.Wait()
	if released.Load() != limit || held.Load() != calls-limit || r.h.executor.calls.Load() != limit {
		t.Fatalf("released %d, held %d, executed %d; want %d, %d, %d", released.Load(), held.Load(), r.h.executor.calls.Load(), limit, calls-limit, limit)
	}
	var allowed, preApproved int
	for _, rec := range recordsOf(r.h) {
		if rec.Outcome == "allowed" {
			allowed++
			if rec.Decision.Stage == StagePreApproval && rec.Decision.Reason == reasonPreApproved {
				preApproved++
			}
		}
	}
	if allowed != limit || preApproved != limit {
		t.Fatalf("allowed records = %d, pre-approved = %d, want %d", allowed, preApproved, limit)
	}
}

// TestPreApprovalUTCDayBoundary: the cap is per UTC day. The last second of a day and the
// first of the next count on different keys, whatever zone the gateway's clock reports.
func TestPreApprovalUTCDayBoundary(t *testing.T) {
	r := newPreApprovalRig(t, trustedAgent(tenantA, agentP4), 79, overlayOf([]string{"dataset.read"}, agentP4+"/dataset.read/1"))
	kiritimati := time.FixedZone("UTC+14", 14*60*60)
	r.clock.set(time.Date(2026, 10, 11, 23, 59, 59, 0, time.UTC).In(kiritimati)) // already the 12th there
	if rec := r.post(t, preApprovedCall("dataset.read", false)); rec.Code != 200 {
		t.Fatalf("first call of the 11th = %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, r.post(t, preApprovedCall("dataset.read", false)), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	r.clock.advance(time.Second) // 2026-10-12T00:00:00Z
	if rec := r.post(t, preApprovedCall("dataset.read", false)); rec.Code != 200 {
		t.Fatalf("first call of the 12th = %d %s", rec.Code, rec.Body.String())
	}
	assertErrorV1(t, r.post(t, preApprovedCall("dataset.read", false)), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	want := map[string]int64{
		preApprovalCounterKey(tenantA, agentP4, "20261011", "dataset.read"): 2,
		preApprovalCounterKey(tenantA, agentP4, "20261012", "dataset.read"): 2,
	}
	got := r.counter.snapshot()
	if len(got) != len(want) {
		t.Fatalf("counters = %v, want %v", got, want)
	}
	for key, n := range want {
		if got[key] != n {
			t.Fatalf("counters = %v, want %v", got, want)
		}
	}
}

// TestPreApprovalLiftsOnlyTheRiskHold: a presented approval token takes the approval path and
// consumes nothing; the autonomy gate still holds an approve-band call and still refuses a
// high-consequence tool; a kill after a pre-approval still denies (in each case the place is
// used); an executor failure after a pre-approval is the ordinary failed row.
func TestPreApprovalLiftsOnlyTheRiskHold(t *testing.T) {
	overlay := overlayOf([]string{"dataset.read"}, agentP4+"/dataset.read/5")
	agent := trustedAgent(tenantA, agentP4)

	t.Run("a presented token is redeemed, nothing is counted", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlay)
		redeemed := 0
		gate := ApprovalGateHook{Risk: r.riskGate(t, 79), Redeem: func(ctx context.Context, _ string, _ TokenBinding) (string, error) {
			redeemed++
			RecordApproval(ctx, approvalUnit)
			return "", nil
		}}
		if err := InstallApprovalGate(gate); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(preApprovedCall("dataset.read", false))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw))
		req.Header.Set(ApprovalTokenHeader, "hitl1.unit.token")
		rec := httptest.NewRecorder()
		r.handler.ServeHTTP(rec, req)
		if rec.Code != 200 || redeemed != 1 || r.counter.callCount() != 0 {
			t.Fatalf("call with a token = %d, redeemed %d, counted %d", rec.Code, redeemed, r.counter.callCount())
		}
		if got := lastRecord(t, r.h); got.Decision.Stage != StageApproval || got.Decision.ApprovalID != approvalUnit || got.Decision.Reason != "" {
			t.Fatalf("record of a call an approval released = %+v", got.Decision)
		}
		// Without a token the same gate releases on the pre-approval.
		if rec := r.post(t, preApprovedCall("dataset.read", false)); rec.Code != 200 || r.counter.callCount() != 1 || redeemed != 1 {
			t.Fatalf("call without a token = %d, counted %d, redeemed %d", rec.Code, r.counter.callCount(), redeemed)
		}
		if got := lastRecord(t, r.h); got.Decision.Stage != StagePreApproval || got.Decision.ApprovalID != "" {
			t.Fatalf("record of a pre-approved call behind the approval gate = %+v", got.Decision)
		}
	})
	t.Run("the autonomy gate still decides", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			high   bool
			status int
			reason string
		}{
			{name: "an approve-band call needs its human approval", status: 412, reason: "hitl_required"},
			{name: "a high-consequence tool needs its two approvers", high: true, status: 403, reason: "maker_checker_required"},
		} {
			r := newPreApprovalRig(t, agent, 79, overlay)
			t.Cleanup(resetAutonomyGate)
			rig := &autonomyRig{high: tc.high, decision: "absent"}
			if err := InstallAutonomyGate(rig.hook(t)); err != nil {
				t.Fatal(err)
			}
			if rec := r.post(t, preApprovedCall("dataset.read", false)); rec.Code != tc.status {
				t.Fatalf("%s: status = %d %s, want %d", tc.name, rec.Code, rec.Body.String(), tc.status)
			}
			got := lastRecord(t, r.h)
			if got.Outcome != "denied" || got.Reason != tc.reason || got.Decision.Stage != StageAutonomy || got.Decision.Reason != "" ||
				got.Decision.RiskDecision != RiskApprove || r.h.executor.calls.Load() != 0 {
				t.Fatalf("%s: record = %s/%s %+v, executed %d", tc.name, got.Outcome, got.Reason, got.Decision, r.h.executor.calls.Load())
			}
			if r.counter.callCount() != 1 {
				t.Fatalf("%s: counted %d, want the place used once", tc.name, r.counter.callCount())
			}
			resetAutonomyGate()
		}
	})
	t.Run("a kill still denies", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlay)
		if err := RegisterKillPoller(killAll{}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, r.post(t, preApprovedCall("dataset.read", false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		got := lastRecord(t, r.h)
		if got.Outcome != "denied" || got.Reason != "kill_switch" || got.Decision.Stage != StageKill || got.Decision.Reason != "" || r.h.executor.calls.Load() != 0 {
			t.Fatalf("killed pre-approved call = %s/%s %+v", got.Outcome, got.Reason, got.Decision)
		}
		if r.counter.callCount() != 0 {
			t.Fatalf("counted %d, want no place used: the kill decides before the risk gate", r.counter.callCount())
		}
	})
	t.Run("an executor failure is the ordinary failed row", func(t *testing.T) {
		r := newPreApprovalRig(t, agent, 79, overlay)
		if err := RegisterExecutor(failingExecutor{}); err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, r.post(t, preApprovedCall("dataset.read", false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
		rows := recordsOf(r.h)
		if len(rows) != 2 || rows[0].Decision.Stage != StagePreApproval || rows[0].Decision.Reason != reasonPreApproved ||
			rows[1].Outcome != "failed" || rows[1].Decision.Stage != StageExecutor || rows[1].Decision.Reason != "" {
			t.Fatalf("rows = %+v", rows)
		}
	})
}

// TestParsePreApprovals: what the schema promises is read; anything else refuses the overlay.
func TestParsePreApprovals(t *testing.T) {
	got, err := parsePreApprovals([]byte(overlayOf([]string{"dataset.read"}, agentP4+"/dataset.read/3", otherAgent+"/dataset.read/10000")))
	if err != nil || len(got) != 2 || got[preApprovalKey{agentP4, "dataset.read"}] != 3 || got[preApprovalKey{otherAgent, "dataset.read"}] != 10000 {
		t.Fatalf("parsed = %v, %v", got, err)
	}
	if got, err = parsePreApprovals([]byte(`{"capabilities":[]}`)); err != nil || len(got) != 0 {
		t.Fatalf("no entries = %v, %v", got, err)
	}
	for name, overlay := range map[string]string{
		"not an object":    `[]`,
		"not a list":       `{"pre_approvals":{"agent_id":"x"}}`,
		"agent not a UUID": `{"pre_approvals":[{"agent_id":"agent-one","capability":"dataset.read","max_per_day":1}]}`,
		"upper-case UUID":  `{"pre_approvals":[{"agent_id":"01999999-0000-7000-8000-0000000000E7","capability":"dataset.read","max_per_day":1}]}`,
		"no capability":    `{"pre_approvals":[{"agent_id":"` + agentP4 + `","capability":"","max_per_day":1}]}`,
		"zero cap":         `{"pre_approvals":[{"agent_id":"` + agentP4 + `","capability":"dataset.read","max_per_day":0}]}`,
		"negative cap":     `{"pre_approvals":[{"agent_id":"` + agentP4 + `","capability":"dataset.read","max_per_day":-1}]}`,
		"fractional cap":   `{"pre_approvals":[{"agent_id":"` + agentP4 + `","capability":"dataset.read","max_per_day":1.5}]}`,
		"text cap":         `{"pre_approvals":[{"agent_id":"` + agentP4 + `","capability":"dataset.read","max_per_day":"9"}]}`,
		"two entries for one agent and capability": `{"pre_approvals":[{"agent_id":"` + agentP4 + `","capability":"dataset.read","max_per_day":1},` +
			`{"agent_id":"` + agentP4 + `","capability":"dataset.read","max_per_day":9}]}`,
	} {
		if got, err := parsePreApprovals([]byte(overlay)); err == nil {
			t.Errorf("%s: parsed %v", name, got)
		}
	}
}
