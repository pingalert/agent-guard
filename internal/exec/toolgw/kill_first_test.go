package toolgw

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// unit tests: the kill stage runs right after argument validation, before the run taint, the
// first gate and every later guard.

// laterGates records every gate after the kill stage that a call reached, in order.
type laterGates struct {
	mu   sync.Mutex
	hits []string
}

func (l *laterGates) hit(gate string) { l.mu.Lock(); l.hits = append(l.hits, gate); l.mu.Unlock() }

func (l *laterGates) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	got := l.hits
	l.hits = nil
	return got
}

type laterDelegation struct{ l *laterGates }

func (d laterDelegation) Check(context.Context, Call, *platformv1.ActionEnvelopeV1) (DelegationDecision, error) {
	d.l.hit("delegation")
	return DelegationDecision{Depth: 2}, nil
}

type laterIdentity struct{ l *laterGates }

func (i laterIdentity) Verify(context.Context, Call, *platformv1.ActionEnvelopeV1) error {
	i.l.hit("identity")
	return nil
}

// laterRisk holds every call it sees in the approve band: 412 hitl_required, a request for a human.
type laterRisk struct{ l *laterGates }

func (r laterRisk) Evaluate(context.Context, Call, *platformv1.ActionEnvelopeV1) error {
	r.l.hit("risk")
	return &PreconditionError{Reason: "hitl_required"}
}

// killOnRecheck finds no kill at the kill stage and a kill at every later check: a kill the gateway
// sees only while the call is in the later gates (the re-check).
type killOnRecheck struct{ seen atomic.Int32 }

func (k *killOnRecheck) Denied(context.Context, Call) (bool, error) { return k.seen.Add(1) > 1, nil }

// downOnRecheck decides "no kill" at the kill stage and cannot decide at every later check: a kill
// guard that goes down while the call is in the later gates.
type downOnRecheck struct{ seen atomic.Int32 }

func (k *downOnRecheck) Denied(context.Context, Call) (bool, error) {
	if k.seen.Add(1) > 1 {
		return false, errors.New("guard down")
	}
	return false, nil
}

type laterRunReader struct{ l *laterGates }

func (r laterRunReader) Get(context.Context, string, string) (taint.Taint, error) {
	r.l.hit("run_taint")
	return taint.Taint{}, nil
}

// TestKillDecidesBeforeEveryLaterGate: with agp.identity on, an agent call
// through a delegation chain that names a run and that the risk gate would hold for approval (412
// hitl_required) is refused 403 at the kill stage once the caller or a link of its chain is killed: no
// run-taint read, no first gate (the row carries no policy input or outcome), no delegation, identity
// or risk gate, no 412 and no side effect. The limiter still counts the call first. A kill that
// cannot be decided is 503 with no row and no later gate.
func TestKillDecidesBeforeEveryLaterGate(t *testing.T) {
	gates := &laterGates{}
	h := newP4Harness(t, trustedAgent(tenantA, agentB), true)
	limiter := &allowLimiter{}
	installRunTaintForTest(t, RunTaintHook{Reader: laterRunReader{gates}})
	for _, err := range []error{
		RegisterLimiter(limiter), RegisterDelegationChecker(laterDelegation{gates}), RegisterIdentityVerifier(laterIdentity{gates}),
		RegisterRiskGate(laterRisk{gates}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	f := newKillFabric(t)
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	call := func(key string) map[string]any {
		env := delegatedEnvelope(agentB, "dataset.read", "staging", key, aliceP, agentA)
		env["labels"].(map[string]any)[AgentRunLabel] = historyRun
		return invocation(env, 1, readArgs, false)
	}
	killDenied := func() float64 {
		return counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "denied", "stage": "kill"})
	}

	// 1. No kill: every later gate runs, and the risk gate holds the call for a human.
	assertErrorV1(t, post(t, h.gw, call("kill-first-1")), 412, "ERROR_CODE_V1_FAILED_PRECONDITION")
	if got := gates.take(); !slices.Equal(got, []string{"run_taint", "delegation", "identity", "risk"}) {
		t.Fatalf("1: gates reached = %v", got)
	}
	if rec := lastRecord(t, h); rec.Reason != "hitl_required" || rec.Decision.Stage != StageRisk {
		t.Fatalf("1: record = %s at %s", rec.Reason, rec.Decision.Stage)
	}

	// 2. A link of the chain is killed: killed_upstream at the kill stage, nothing later.
	killA := f.engage(t, tenantA, kill.ScopeAgent, agentA)
	f.clock.Advance(1100 * time.Millisecond)
	before := limiter.calls.Load()
	assertErrorV1(t, post(t, h.gw, call("kill-first-2")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := gates.take(); len(got) != 0 {
		t.Fatalf("2: a killed call reached %v", got)
	}
	rec := lastRecord(t, h)
	if rec.Reason != ReasonKilledUpstream || rec.Decision.Stage != StageKill || rec.Decision.KillID != killA ||
		len(rec.Decision.Input) != 0 || rec.Decision.PolicyOutcome != "" || rec.Decision.RiskScore != nil || rec.Decision.DelegationID != "" {
		t.Fatalf("2: record = %s %+v", rec.Reason, rec.Decision)
	}
	if limiter.calls.Load() != before+1 || killDenied() != 1 || h.sideEffects() != 0 {
		t.Fatalf("2: limiter %d -> %d, kill denies %v, side effects %d", before, limiter.calls.Load(), killDenied(), h.sideEffects())
	}

	// 3. The caller itself is killed too: kill_switch with its own kill, still nothing later.
	killB := f.engage(t, tenantA, kill.ScopeAgent, agentB)
	f.clock.Advance(1100 * time.Millisecond)
	assertErrorV1(t, post(t, h.gw, call("kill-first-3")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := gates.take(); len(got) != 0 {
		t.Fatalf("3: a killed call reached %v", got)
	}
	if rec := lastRecord(t, h); rec.Reason != kill.ReasonKillSwitch || rec.Decision.Stage != StageKill || rec.Decision.KillID != killB {
		t.Fatalf("3: record = %s %+v", rec.Reason, rec.Decision)
	}
	if got := counterValue(t, h.registry, "toolgw_kill_hits_total", nil); got != 2 || killDenied() != 2 {
		t.Fatalf("3: kill hits %v, kill denies %v", got, killDenied())
	}

	// 4. A kill that cannot be decided: 503, no row, no later gate.
	if err := RegisterKillPoller(fixedKill{false, errors.New("guard down")}); err != nil {
		t.Fatal(err)
	}
	rows := len(recordsOf(h))
	assertErrorV1(t, post(t, h.gw, call("kill-first-4")), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if got := gates.take(); len(got) != 0 || len(recordsOf(h)) != rows {
		t.Fatalf("4: gates %v, rows %d -> %d", got, rows, len(recordsOf(h)))
	}
	if got := counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "unavailable", "stage": "kill"}); got != 1 {
		t.Fatalf("4: unavailable at kill = %v", got)
	}
}

// TestKillStageOrder (ownership): gateway.go calls the kill stage exactly twice: after the
// argument schema and before the run taint, the first gate and the P4, P6 and hybrid guards, and again
// (the re-check) after the hybrid guard and before runHooks. runHooks no longer consults the kill hook;
// the stage histogram lists kill right after arguments.
func TestKillStageOrder(t *testing.T) {
	read := func(file string) string {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(src)
	}
	gateway := read("gateway.go")
	if n := strings.Count(gateway, "g.runKill("); n != 2 {
		t.Fatalf("gateway.go runKill calls = %d, want 2 (the kill stage and the re-check)", n)
	}
	order := []string{"ValidateArguments(", "g.runKill(", "runTokenStage(", "runTaintStage(", "g.authorizeTenant(", "g.runP4(", "g.runP6(", "g.runHybrid(", "g.runKill(", "g.runHooks("}
	last := -1
	for _, marker := range order {
		at := strings.Index(gateway[last+1:], marker)
		if at < 0 {
			t.Fatalf("gateway.go: no %s after the previous stage (%d); want order %v", marker, last, order)
		}
		last += 1 + at
	}
	execute := read("execute.go")
	body := execute[strings.Index(execute, "func (g *Gateway) runHooks("):]
	body = body[:strings.Index(body, "\n}\n")]
	if strings.Contains(body, ".Denied(") || strings.Contains(body, "latKill") {
		t.Fatal("runHooks still consults the kill hook")
	}
	kill, args, runTaint := slices.Index(latencyStages, latKill), slices.Index(latencyStages, latArguments), slices.Index(latencyStages, latRunTaint)
	runToken := slices.Index(latencyStages, latRunToken) // the run token sits between kill and run_taint
	if kill != args+1 || runToken != kill+1 || runTaint != runToken+1 {
		t.Fatalf("latencyStages = %v: kill must follow arguments and precede run_token, then run_taint", latencyStages)
	}
}

// TestKillRecheckFailsClosed (F4 at the re-check): a kill check that decides at the
// kill stage and cannot decide at the re-check refuses the call 503 at stage kill, with no decision
// row, no side effect and no executor call.
func TestKillRecheckFailsClosed(t *testing.T) {
	h := newHarness(t, trustedAgent(tenantA, agentA), allowAllPolicy())
	hook := &downOnRecheck{}
	if err := RegisterKillPoller(hook); err != nil {
		t.Fatal(err)
	}
	unavailable := func() float64 {
		return counterValue(t, h.registry, "toolgw_invocations_total", map[string]string{"result": "unavailable", "stage": "kill"})
	}
	rows, before := len(recordsOf(h)), unavailable()
	env := agentEnvelope(agentA, agentVersionA)
	env["idempotency_key"] = "kill-recheck-down"
	assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, false)), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if hook.seen.Load() != 2 {
		t.Fatalf("kill hook asked %d times, want 2 (the kill stage and the re-check)", hook.seen.Load())
	}
	if len(recordsOf(h)) != rows || h.sideEffects() != 0 || h.executor.calls.Load() != 0 {
		t.Fatalf("rows %d -> %d, side effects %d, executor calls %d", rows, len(recordsOf(h)), h.sideEffects(), h.executor.calls.Load())
	}
	if got := unavailable(); got != before+1 {
		t.Fatalf("unavailable at kill = %v, want %v", got, before+1)
	}
}
