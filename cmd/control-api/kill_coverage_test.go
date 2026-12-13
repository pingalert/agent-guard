package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/a2a"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// control-api's points report enforcement coverage through killPoint; the applies table in
// internal/shared/kill is pinned against the subjects the composed points send.

// coverageSpy is a kill.CoverageSink that records each report as point/tenant.
type coverageSpy struct {
	mu      sync.Mutex
	reports []string
}

func (s *coverageSpy) Report(_ context.Context, tenantID, point string, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reports = append(s.reports, point+"/"+tenantID)
	return nil
}

func (s *coverageSpy) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.reports...)
}

// steppedClock is a recorder clock the test moves by hand.
type steppedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *steppedClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *steppedClock) step() {
	c.mu.Lock()
	c.now = c.now.Add(kill.CoverageReportInterval)
	c.mu.Unlock()
}

func coverageRecorder(t *testing.T) (*kill.CoverageRecorder, *coverageSpy, *steppedClock) {
	t.Helper()
	spy, clock := &coverageSpy{}, &steppedClock{now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	return kill.NewCoverageRecorder(spy, clock.Now, slog.New(slog.NewTextHandler(io.Discard, nil))), spy, clock
}

func drainCoverage(t *testing.T, r *kill.CoverageRecorder) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.Drain(ctx); err != nil {
		t.Fatalf("drain: %v", err)
	}
}

// TestKillPointReportsCoverage (F16): an allow and a deny each report the point for the subject's tenant; a
// checker error reports nothing; a point without a recorder still decides.
func TestKillPointReportsCoverage(t *testing.T) {
	rec, spy, clock := coverageRecorder(t)
	subject := kill.Subject{TenantID: tenantA, AgentID: fixedAgentID, Purpose: "evaluate"}
	point := func(next kill.Checker) killPoint {
		return killPoint{point: killPointModelGateway, next: next, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), coverage: rec}
	}

	if d, err := point(noKills{}).Check(tenantACtx(t), subject); d.Denied || err != nil {
		t.Fatalf("allow = %+v, %v", d, err)
	}
	drainCoverage(t, rec)
	clock.step()
	deny := &scriptedChecker{decide: func(kill.Subject) kill.Decision {
		return kill.Decision{Denied: true, Scope: kill.ScopeTenant, KillID: denyAllKill}
	}}
	if d, err := point(deny).Check(tenantACtx(t), subject); !d.Denied || err != nil {
		t.Fatalf("deny = %+v, %v", d, err)
	}
	drainCoverage(t, rec)
	want := []string{"modelgw/" + tenantA, "modelgw/" + tenantA}
	if got := spy.got(); !slices.Equal(got, want) {
		t.Fatalf("reports after an allow and a deny = %v, want %v", got, want)
	}

	clock.step()
	failure := errors.New("kills unreadable")
	if _, err := point(&scriptedChecker{err: failure}).Check(tenantACtx(t), subject); err != failure {
		t.Fatalf("error = %v", err)
	}
	drainCoverage(t, rec)
	if got := spy.got(); !slices.Equal(got, want) {
		t.Fatalf("a failed read reported: %v", got)
	}

	bare := killPoint{point: killPointModelGateway, next: noKills{}, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if d, err := bare.Check(tenantACtx(t), subject); d.Denied || err != nil {
		t.Fatalf("point without a recorder = %+v, %v", d, err)
	}
}

// TestKillPointsAreCoveragePoints (F13): control-api's point names are the closed set's.
func TestKillPointsAreCoveragePoints(t *testing.T) {
	got := map[string]string{"modelgw": killPointModelGateway, "a2a": killPointPeerCall, "run_start": killPointRunStart,
		"runtime": killPointRuntime, "hitl": killPointHITL}
	for want, constant := range got {
		if constant != want {
			t.Fatalf("control-api point %q, want %q", constant, want)
		}
	}
	all := []string{kill.PointToolGW, kill.PointContextFW, killPointModelGateway, killPointPeerCall, killPointRunStart, killPointRuntime, killPointHITL}
	points := kill.EnforcementPoints()
	sort.Strings(all)
	sort.Strings(points)
	if !slices.Equal(all, points) {
		t.Fatalf("control-api points with toolgw and contextfw = %v, want kill.EnforcementPoints() %v", all, points)
	}
}

// TestKillGuardsReportCoverage (F16): killGuard and killStartGuard report through the composition's recorder;
// without a kill composition there is none.
func TestKillGuardsReportCoverage(t *testing.T) {
	if (&deps{}).killCoverage() != nil {
		t.Fatal("a recorder without a kill composition")
	}
	rec, spy, _ := coverageRecorder(t)
	d := &deps{killChecker: noKills{}, kill: &killComposition{coverage: rec}}
	if d.killCoverage() != rec {
		t.Fatal("killCoverage is not the composition's recorder")
	}
	guard, err := d.killGuard(killPointModelGateway)
	if err != nil {
		t.Fatal(err)
	}
	if err = guard.Check(tenantACtx(t), kill.Subject{TenantID: tenantA, Purpose: "evaluate"}); err != nil {
		t.Fatal(err)
	}
	drainCoverage(t, rec)
	in := agent.StartGuardInput{TenantID: tenantA, AgentID: spyAgent, AgentVersionID: spyVersion, Purpose: "evaluate", Environment: "local"}
	if err = d.killStartGuard()(tenantACtx(t), nil, in); err != nil {
		t.Fatal(err)
	}
	drainCoverage(t, rec)
	want := []string{"modelgw/" + tenantA, "run_start/" + tenantA}
	if got := spy.got(); !slices.Equal(got, want) {
		t.Fatalf("reports = %v, want %v", got, want)
	}
}

// TestKillCoverageApplies (F19): the applies table equals what the composed points send: a scope applies at a
// point unless the point's subject marks it not applicable, and agent_version applies everywhere (an owned
// version kill still denies the agent); toolgw, contextfw and hitl apply to every scope.
func TestKillCoverageApplies(t *testing.T) {
	scopes := []kill.Scope{kill.ScopeTenant, kill.ScopePurpose, kill.ScopeAgent, kill.ScopeAgentVersion, kill.ScopeTool}
	sent := map[string][]kill.Subject{}

	resolved, install, err := resolveInstall(allInstall(), false, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	checker := &denyAll{}
	objects, budget := newStubObjects(), newMemBudget()
	objects.seedPrompt(t, tenantA, "prompts/demo.txt", "hello gateway")
	comp, d, ents := testComposition(t, func(d *deps) {
		d.resolved, d.install, d.objects, d.gatewayBudget = resolved, install, objects, budget
		d.cfg.completion.gatewayMock = true
		d.metrics = newCompositionMetrics()
		d.killChecker = checker
		if err := d.composeCompletion(&boot{}); err != nil {
			t.Fatal(err)
		}
	})
	if d.gateway == nil {
		t.Fatal("gateway not composed")
	}
	ents.set(tenantA, string(modelgw.PackID), "enabled")
	ents.set(tenantA, string(a2a.Pack), "enabled")
	if w := do(comp.handler, sessionRequest(http.MethodPost, "/api/v1/model-gateway/completions", completionBody("mock-echo", "prompts/demo.txt", "k-cov-1"), csrfA)); w.Code != http.StatusForbidden {
		t.Fatalf("killed completion = %d %s, want 403", w.Code, w.Body.String())
	}
	sent[kill.PointModelGW] = checker.subjects()
	body := `{"caller_agent_id":"01900000-0000-7000-8000-0000000a9e11","callee_agent_id":"01900000-0000-7000-8000-0000000a9e12",` +
		`"capability":"github.pr.merge","environment":"prod-saas","trust_tier":"internal"}`
	r := sessionRequest(http.MethodPost, "/v1/a2a/peer-calls", body, csrfA)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "peer-cov-1")
	if w := do(comp.handler, r); w.Code != http.StatusForbidden {
		t.Fatalf("killed peer-call create = %d %s, want 403", w.Code, w.Body.String())
	}
	sent[kill.PointA2A] = checker.subjects()[len(sent[kill.PointModelGW]):]

	runChecker := &denyAll{}
	_, start := startRunComposition(t, func(d *deps) { d.killChecker = runChecker })
	if rec := start("run-cov-1"); rec.Code != http.StatusForbidden {
		t.Fatalf("killed run start = %d %s, want 403", rec.Code, rec.Body.String())
	}
	sent[kill.PointRunStart] = runChecker.subjects()

	rtChecker := &denyAll{}
	entDB, rtEnts := fakeEntDB(t)
	rd := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "noop"}}, db: runSpyDB(t),
		ents: entitlement.NewPostgres(entDB, nil, nil, allInstall()), metrics: newCompositionMetrics(),
		killChecker: rtChecker, killAgentOf: fixedAgent}
	if err := rd.registerCompletionMetrics(); err != nil {
		t.Fatal(err)
	}
	rc, err := rd.newRuntimeComposition(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	rtEnts.set(tenantA, string(runtime.Pack), "enabled")
	ctx := runtime.WithActor(tenantACtx(t), runtime.Actor{PrincipalID: principalA, Role: "operator", RequestID: "01900000-0000-7000-8000-0000000000c9",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef"})
	if err = rc.manager.Adopt(ctx, runtime.AgentRun{ID: spyRun, TenantID: tenantA, AgentVersionID: spyVersion, Purpose: "evaluate",
		Environment: "local", State: runtime.RunRunning, StartedAt: time.Now().UTC()}); !errors.Is(err, runtime.ErrForbidden) {
		t.Fatalf("adopt of a killed agent's run = %v, want runtime.ErrForbidden", err)
	}
	sent[kill.PointRuntime] = rtChecker.subjects()

	for point, subjects := range sent {
		if len(subjects) == 0 {
			t.Fatalf("the %s composition sent no subject", point)
		}
		for _, subject := range subjects {
			for _, scope := range scopes {
				want := scope == kill.ScopeAgentVersion || !slices.Contains(subject.NotApplicable, scope)
				if got := kill.CoverageApplies(scope, point); got != want {
					t.Fatalf("CoverageApplies(%s, %s) = %v; the point's subject marks not applicable %v", scope, point, got, subject.NotApplicable)
				}
			}
		}
	}
	for _, point := range []string{kill.PointToolGW, kill.PointContextFW, kill.PointHITL} {
		for _, scope := range scopes {
			if !kill.CoverageApplies(scope, point) {
				t.Fatalf("a %s kill does not apply at %s", scope, point)
			}
		}
	}
}
