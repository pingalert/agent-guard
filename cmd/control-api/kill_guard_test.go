package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/a2a"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// noKills is the kill reader of the unit compositions over fake databases: no kill applies.
type noKills struct{}

func (noKills) Check(context.Context, kill.Subject) (kill.Decision, error) {
	return kill.Decision{}, nil
}

// denyAll answers a tenant-scope deny for every subject and records each subject.
type denyAll struct {
	mu   sync.Mutex
	seen []kill.Subject
}

const denyAllKill = "01900000-0000-7000-8000-0000000c0de1"

func (d *denyAll) Check(_ context.Context, s kill.Subject) (kill.Decision, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seen = append(d.seen, s)
	return kill.Decision{Denied: true, Scope: kill.ScopeTenant, KillID: denyAllKill}, nil
}

func (d *denyAll) subjects() []kill.Subject {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]kill.Subject(nil), d.seen...)
}

// fixedAgentID is the agent fixedAgent answers for every version.
const fixedAgentID = "01900000-0000-7000-8000-0000000a9e01"

// fixedAgent is the runtime's agent lookup of the unit compositions.
func fixedAgent(context.Context, types.AgentVersionID) (types.AgentID, error) {
	return fixedAgentID, nil
}

// scriptedChecker answers its decision or error and records each subject.
type scriptedChecker struct {
	decide func(kill.Subject) kill.Decision
	err    error
	seen   []kill.Subject
}

func (c *scriptedChecker) Check(_ context.Context, s kill.Subject) (kill.Decision, error) {
	c.seen = append(c.seen, s)
	if c.err != nil {
		return kill.Decision{}, c.err
	}
	return c.decide(s), nil
}

func tenantACtx(t *testing.T) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// TestKillPointLogsDecisions: a deny is one control-api.kill_denied line with the point,
// the scope and the kill id's digest and no identifier; an error is one control-api.kill_unavailable line
// with the point; an allow logs nothing; the decision and the error pass through unchanged.
func TestKillPointLogsDecisions(t *testing.T) {
	const killID = "01900000-0000-7000-8000-0000000c0de2"
	subject := kill.Subject{TenantID: tenantA, AgentID: fixedAgentID, AgentVersionID: spyVersion, Purpose: "evaluate"}
	lines := func(buf *bytes.Buffer) []map[string]any {
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatalf("log line %q: %v", line, err)
			}
			out = append(out, m)
		}
		return out
	}
	point := func(next kill.Checker) (killPoint, *bytes.Buffer) {
		buf := &bytes.Buffer{}
		return killPoint{point: killPointRunStart, next: next, logger: slog.New(slog.NewJSONHandler(buf, nil))}, buf
	}

	deny := kill.Decision{Denied: true, Scope: kill.ScopeAgent, KillID: killID}
	k, buf := point(&scriptedChecker{decide: func(kill.Subject) kill.Decision { return deny }})
	if d, err := k.Check(tenantACtx(t), subject); d != deny || err != nil {
		t.Fatalf("deny = %+v, %v", d, err)
	}
	sum := sha256.Sum256([]byte(killID))
	got := lines(buf)
	if len(got) != 1 || got[0]["msg"] != "control-api.kill_denied" || got[0]["point"] != killPointRunStart || got[0]["scope"] != "agent" ||
		got[0]["kill_id_sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("deny lines = %v", got)
	}
	for _, id := range []string{tenantA, fixedAgentID, spyVersion, killID} {
		if strings.Contains(buf.String(), id) {
			t.Fatalf("deny line carries %s: %s", id, buf.String())
		}
	}

	failure := errors.New("kills unreadable")
	k, buf = point(&scriptedChecker{err: failure})
	if d, err := k.Check(tenantACtx(t), subject); d != (kill.Decision{}) || err != failure {
		t.Fatalf("error = %+v, %v", d, err)
	}
	if got = lines(buf); len(got) != 1 || got[0]["msg"] != "control-api.kill_unavailable" || got[0]["point"] != killPointRunStart {
		t.Fatalf("error lines = %v", got)
	}

	k, buf = point(noKills{})
	if d, err := k.Check(tenantACtx(t), subject); d.Denied || err != nil {
		t.Fatalf("allow = %+v, %v", d, err)
	}
	if buf.Len() != 0 {
		t.Fatalf("allow logged: %s", buf.String())
	}
}

// TestKillStartGuard: the run-start guard refuses a killed agent with agent.ErrForbidden
// (matching kill.ErrKilled), answers agent.ErrUnavailable when the kills cannot be read, lets a tool
// kill and no kill through, and decides the tenant, agent, version and purpose with no tool.
func TestKillStartGuard(t *testing.T) {
	in := agent.StartGuardInput{TenantID: tenantA, AgentID: spyAgent, AgentVersionID: spyVersion, Purpose: "evaluate", Environment: "local"}
	records := func(rs ...kill.KillRecord) func(kill.Subject) kill.Decision {
		return func(s kill.Subject) kill.Decision {
			return kill.Evaluate(kill.KillSnapshotV1{TenantID: s.TenantID, Entries: rs}, s, time.Now())
		}
	}
	live := func(scope kill.Scope, id string) kill.KillRecord {
		return kill.KillRecord{ID: denyAllKill, TenantID: tenantA, Scope: scope, ScopeID: id, CreatedAt: time.Now().Add(-time.Minute)}
	}
	guard := func(c *scriptedChecker) error {
		return (&deps{killChecker: c}).killStartGuard()(tenantACtx(t), nil, in)
	}
	if err := guard(&scriptedChecker{decide: records(live(kill.ScopeAgent, spyAgent))}); !errors.Is(err, agent.ErrForbidden) || !errors.Is(err, kill.ErrKilled) {
		t.Fatalf("agent kill = %v, want agent.ErrForbidden and kill.ErrKilled", err)
	}
	if err := guard(&scriptedChecker{err: errors.New("kills unreadable")}); !errors.Is(err, agent.ErrUnavailable) || errors.Is(err, agent.ErrForbidden) {
		t.Fatalf("checker error = %v, want agent.ErrUnavailable", err)
	}
	if err := guard(&scriptedChecker{decide: records(live(kill.ScopeTool, "github.pr.merge"))}); err != nil {
		t.Fatalf("tool kill = %v, want nil", err)
	}
	none := &scriptedChecker{decide: records()}
	if err := guard(none); err != nil {
		t.Fatalf("no kill = %v", err)
	}
	want := []kill.Subject{{TenantID: tenantA, AgentID: spyAgent, AgentVersionID: spyVersion, Purpose: "evaluate", NotApplicable: []kill.Scope{kill.ScopeTool}}}
	if !reflect.DeepEqual(none.seen, want) {
		t.Fatalf("subject = %+v, want %+v", none.seen, want)
	}
}

// TestKillGuardsComposed: control-api composes the kill guard at the completions
// route, PeerCall creation and run start, over its kill reader (d.killChecker here).
func TestKillGuardsComposed(t *testing.T) {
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

	w := do(comp.handler, sessionRequest(http.MethodPost, "/api/v1/model-gateway/completions", completionBody("mock-echo", "prompts/demo.txt", "k-kill-1"), csrfA))
	if w.Code != http.StatusForbidden {
		t.Fatalf("killed completion = %d %s, want 403", w.Code, w.Body.String())
	}
	if spent, _ := budget.Spent(context.Background(), tenantA); spent != 0 {
		t.Fatalf("killed completion spent %d", spent)
	}
	afterModel := len(checker.subjects())

	body := `{"caller_agent_id":"01900000-0000-7000-8000-0000000a9e11","callee_agent_id":"01900000-0000-7000-8000-0000000a9e12",` +
		`"capability":"github.pr.merge","environment":"prod-saas","trust_tier":"internal"}`
	r := sessionRequest(http.MethodPost, "/v1/a2a/peer-calls", body, csrfA)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "peer-kill-1")
	if w = do(comp.handler, r); w.Code != http.StatusForbidden {
		t.Fatalf("killed peer-call create = %d %s, want 403", w.Code, w.Body.String())
	}
	afterPeer := len(checker.subjects())

	runChecker := &denyAll{}
	_, start := startRunComposition(t, func(d *deps) { d.killChecker = runChecker })
	if rec := start("run-kill-1"); rec.Code != http.StatusForbidden {
		t.Fatalf("killed run start = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if afterModel < 1 || afterPeer <= afterModel || len(runChecker.subjects()) < 1 {
		t.Fatalf("denyAll saw %d (completion), %d (peer call), %d (run start) subjects", afterModel, afterPeer-afterModel, len(runChecker.subjects()))
	}
}

// TestRuntimeKillGuardComposed: the composed runtime manager refuses to adopt a killed
// agent's run, deciding the agent its lookup answers for the run's version.
func TestRuntimeKillGuardComposed(t *testing.T) {
	checker := &denyAll{}
	entDB, ents := fakeEntDB(t)
	d := &deps{cfg: config{environment: "local", completion: completionConfig{runtime: "noop"}}, db: runSpyDB(t),
		ents: entitlement.NewPostgres(entDB, nil, nil, allInstall()), metrics: newCompositionMetrics(),
		killChecker: checker, killAgentOf: fixedAgent}
	if err := d.registerCompletionMetrics(); err != nil {
		t.Fatal(err)
	}
	rc, err := d.newRuntimeComposition(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	ents.set(tenantA, string(runtime.Pack), "enabled")
	ctx := runtime.WithActor(tenantACtx(t), runtime.Actor{PrincipalID: principalA, Role: "operator", RequestID: "01900000-0000-7000-8000-0000000000b9",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef"})
	err = rc.manager.Adopt(ctx, runtime.AgentRun{ID: spyRun, TenantID: tenantA, AgentVersionID: spyVersion, Purpose: "evaluate",
		Environment: "local", State: runtime.RunRunning, StartedAt: time.Now().UTC()})
	if !errors.Is(err, runtime.ErrForbidden) {
		t.Fatalf("adopt of a killed agent's run = %v, want runtime.ErrForbidden", err)
	}
	want := []kill.Subject{{TenantID: tenantA, AgentID: fixedAgentID, AgentVersionID: spyVersion, Purpose: "evaluate", NotApplicable: []kill.Scope{kill.ScopeTool}}}
	if got := checker.subjects(); !reflect.DeepEqual(got, want) {
		t.Fatalf("subjects = %+v, want %+v", got, want)
	}
}
