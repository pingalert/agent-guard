package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// containFake records what a containment pass did over fakes.
type containFake struct {
	mu                     sync.Mutex
	held                   bool
	lockErr                error
	tenantErr              error
	tenants                []string
	kills                  map[string][]kill.KillRecord
	liveErr                map[string]bool
	pages                  map[string]hitl.KillPage // by tenant|after; any other page is empty and done
	block                  map[string]bool          // tenants whose approvals wait for their ctx to end
	cut                    func()                   // called when a listed page is served (ends the pass ctx)
	afters                 []string                 // tenant|after of every approvals call
	runs                   map[string][]liveRun     // by tenant, in id order
	runCalls               int
	ended                  map[types.AgentRunID]bool
	cancelErr              map[types.AgentRunID]bool
	cancels                []string // run|key
	records                map[string]kill.Containment
	recordErr              bool
	tenantsAsked, released int
	observed               []string
}

func (f *containFake) containment(logs *bytes.Buffer) *killContainment {
	return &killContainment{
		budget:  5 * time.Second,
		runPage: killContainRunPage,
		lock: func(context.Context) (func(), bool, error) {
			return func() { f.released++ }, f.held, f.lockErr
		},
		tenants: func(context.Context) ([]string, error) { f.tenantsAsked++; return f.tenants, f.tenantErr },
		live: func(ctx context.Context, _ time.Time) ([]kill.KillRecord, error) {
			scope, _ := tenancy.FromContext(ctx)
			if f.liveErr[scope.TenantID] {
				return nil, errors.New("kill_records unreadable")
			}
			return f.kills[scope.TenantID], nil
		},
		approvals: func(ctx context.Context, tenant string, _ []kill.KillRecord, _ time.Time, after string) (hitl.KillPage, error) {
			f.afters = append(f.afters, tenant+"|"+after)
			if len(f.afters) > 20 {
				return hitl.KillPage{}, errors.New("too many pages")
			}
			if f.block[tenant] {
				<-ctx.Done()
				return hitl.KillPage{}, ctx.Err()
			}
			page, ok := f.pages[tenant+"|"+after]
			if !ok {
				return hitl.KillPage{Settled: []hitl.KillSettlement{}, Done: true}, nil
			}
			if f.cut != nil {
				f.cut()
			}
			return page, nil
		},
		runs: func(ctx context.Context, after string, limit int) ([]liveRun, error) {
			f.runCalls++
			if f.runCalls > 20 {
				return nil, errors.New("too many run pages")
			}
			scope, _ := tenancy.FromContext(ctx)
			out := []liveRun{}
			for _, r := range f.runs[scope.TenantID] {
				if string(r.id) > after && len(out) < limit {
					out = append(out, r)
				}
			}
			return out, nil
		},
		cancel: func(ctx context.Context, run types.AgentRunID, key string) (bool, error) {
			f.cancels = append(f.cancels, string(run)+"|"+key)
			if ctx.Err() != nil || f.cancelErr[run] {
				return false, errors.New("store down")
			}
			return f.ended[run], nil
		},
		record: func(ctx context.Context, k kill.KillRecord, c kill.Containment, _ time.Time) error {
			if f.recordErr || ctx.Err() != nil {
				return errors.New("audit down")
			}
			f.records[k.ID] = c
			return nil
		},
		now:    func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC) },
		logger: slog.New(slog.NewJSONHandler(logs, nil)),
		observe: func(kind, result string) {
			f.mu.Lock()
			f.observed = append(f.observed, kind+"/"+result)
			f.mu.Unlock()
		},
	}
}

// keyed maps each recorded cancel run|key to run|prefix, the key's kill-to-target link without its
// nonce; it fails the test on a key that has no 32-hex nonce.
func keyed(t *testing.T, cancels []string) []string {
	t.Helper()
	out := []string{}
	for _, c := range cancels {
		i := strings.LastIndex(c, ":")
		if i < 0 || len(c)-i-1 != 32 {
			t.Fatalf("cancel %s has no nonce", c)
		}
		out = append(out, c[:i])
	}
	return out
}

// TestKillContainmentPass: a pass contains only while it holds the pass lock; for a
// tenant with live kills it settles the requests page by page, ends exactly the live runs the kills
// cover (as the run start judges them: tool kills do not apply) under a fresh key of the kill and run,
// counts only runs it ended, and records each kill that settled anything; a request the page could not
// settle counts failed; a tenant whose kills cannot be read is skipped, and a kill of another tenant is
// dropped; one tenant cannot spend the pass (its budget), a pass its deadline cuts still records what it
// settled, ends no run after the cut, counts failed and the next pass starts at the next tenant; runs
// are paged; logs name kills by digest only.
func TestKillContainmentPass(t *testing.T) {
	const (
		tA, tB, tC = "01999999-0000-7000-8000-0000000d0001", "01999999-0000-7000-8000-0000000d0002", "01999999-0000-7000-8000-0000000d0003"
		agentX     = "01999999-0000-7000-8000-0000000d0101"
		agentY     = "01999999-0000-7000-8000-0000000d0102"
		r1, r2, r3 = types.AgentRunID("01999999-0000-7000-8000-0000000d0201"), types.AgentRunID("01999999-0000-7000-8000-0000000d0202"),
			types.AgentRunID("01999999-0000-7000-8000-0000000d0203")
		r4  = types.AgentRunID("01999999-0000-7000-8000-0000000d0204")
		rB1 = types.AgentRunID("01999999-0000-7000-8000-0000000d0211")
	)
	kAgent := kill.KillRecord{ID: "01999999-0000-7000-8000-0000000d0301", TenantID: tA, Scope: kill.ScopeAgent, ScopeID: agentX}
	kTool := kill.KillRecord{ID: "01999999-0000-7000-8000-0000000d0302", TenantID: tB, Scope: kill.ScopeTool, ScopeID: "payments.refund.execute"}
	newFake := func() *containFake {
		return &containFake{held: true, tenants: []string{tA, tB, tC},
			kills:   map[string][]kill.KillRecord{tA: {kAgent}, tB: {kTool}},
			liveErr: map[string]bool{tC: true},
			pages: map[string]hitl.KillPage{
				tA + "|": {Settled: []hitl.KillSettlement{{ApprovalID: "a1", KillID: kAgent.ID, Result: hitl.SettleCancelled}}, Last: "a1"},
				tA + "|a1": {Settled: []hitl.KillSettlement{{ApprovalID: "a2", KillID: kAgent.ID, Result: hitl.SettleResumeCancelled},
					{ApprovalID: "a3", KillID: kAgent.ID, Result: hitl.SettleKillFailed}}, Last: "a3", Done: true},
			},
			runs: map[string][]liveRun{
				tA: {{id: r1, agent: agentX, version: "v1", purpose: "refund"}, {id: r2, agent: agentY, version: "v2", purpose: "refund"},
					{id: r3, agent: agentX, version: "v1", purpose: "refund"}, {id: r4, agent: agentX, version: "v1", purpose: "refund"}},
				tB: {{id: rB1, agent: agentX, version: "v1", purpose: "refund"}},
			},
			ended:     map[types.AgentRunID]bool{r1: true, rB1: true},
			cancelErr: map[types.AgentRunID]bool{r4: true},
			records:   map[string]kill.Containment{}}
	}
	bounded := func(t *testing.T, d time.Duration) context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		t.Cleanup(cancel)
		return ctx
	}

	// 1. Another replica holds the pass lock: nothing is read.
	f := newFake()
	f.held = false
	var logs bytes.Buffer
	f.containment(&logs).pass(bounded(t, 10*time.Second))
	if f.tenantsAsked != 0 || len(f.cancels) != 0 || !slices.Equal(f.observed, []string{"pass/standby"}) {
		t.Fatalf("standby pass read %d tenant lists, cancelled %v, observed %v", f.tenantsAsked, f.cancels, f.observed)
	}
	// 2. The lock cannot be taken: nothing is read.
	f = newFake()
	f.lockErr = errors.New("pool exhausted")
	f.containment(&logs).pass(bounded(t, 10*time.Second))
	if f.tenantsAsked != 0 || !slices.Equal(f.observed, []string{"pass/failed"}) {
		t.Fatalf("lock failure read %d tenant lists, observed %v", f.tenantsAsked, f.observed)
	}

	// 3. A full pass.
	f, logs = newFake(), bytes.Buffer{}
	c := f.containment(&logs)
	c.pass(bounded(t, 10*time.Second))
	if f.released != 1 || c.next != "" {
		t.Fatalf("pass lock released %d times, next %q: want 1 and a reset walk", f.released, c.next)
	}
	if !slices.Equal(f.afters, []string{tA + "|", tA + "|a1", tB + "|"}) {
		t.Fatalf("approval pages read %v, want tenant A from the start and after a1, tenant B once, tenant C never", f.afters)
	}
	wantCancels := []string{string(r1) + "|" + kill.ContainmentPrefix(kAgent.ID, string(r1)), string(r3) + "|" + kill.ContainmentPrefix(kAgent.ID, string(r3)),
		string(r4) + "|" + kill.ContainmentPrefix(kAgent.ID, string(r4))}
	if got := keyed(t, f.cancels); !slices.Equal(got, wantCancels) {
		t.Fatalf("cancels %v, want the killed agent's runs r1, r3, r4 under the kill's keys (not agent Y's, nothing under the tool kill)", f.cancels)
	}
	if len(f.records) != 1 || f.records[kAgent.ID] != (kill.Containment{ApprovalsExpired: 1, ApprovalResumesFailed: 1, RunsCancelled: 1}) {
		t.Fatalf("records %+v, want one for the agent kill with 1 expired, 1 failed resume and 1 run (r3 had ended, r4 failed, a3 not settled)", f.records)
	}
	slices.Sort(f.observed)
	want := []string{"approval/failed", "approval/settled", "approval/settled", "kills/failed", "pass/done", "run/failed", "run/settled"}
	if !slices.Equal(f.observed, want) {
		t.Fatalf("observed %v, want %v", f.observed, want)
	}
	out := logs.String()
	if !strings.Contains(out, `"msg":"control-api.kill_contained"`) || !strings.Contains(out, `"kill_id_sha256":"`+kill.IDDigest(kAgent.ID)+`"`) ||
		!strings.Contains(out, `"runs_cancelled":1`) || !strings.Contains(out, `"stage":"approvals"`) {
		t.Fatalf("no kill_contained line with the kill's digest and counts, or no approvals failure line:\n%s", out)
	}
	for _, id := range []string{tA, tB, tC, kAgent.ID, kTool.ID, agentX, string(r1), string(r3), string(r4)} {
		if strings.Contains(out, id) {
			t.Fatalf("logs carry the id %s:\n%s", id, out)
		}
	}

	// 4. A record that cannot be written is logged and counted; the tenant list failing stops the pass.
	f, logs = newFake(), bytes.Buffer{}
	f.recordErr = true
	f.containment(&logs).pass(bounded(t, 10*time.Second))
	if !slices.Contains(f.observed, "record/failed") || !strings.Contains(logs.String(), `"stage":"record"`) {
		t.Fatalf("record failure: observed %v, logs %s", f.observed, logs.String())
	}
	f = newFake()
	f.tenantErr = errors.New("tenant list unreadable")
	f.containment(&logs).pass(bounded(t, 10*time.Second))
	if len(f.afters) != 0 || !slices.Equal(f.observed, []string{"pass/failed"}) {
		t.Fatalf("tenant list failure read approvals %v, observed %v", f.afters, f.observed)
	}

	// 5. A kill of another tenant in tenant B's list is dropped and counted: B's run of agent X is not
	// ended under it.
	f = newFake()
	f.kills[tB] = append(f.kills[tB], kill.KillRecord{ID: "01999999-0000-7000-8000-0000000d0303", TenantID: tA, Scope: kill.ScopeAgent, ScopeID: agentX})
	f.containment(&logs).pass(bounded(t, 10*time.Second))
	if slices.ContainsFunc(f.cancels, func(c string) bool { return strings.HasPrefix(c, string(rB1)) }) || len(f.records) != 1 {
		t.Fatalf("a foreign kill contained tenant B: cancels %v, records %+v", f.cancels, f.records)
	}
	if strings.Count(strings.Join(f.observed, ","), "kills/failed") != 2 {
		t.Fatalf("observed %v, want kills/failed for tenant C and for the foreign kill", f.observed)
	}

	// 6. Tenant A's approvals hang: its budget ends them, and tenant B's own agent kill still ends B's
	// run in the same pass.
	f = newFake()
	f.block = map[string]bool{tA: true}
	kB := kill.KillRecord{ID: "01999999-0000-7000-8000-0000000d0304", TenantID: tB, Scope: kill.ScopeAgent, ScopeID: agentX}
	f.kills[tB] = []kill.KillRecord{kB}
	c = f.containment(&logs)
	c.budget = 50 * time.Millisecond
	c.pass(bounded(t, 2*time.Second))
	if got := keyed(t, f.cancels); !slices.Equal(got, []string{string(rB1) + "|" + kill.ContainmentPrefix(kB.ID, string(rB1))}) {
		t.Fatalf("cancels %v, want only tenant B's run (tenant A's budget spent before its runs)", f.cancels)
	}
	if !slices.Contains(f.observed, "approval/failed") || !slices.Contains(f.observed, "pass/done") || slices.Contains(f.observed, "run/failed") {
		t.Fatalf("observed %v, want tenant A's approvals failed and the pass done", f.observed)
	}

	// 7. The pass deadline ends inside tenant A, after its first page settled one request: the record of
	// that settlement is still written, no run is ended after the cut, the pass counts failed, and the
	// next pass starts at tenant B.
	f, logs = newFake(), bytes.Buffer{}
	ctx, cut := context.WithCancel(context.Background())
	f.cut = cut
	c = f.containment(&logs)
	c.pass(ctx)
	if f.records[kAgent.ID] != (kill.Containment{ApprovalsExpired: 1}) || len(f.cancels) != 0 {
		t.Fatalf("cut pass: records %+v, cancels %v; want the expired request recorded and no run ended", f.records, f.cancels)
	}
	if slices.Contains(f.observed, "pass/done") || !slices.Contains(f.observed, "pass/failed") || slices.Contains(f.observed, "run/failed") ||
		!strings.Contains(logs.String(), `"stage":"deadline"`) {
		t.Fatalf("cut pass observed %v, logs %s", f.observed, logs.String())
	}
	f.cut, f.afters, f.observed = nil, nil, nil
	c.pass(bounded(t, 10*time.Second))
	if len(f.afters) == 0 || f.afters[0] != tB+"|" || !slices.Contains(f.afters, tA+"|") || !slices.Contains(f.observed, "pass/done") || c.next != "" {
		t.Fatalf("the pass after the cut read %v (want tenant B first, then the walk wrapping to A), observed %v, next %q", f.afters, f.observed, c.next)
	}

	// 8. A pass whose deadline has already passed contains nothing and counts failed.
	f, logs = newFake(), bytes.Buffer{}
	expired, stop := context.WithCancel(context.Background())
	stop()
	f.containment(&logs).pass(expired)
	if len(f.afters) != 0 || !slices.Equal(f.observed, []string{"pass/failed"}) || !strings.Contains(logs.String(), `"stage":"deadline"`) {
		t.Fatalf("expired pass read %v, observed %v", f.afters, f.observed)
	}

	// 9. Runs are paged: two full pages and a short one, every run ended once, in order.
	f = newFake()
	f.tenants = []string{tA}
	paged := []liveRun{}
	for i := range 5 {
		id := types.AgentRunID("01999999-0000-7000-8000-0000000d040" + string(rune('1'+i)))
		paged = append(paged, liveRun{id: id, agent: agentX, version: "v1", purpose: "refund"})
		f.ended[id] = true
	}
	f.runs[tA] = paged
	c = f.containment(&logs)
	c.runPage = 2
	c.pass(bounded(t, 10*time.Second))
	wantPaged := []string{}
	for _, r := range paged {
		wantPaged = append(wantPaged, string(r.id)+"|"+kill.ContainmentPrefix(kAgent.ID, string(r.id)))
	}
	if got := keyed(t, f.cancels); !slices.Equal(got, wantPaged) || f.runCalls != 3 || f.records[kAgent.ID].RunsCancelled != 5 {
		t.Fatalf("paged cancels %v over %d pages, record %+v; want each of the 5 runs once over 3 pages", f.cancels, f.runCalls, f.records[kAgent.ID])
	}
}

// TestKillContainmentRun: run passes at once with a deadline of one interval, and returns
// once its context ends.
func TestKillContainmentRun(t *testing.T) {
	deadlines := make(chan bool, 8)
	c := &killContainment{
		lock: func(ctx context.Context) (func(), bool, error) {
			_, ok := ctx.Deadline()
			select {
			case deadlines <- ok:
			default:
			}
			return nil, false, nil
		},
		logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.run(ctx, 50*time.Millisecond); close(done) }()
	select {
	case ok := <-deadlines:
		if !ok {
			t.Fatal("a pass ran without a deadline")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no pass within 5s")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return within 5s of its context ending")
	}
}
