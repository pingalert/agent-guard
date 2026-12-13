//go:build integration

// the composed control-api runtime marks a supervised run taint_lost when its run-taint
// key is lost, a person resumes it through the mounted route, its supervisor re-arms the restored key and
// renews it again, a second loss marks it again, and ending it stops its adapter run (PostgreSQL 18.6 and
// Valkey 9.1.2, Testcontainers).

package main

import (
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// within polls cond every 50 ms until it holds or d has passed.
func within(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s", what, d)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRuntimeTaintLostAndResume (F16, F43): the end-to-end mark, resume, re-arm, second mark and end.
func TestRuntimeTaintLostAndResume(t *testing.T) {
	for _, v := range []struct {
		at   *time.Duration
		test time.Duration
	}{{&runtimeEndWatchInterval, 200 * time.Millisecond}, {&runtimeLeaseTTL, 2 * time.Second}, {&runtimeReclaimInterval, 200 * time.Millisecond}} {
		old := *v.at
		*v.at = v.test // read when the runtime is composed
		t.Cleanup(func() { *v.at = old })
	}
	fx := newRunTaintFx(t, true, withCompletion(t, func(c *completionConfig) { c.runtime = "noop" }),
		func(d *deps) { d.cfg.runLease = 3 * time.Second }) // renewals every second
	if fx.d.runtime == nil || fx.d.runTaint == nil {
		t.Fatal("runtime or run taint not composed")
	}
	m := fx.d.metrics
	taintResult := func(result string) float64 {
		return metricValue(t, m, "control_api_runtime_taint_total", "result", result)
	}
	v := fx.version(t, "runtime-taint", nil)
	got := fx.start(t, v.id, "rt-taint-start")
	if got.code != http.StatusCreated {
		t.Fatalf("start = %d %s", got.code, got.body)
	}
	run := runID(t, got)
	key := taint.RunKey(run)
	waitMetric(t, m, "control_api_runtime_handoffs_total", "result", "adopted", 1)
	valkey := func(args ...string) any { return valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, args...) }

	// 1. The key is lost: the supervisor marks the run taint_lost.
	valkey("DEL", key)
	within(t, 5*time.Second, "the run marked taint_lost", func() bool { return runState(t, fx, run) == "taint_lost" })
	if n := fx.audits(t, "agp.agent.run.taint_lost"); n != 1 {
		t.Fatalf("taint_lost audit rows = %d, want 1", n)
	}
	within(t, 5*time.Second, "taint{marked} 1", func() bool { return taintResult(runtime.TaintMarked) == 1 })
	time.Sleep(3 * runtimeEndWatchInterval) // the count must stay put while the run stays taint_lost
	if got := taintResult(runtime.TaintMarked); got != 1 {
		t.Fatalf("taint{marked} = %v after %v, want a stable 1", got, 3*runtimeEndWatchInterval)
	}

	// 2. Only kill.engage in the run's tenant resumes it.
	path := "/v1/agents/" + fx.agentID + "/runs/" + run + "/taint-resume"
	const body = `{"classification":["internal"],"labels":["pii"]}`
	if r := fx.call(t, http.MethodPost, path, body, sessReviewer, csrfR, "rt-taint-resume-reviewer"); r.code != http.StatusForbidden {
		t.Fatalf("resume as the tenant-A reviewer = %d %s, want 403", r.code, r.body)
	}
	if r := fx.call(t, http.MethodPost, path, body, sessB, csrfB, "rt-taint-resume-b"); r.code != http.StatusNotFound {
		t.Fatalf("resume as the tenant-B admin = %d %s, want 404", r.code, r.body)
	}

	// 3. The admin resumes it; the supervisor arms the restored key and renews it again.
	if r := fx.call(t, http.MethodPost, path, body, sessionA, csrfA, "rt-taint-resume"); r.code != http.StatusOK || runState(t, fx, run) != "running" {
		t.Fatalf("resume as the tenant-A admin = %d %s", r.code, r.body)
	}
	members := func() map[string]bool {
		raw, _ := valkey("SMEMBERS", key).([]any)
		out := map[string]bool{}
		for _, m := range raw {
			s, _ := m.(string)
			out[s] = true
		}
		return out
	}
	within(t, 5*time.Second, "the restored key armed", func() bool {
		held := members()
		return held["s:started"] && held["c:internal"] && held["l:pii"] && held["l:restored"] && held["o:"+tenantA]
	})
	within(t, 5*time.Second, "taint{revived} 1", func() bool { return taintResult(runtime.TaintRevived) == 1 })
	t0, _ := valkey("PTTL", key).(int64)
	time.Sleep(2 * time.Second)
	t1, _ := valkey("PTTL", key).(int64)
	// renewals come about every second (3 s run lease), so the TTL may drop up to ~1 s between the two
	// readings; without renewals it drops the full 2 s. 1500 ms tells the two apart without a timing flake.
	if t0 <= 0 || t1 < t0-1500 {
		t.Fatalf("PTTL %d ms then %d ms 2 s later: the renewals did not restart", t0, t1)
	}

	// 4. A second loss marks it again.
	valkey("DEL", key)
	within(t, 5*time.Second, "the run marked taint_lost again", func() bool { return runState(t, fx, run) == "taint_lost" })
	within(t, 5*time.Second, "taint{marked} 2", func() bool { return taintResult(runtime.TaintMarked) == 2 })
	time.Sleep(3 * runtimeEndWatchInterval) // the count must stay put while the run stays taint_lost
	if got := taintResult(runtime.TaintMarked); got != 2 {
		t.Fatalf("taint{marked} = %v after %v, want a stable 2", got, 3*runtimeEndWatchInterval)
	}

	// 5. A person ends it; the end watch stops its adapter run.
	if r := fx.call(t, http.MethodPost, "/v1/agents/"+fx.agentID+"/runs/"+run+"/end", `{"state":"cancelled"}`, sessionA, csrfA, "rt-taint-end"); r.code != http.StatusOK {
		t.Fatalf("end = %d %s", r.code, r.body)
	}
	within(t, 5*time.Second, "end_watch{stopped} at least 1", func() bool {
		return metricValue(t, m, "control_api_runtime_end_watch_total", "result", runtime.EndWatchStopped) >= 1
	})
}
