//go:build integration

package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
)

// integration: the agent history is read from policy_decisions on PostgreSQL 18.6 (the real
// migrations, forced RLS, the tenancy_app role), written by the same gateway's earlier calls,
// and the tool-history template decides on it as the gateway's first gate. The history is the
// authenticated agent's across its runs: a new run id, or none, does not reset it.
func TestRunHistoryThroughTheGateway(t *testing.T) {
	const (
		agentA = "01999999-0000-7000-8000-0000000008a1"
		agentB = "01999999-0000-7000-8000-0000000008b1"
		runA   = "01999999-0000-7000-8000-0000000008e1"
		runA2  = "01999999-0000-7000-8000-0000000008e2"
	)
	installTestHooks(t)
	db := startPostgres(t)
	var tools []toolFixture
	for _, name := range []string{"kb.search", "vault.read_secret", "http.post"} {
		tools = append(tools, toolFixture{Name: name, Description: name, JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}})
	}
	seedTools(t, db.app, tenantA, tools)

	tpl, err := policytemplates.Get("tool-history")
	if err != nil {
		t.Fatal(err)
	}
	canonical, _, err := tpl.Validate([]byte(`{"capabilities":[
		{"capability":"kb.search","principal_types":["agent"],"max_risk":"medium"},
		{"capability":"vault.read_secret","principal_types":["agent"],"max_risk":"medium"},
		{"capability":"http.post","principal_types":["agent"],"max_risk":"medium"}],
		"sensitive_read_tools":["vault.read_secret"],"egress_tools":["http.post"]}`))
	if err != nil {
		t.Fatal(err)
	}
	var overlay map[string]any
	if err = json.Unmarshal(canonical, &overlay); err != nil {
		t.Fatal(err)
	}
	eval, err := policy.NewSandboxed(policy.SandboxConfig{Bundle: policy.Bundle{Version: "tool-history", Digest: tpl.Digest}, Query: tpl.Entrypoint,
		Modules: tpl.Modules(), Data: map[string]any{policytemplates.DataKey: overlay}})
	if err != nil {
		t.Fatal(err)
	}
	// A window of three actions, so the bound is visible in a short run.
	gateway := func(agent string) http.Handler {
		gw, err := New(Options{Authenticator: fakeAuth{trusted: trustedAgent(tenantA, agent)}, Capabilities: PostgresCapabilities{DB: db.app}, Policy: eval,
			Recorder: PostgresRecorder{DB: db.app}, PackEnabled: func(context.Context) bool { return true }, Registerer: prometheus.NewRegistry(),
			Logger: quietLogger(), History: PostgresHistory{DB: db.app}, HistoryLimit: 3})
		if err != nil {
			t.Fatal(err)
		}
		return gw
	}
	asA, asB := gateway(agentA), gateway(agentB)
	step := 0
	call := func(handler http.Handler, agent, run, capability, taintLabels string, status int) {
		t.Helper()
		step++
		env := agentEnvelope(agent, "")
		env["capability"], env["environment"], env["idempotency_key"] = capability, "staging", "s8-history-"+itoaTest(step)
		labels := map[string]any{"team": "support"}
		if run != "" {
			labels[AgentRunLabel] = run
		}
		if taintLabels != "" {
			labels["taint"] = taintLabels
		}
		env["labels"] = labels
		if rec := post(t, handler, invocation(env, 1, readArgs, true)); rec.Code != status {
			t.Fatalf("step %d (%s %s): status %d, want %d: %s", step, agent[len(agent)-3:], capability, rec.Code, status, rec.Body.String())
		}
	}

	call(asA, agentA, runA, "http.post", "", 200)              // 1: egress with an empty history
	call(asA, agentA, runA, "kb.search", "pii,retrieved", 200) // 2: a read that carried taint
	call(asA, agentA, runA, "vault.read_secret", "", 403)      // 3: the sensitive read (the evaluator refuses a secret-named capability: invalid_input)
	call(asA, agentA, runA, "http.post", "", 403)              // 4: egress after it: denied by the history rule
	call(asB, agentB, runA, "http.post", "", 200)              // 5: another agent naming the same run has none of A's history
	call(asA, agentA, runA2, "http.post", "", 403)             // 6: A under a new run id: still A's history, still denied
	call(asA, agentA, "", "http.post", "", 403)                // 7: A without a run label: the window (3) is 3, 4, 6: still denied
	call(asA, agentA, runA, "kb.search", "", 200)              // 8: the window is now 4, 6, 7: the read at 3 is out of it
	call(asA, agentA, runA, "http.post", "", 200)              // 9: so egress is allowed again (the bound)

	reasons := func(agent string) []string {
		var out []string
		rows, err := db.admin.Query(`SELECT outcome || ':' || reason FROM policy_decisions WHERE tenant_id = $1 AND agent_id = $2
			ORDER BY occurred_at, id`, tenantA, agent)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r string
			if err = rows.Scan(&r); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	want := []string{"allowed:policy_allow", "allowed:policy_allow", "denied:policy_invalid_input", "denied:policy_egress_after_sensitive_read",
		"denied:policy_egress_after_sensitive_read", "denied:policy_egress_after_sensitive_read", "allowed:policy_allow", "allowed:policy_allow"}
	if got := reasons(agentA); !slices.Equal(got, want) {
		t.Fatalf("agent A rows %v\nwant %v", got, want)
	}

	// The read itself: positions in the window, oldest first, the recorded taint and run label,
	// the bound and the time window.
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	source := PostgresHistory{DB: db.app}
	day := time.Now().Add(-24 * time.Hour)
	all, err := source.AgentHistory(ctx, agentA, day, policy.MaxHistory)
	if err != nil || len(all) != 8 {
		t.Fatalf("history %+v %v", all, err)
	}
	tools8 := []string{"http.post", "kb.search", "vault.read_secret", "http.post", "http.post", "http.post", "kb.search", "http.post"}
	runs8 := []string{runA, runA, runA, runA, runA2, "", runA, runA}
	for i, e := range all {
		if e.Seq != i+1 || e.Tool != tools8[i] || e.RunID != runs8[i] || e.At.IsZero() || e.At.Location() != time.UTC || e.TaintLabels == nil ||
			(i > 0 && e.At.Before(all[i-1].At)) {
			t.Fatalf("entry %d %+v", i, e)
		}
	}
	if !slices.Equal(all[1].TaintLabels, []string{"pii", "retrieved"}) || len(all[0].TaintLabels) != 0 || all[2].Outcome != "denied" || all[0].Outcome != "allowed" {
		t.Fatalf("entries %+v", all[:3])
	}
	last2, err := source.AgentHistory(ctx, agentA, day, 2)
	if err != nil || len(last2) != 2 || last2[0].Seq != 1 || last2[1].Seq != 2 || last2[1].Tool != "http.post" || last2[0].Tool != "kb.search" {
		t.Fatalf("last two %+v %v", last2, err)
	}
	if later, err := source.AgentHistory(ctx, agentA, time.Now().Add(time.Minute), policy.MaxHistory); err != nil || len(later) != 0 {
		t.Fatalf("a window starting after every row %+v %v", later, err)
	}
	if _, err = source.AgentHistory(ctx, agentA, day, policy.MaxHistory+1); !errors.Is(err, ErrDependency) {
		t.Fatalf("over the bound: %v", err)
	}
	if only, err := source.AgentHistory(ctx, agentB, day, policy.MaxHistory); err != nil || len(only) != 1 || only[0].Seq != 1 {
		t.Fatalf("agent B's own history %+v %v", only, err)
	}
	// Another tenant reads nothing of it, even naming the same agent and run (forced RLS and
	// the statement's own tenant predicate).
	other, err := tenancy.WithTenant(context.Background(), tenantB)
	if err != nil {
		t.Fatal(err)
	}
	if none, err := source.AgentHistory(other, agentA, day, policy.MaxHistory); err != nil || len(none) != 0 {
		t.Fatalf("tenant B read %+v %v", none, err)
	}

	// a capability the registry never resolved (no_capability) is the caller's raw string:
	// agent C's history names it tool-invalid, and the next decision stores that, not the string.
	const agentC = "01999999-0000-7000-8000-0000000008c1"
	asC := gateway(agentC)
	call(asC, agentC, "", "xoxb-0123456789-abcdef.post", "", 403) // 10: unregistered, credential-shaped
	call(asC, agentC, "", "kb.search", "", 200)                   // 11: its history holds step 10
	if c, err := source.AgentHistory(ctx, agentC, day, policy.MaxHistory); err != nil || len(c) != 2 ||
		c[0].Tool != policy.HistoryToolInvalid || c[0].Outcome != "denied" || c[1].Tool != "kb.search" {
		t.Fatalf("agent C history %+v %v", c, err)
	}
	var stored string
	if err = db.admin.QueryRow(`SELECT input_json->'history'->0->>'tool' FROM policy_decisions WHERE tenant_id = $1 AND agent_id = $2 AND outcome = 'allowed'`,
		tenantA, agentC).Scan(&stored); err != nil || stored != policy.HistoryToolInvalid {
		t.Fatalf("stored history tool %q %v", stored, err)
	}
	var leaked int
	if err = db.admin.QueryRow(`SELECT count(*) FROM policy_decisions WHERE tenant_id = $1 AND input_json::text LIKE '%xoxb-%'`, tenantA).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("a stored input carries the raw string: %d %v", leaked, err)
	}
}
