//go:build integration

package decisionlog

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

const (
	tenantHistory = "01999999-0000-7000-8000-0000000000f8"
	historyAgent  = "01999999-0000-7000-8000-0000000008a1"
	historyOther  = "01999999-0000-7000-8000-0000000008a2"
	historyRun    = "01999999-0000-7000-8000-0000000008e1"
	historyRun2   = "01999999-0000-7000-8000-0000000008e2"
)

// TestAgentHistoryReadsTheAgent (shared 0019): the taint labels a decision records are read
// back by AgentHistory for that agent only, across its runs (and calls without a run label),
// oldest first, numbered in the result, within the start time and the limit; the table itself
// refuses a malformed taint set.
func TestAgentHistoryReadsTheAgent(t *testing.T) {
	fx := mustFixture(t)
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	entry := func(agent, run, capability, outcome, reason string, taint ...string) Entry {
		return Entry{Outcome: outcome, Stage: "policy", Reason: reason, Capability: capability, ToolVersion: 1, Environment: "local",
			PrincipalType: PrincipalAgent, AgentID: agent, AgentRunID: run, PolicyBundle: bundleV1, TaintLabels: taint}
	}
	record(t, fx.app, tenantHistory, at.Add(-48*time.Hour), entry(historyAgent, historyRun, "kb.old", OutcomeAllowed, "policy_allow"))
	record(t, fx.app, tenantHistory, at, entry(historyAgent, historyRun, "kb.search", OutcomeAllowed, "policy_allow", "retrieved", "pii", "pii"))
	record(t, fx.app, tenantHistory, at.Add(time.Second), entry(historyAgent, historyRun, "vault.read_secret", OutcomeDenied, "policy_invalid_input"))
	record(t, fx.app, tenantHistory, at.Add(2*time.Second), entry(historyOther, historyRun, "http.post", OutcomeAllowed, "policy_allow"))
	record(t, fx.app, tenantHistory, at.Add(3*time.Second), entry(historyAgent, historyRun2, "http.post", OutcomeDenied, "policy_egress_after_sensitive_read"))
	record(t, fx.app, tenantHistory, at.Add(4*time.Second), entry(historyAgent, "", "http.post", OutcomeDenied, "policy_egress_after_sensitive_read"))

	since := at.Add(-24 * time.Hour)
	read := func(tenant, agent string, since time.Time, limit int) []Action {
		t.Helper()
		var out []Action
		err := itTenantTx(t, fx.app, tenant, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			out, err = AgentHistory(ctx, tx, agent, since, limit)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	all := read(tenantHistory, historyAgent, since, MaxRunHistory)
	var got []string
	for i, a := range all {
		got = append(got, a.Tool+":"+a.Outcome+":"+a.RunID)
		if a.Seq != i+1 || a.At.Location() != time.UTC || !a.At.Equal(at.Add(time.Duration([]int{0, 1, 3, 4}[i])*time.Second)) || a.TaintLabels == nil {
			t.Fatalf("action %d %+v", i, a)
		}
	}
	if !slices.Equal(got, []string{"kb.search:allowed:" + historyRun, "vault.read_secret:denied:" + historyRun, "http.post:denied:" + historyRun2, "http.post:denied:"}) ||
		!slices.Equal(all[0].TaintLabels, []string{"pii", "retrieved"}) {
		t.Fatalf("history %v %v", got, all[0].TaintLabels)
	}
	if last := read(tenantHistory, historyAgent, since, 1); len(last) != 1 || last[0].Seq != 1 || last[0].Tool != "http.post" || last[0].RunID != "" {
		t.Fatalf("last one %+v", last)
	}
	// The start time bounds the read: the row two days old is in a window that reaches it, and
	// nothing is before a start in the future.
	if wide := read(tenantHistory, historyAgent, at.Add(-72*time.Hour), MaxRunHistory); len(wide) != 5 || wide[0].Tool != "kb.old" {
		t.Fatalf("a 72h window %+v", wide)
	}
	if late := read(tenantHistory, historyAgent, at.Add(2*time.Second), MaxRunHistory); len(late) != 2 || late[0].RunID != historyRun2 {
		t.Fatalf("from the third action %+v", late)
	}
	if other := read(tenantHistory, historyOther, since, MaxRunHistory); len(other) != 1 || other[0].Seq != 1 {
		t.Fatalf("the other agent's own history %+v", other)
	}
	if none := read(tenantSteer, historyAgent, since, MaxRunHistory); len(none) != 0 {
		t.Fatalf("another tenant read %+v", none)
	}

	// a row decided before the registry lookup (no_capability, an identity mismatch) has
	// an unresolved capability: Registered is false. A later gate's row (workload identity runs
	// after the lookup) and a policy row are registered.
	const historyThird = "01999999-0000-7000-8000-0000000008a3"
	staged := func(stage, capability, reason string) Entry {
		e := entry(historyThird, "", capability, OutcomeDenied, reason)
		e.Stage = stage
		return e
	}
	record(t, fx.app, tenantHistory, at, staged("policy", "kb.search", "policy_unmatched"))
	record(t, fx.app, tenantHistory, at.Add(time.Second), staged("capability", "xoxb-raw.post", "no_capability"))
	record(t, fx.app, tenantHistory, at.Add(2*time.Second), staged("identity", "kb.other", "principal_mismatch"))
	record(t, fx.app, tenantHistory, at.Add(3*time.Second), staged("identity", "kb.search", "workload_identity_principal_mismatch"))
	record(t, fx.app, tenantHistory, at.Add(4*time.Second), staged("capability", "kb.search", "environment_not_allowed"))
	var registered []bool
	for _, a := range read(tenantHistory, historyThird, since, MaxRunHistory) {
		registered = append(registered, a.Registered)
	}
	if !slices.Equal(registered, []bool{true, false, false, true, true}) {
		t.Fatalf("registered %v", registered)
	}
	for _, a := range all {
		if !a.Registered {
			t.Fatalf("a policy row is registered: %+v", a)
		}
	}

	// Past normalize, straight at the table: a malformed taint set is refused.
	for name, labels := range map[string]any{
		"upper case": pq.Array([]string{"PII"}), "empty label": pq.Array([]string{""}), "a NULL label": "{NULL}", "NULL": nil,
		"too many": pq.Array(slices.Repeat([]string{"pii"}, 33)), "comma inside": pq.Array([]string{"pii,x y"}),
	} {
		err := itTenantTx(t, fx.app, tenantHistory, func(ctx context.Context, tx *sql.Tx) error {
			written, err := appendInvoke(ctx, tx, at, "agp.tool.invoke", OutcomeDenied)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, insertDecision, itID(t), written.ID, written.OccurredAt, OutcomeDenied, "policy", "policy_unmatched", pq.Array([]string{"unmatched"}),
				"kb.search", 1, "local", false, PrincipalUser, nil, nil, nil, nil, nil, nil, bundleV1, nil, nil, nil, written.RequestID, nil, nil, nil, nil, nil, nil, labels, nil, nil)
			return err
		})
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || (pqErr.Code != "23514" || pqErr.Constraint != "policy_decisions_taint_labels") && pqErr.Code != "23502" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// A read needs the bound tenant.
	if _, err := AgentHistory(context.Background(), nil, historyAgent, since, 1); !errors.Is(err, tenancy.ErrTenantContextRequired) {
		t.Fatalf("no tenant: %v", err)
	}
}
