//go:build integration

package policystudio

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// a recorded run replayed against a draft, on the real store under forced RLS.

const (
	replayPublished = `{"capabilities":[{"capability":"kb.search","principal_types":["agent","user"],"max_risk":"medium"},
		{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}],"deny_capabilities":["crm.export"],
		"steers":[{"capability":"dataset.read","tool":"dataset.summary","reason":"Read the summary."}]}`
	// replayFlipped no longer allows kb.search: only that decision changes.
	replayFlipped = `{"capabilities":[{"capability":"dataset.read","principal_types":["agent","user"],"max_risk":"medium"}],"deny_capabilities":["crm.export"],
		"steers":[{"capability":"dataset.read","tool":"dataset.summary","reason":"Read the summary."}]}`
)

// replayLabel is the policy label the fixture's decisions record.
const replayLabel = "tool-steer-v1"

// replayKey is the fixture's verdict key, from a fixed test seed (not a secret).
func replayKey(t *testing.T) *decisionlog.VerdictSigner {
	t.Helper()
	signer, err := decisionlog.ParseVerdictSeed([]byte(strings.Repeat("3c", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// recorded is one decision the fixture records for a run: no capability means no stored input.
type recorded struct {
	capability, policyOutcome, alternative string
}

// publishTemplate takes an overlay of templateID all the way to a published version.
func (h *harness) publishTemplate(t *testing.T, tenant, templateID, overlay string) {
	t.Helper()
	op := operator(tenant)
	created := h.must(t, op, http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"template","template_id":"`+templateID+`"}`)
	id := created["id"].(string)
	h.must(t, op, http.StatusOK, "PUT", "/v1/policy/drafts/"+id, putBody(created["revision"], overlay, nil))
	if tested := h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/test", ""); tested["can_propose"] != true {
		t.Fatalf("a tested draft cannot be proposed: %v", tested["test_run"])
	}
	changeID := h.must(t, op, http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/propose", "")["change_request_id"].(string)
	h.approve(t, tenant, changeID)
	if outcome := h.execute(t, tenant, changeID); outcome != sod.ExecExecuted {
		t.Fatalf("execute = %s", outcome)
	}
}

// recordRun stores an agent run of tenant and its decisions (oldest first), each with a stored
// input signed by signer as the gateway signs it, as the fixture: the foreign keys and the
// audit-row trigger are not what this test is about.
func (h *harness) recordRun(t *testing.T, signer *decisionlog.VerdictSigner, tenant string, decisions []recorded) (string, []string) {
	t.Helper()
	run, agent := newTenant(t), newTenant(t)
	tx, err := h.fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec("SET LOCAL session_replication_role = replica"); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Microsecond)
	if _, err = tx.Exec(`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, started_at, idempotency_key)
		VALUES ($1, $2, $3, 'support.agent', 'local', $4, $5)`, run, tenant, newTenant(t), start, "run-"+run); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(decisions))
	for i, d := range decisions {
		id := newTenant(t)
		var input, policyOutcome, alternative, signature, keyID any
		var canonical []byte
		if d.capability != "" {
			var ok bool
			if canonical, ok = decisionlog.CanonicalInput(caseInputJSON(d.capability, "PRINCIPAL_TYPE_V1_AGENT", "RISK_LEVEL_V1_LOW")); !ok {
				t.Fatal("fixture input is not canonical")
			}
			input, policyOutcome = string(canonical), d.policyOutcome
		}
		outcome, reason := "allowed", "policy_allow"
		switch {
		case d.alternative != "":
			outcome, reason, alternative = "steered", "policy_steer", d.alternative
		case d.policyOutcome != "allow":
			outcome, reason = "denied", "unmatched"
		}
		at := start.Add(time.Duration(i) * time.Millisecond)
		if d.capability != "" {
			signed, err := signer.Sign(decisionlog.NewVerdictWithAlternative(id, tenant, at, canonical, replayLabel, outcome, d.policyOutcome,
				decisionlog.Alternative{Tool: d.alternative, Reason: steerReason(d.alternative)}))
			if err != nil {
				t.Fatal(err)
			}
			signature, keyID = signed, signer.KeyID()
		}
		if _, err = tx.Exec(`INSERT INTO policy_decisions (id, tenant_id, audit_event_id, occurred_at, outcome, stage, reason, reasons, capability,
			environment, dry_run, principal_type, agent_id, agent_run_id, policy_bundle, request_id, input_json, policy_outcome, alternative_tool, signature, key_id, alternative_reason)
			VALUES ($1, $2, $3, $4, $5, 'policy', $6, ARRAY[$6::text], 'kb.search', 'local', false, 'agent', $7, $8, $9, $10, $11::jsonb, $12, $13, $14, $15, $16)`,
			id, tenant, newTenant(t), at, outcome, reason, agent, run, replayLabel, "req-"+id, input, policyOutcome, alternative, signature, keyID, nullIfEmpty(steerReason(d.alternative))); err != nil {
			t.Fatalf("decision %d: %v", i, err)
		}
		ids = append(ids, id)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return run, ids
}

func (h *harness) replayRun(t *testing.T, tenant, draftID, runID string, want int) map[string]any {
	t.Helper()
	return h.must(t, operator(tenant), want, "POST", "/v1/policy/drafts/"+draftID+"/testruns", `{"source":"run","run_id":"`+runID+`"}`)
}

// replayOf returns the stored run's replay rows and totals.
func replayOf(t *testing.T, draft map[string]any) ([]map[string]any, map[string]any) {
	t.Helper()
	run, _ := draft["test_run"].(map[string]any)
	replay, _ := run["replay"].(map[string]any)
	if replay == nil {
		t.Fatalf("no replay in %v", draft["test_run"])
	}
	var rows []map[string]any
	raw, _ := json.Marshal(replay["decisions"])
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	return rows, replay["totals"].(map[string]any)
}

func totals(decisions, same, different, notEvaluated int) string {
	return fmt.Sprint(map[string]any{"decisions": float64(decisions), "same": float64(same), "different": float64(different), "not_evaluated": float64(notEvaluated)})
}

// TestReplayRecordedRun: a run with allow, deny and steer decisions (and one without a stored
// input) replayed against a draft of the published content is the same throughout; against a
// draft that no longer allows one capability only that decision differs. The result is the
// draft's ordinary test run (source "run"), audited without ids.
func TestReplayRecordedRun(t *testing.T) {
	key := replayKey(t)
	h := newHarness(t, mustFixture(t), harnessOptions{verdictKey: key})
	tenant := newTenant(t)
	h.publishTemplate(t, tenant, "tool-steer", replayPublished)
	run, ids := h.recordRun(t, key, tenant, []recorded{
		{"kb.search", "allow", ""}, {"crm.export", "deny", ""}, {"dataset.read", "steer", "dataset.summary"}, {}, {"crm.export", "deny", ""},
	})
	// The last decision's recorded outcome is changed after signing: it is not trusted.
	tamper, err := h.fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tamper.Rollback() }()
	for _, stmt := range []string{"SET LOCAL session_replication_role = replica", "UPDATE policy_decisions SET policy_outcome = 'allow' WHERE id = '" + ids[4] + "'"} {
		if _, err = tamper.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err = tamper.Commit(); err != nil {
		t.Fatal(err)
	}
	draft := h.must(t, operator(tenant), http.StatusCreated, "POST", "/v1/policy/drafts", `{"source":"current"}`)
	id := draft["id"].(string)

	got := h.replayRun(t, tenant, id, run, http.StatusOK)
	testRun := got["test_run"].(map[string]any)
	if testRun["source"] != SourceRun || testRun["run_id"] != run || testRun["passed"] != true || got["can_propose"] != true {
		t.Fatalf("replay against the published content: %v can_propose %v", testRun, got["can_propose"])
	}
	rows, sums := replayOf(t, got)
	if fmt.Sprint(sums) != totals(5, 3, 0, 2) || len(rows) != 5 {
		t.Fatalf("totals %v rows %v", sums, rows)
	}
	want := []struct{ recorded, draft, alternative any }{{"allow", "allow", nil}, {"deny", "deny", nil}, {"steer", "steer", "dataset.summary"}}
	for i, w := range want {
		row := rows[i]
		if row["decision_id"] != ids[i] || row["recorded_outcome"] != w.recorded || row["draft_outcome"] != w.draft || row["same"] != true ||
			row["recorded_alternative"] != w.alternative || row["draft_alternative"] != w.alternative {
			t.Fatalf("decision %d = %v", i, row)
		}
	}
	if last := rows[3]; last["decision_id"] != ids[3] || last["reason"] != ReasonInputUnavailable || last["same"] != false || last["recorded_outcome"] != nil || last["draft_outcome"] != nil {
		t.Fatalf("decision without input = %v", last)
	}
	if bad := rows[4]; bad["decision_id"] != ids[4] || bad["reason"] != ReasonSignatureInvalid || bad["recorded_outcome"] != nil || bad["draft_outcome"] != nil {
		t.Fatalf("tampered decision = %v", bad)
	}
	// The drafts list keeps the totals and leaves the decisions out.
	found := false
	for _, item := range h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts?state=draft", "")["items"].([]any) {
		if listed := item.(map[string]any); listed["id"] == id {
			replay := listed["test_run"].(map[string]any)["replay"].(map[string]any)
			if _, has := replay["decisions"]; has || fmt.Sprint(replay["totals"]) != totals(5, 3, 0, 2) {
				t.Fatalf("listed replay %v", replay)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("the draft is not listed")
	}

	// The draft stops allowing kb.search: that decision, and only it, differs.
	h.must(t, operator(tenant), http.StatusOK, "PUT", "/v1/policy/drafts/"+id, putBody(got["revision"], replayFlipped, nil))
	got = h.replayRun(t, tenant, id, run, http.StatusOK)
	rows, sums = replayOf(t, got)
	if fmt.Sprint(sums) != totals(5, 2, 1, 2) || rows[0]["same"] != false || rows[0]["draft_outcome"] != "deny" || rows[0]["draft_reason"] != "unmatched" ||
		rows[1]["same"] != true || rows[2]["same"] != true {
		t.Fatalf("replay against the flipped draft: %v %v", sums, rows)
	}
	// An ordinary test run afterwards is source "cases" again.
	if tested := h.must(t, operator(tenant), http.StatusOK, "POST", "/v1/policy/drafts/"+id+"/test", ""); tested["test_run"].(map[string]any)["source"] != SourceCases {
		t.Fatalf("ordinary run after a replay: %v", tested["test_run"])
	}

	tests := h.audits(t, tenant)[ActionDraftTest]
	replayed := tests[len(tests)-2]
	if replayed["source"] != SourceRun || replayed["run_sha256"] != digestOf(run) || replayed["decisions"] != "5" || replayed["decisions_same"] != "2" ||
		replayed["decisions_different"] != "1" || replayed["decisions_not_evaluated"] != "2" || replayed["_outcome"] != "passed" {
		t.Fatalf("audit row of the replay %v", replayed)
	}
	if last := tests[len(tests)-1]; last["source"] != nil {
		t.Fatalf("audit row of an ordinary run %v", last)
	}
}

// TestReplayRunIsTenantBoundAndBounded: another tenant's run and an unknown run are 404; a run of
// more than MaxRunDecisions decisions is 400 and is not stored; MaxRunDecisions is replayed.
func TestReplayRunIsTenantBoundAndBounded(t *testing.T) {
	key := replayKey(t)
	h := newHarness(t, mustFixture(t), harnessOptions{verdictKey: key})
	tenant, other := newTenant(t), newTenant(t)
	draft := h.draftWith(t, tenant, overlayAllowing("kb.search"), nil)
	id := draft["id"].(string)
	foreign, _ := h.recordRun(t, key, other, []recorded{{"kb.search", "allow", ""}})
	for _, runID := range []string{foreign, newTenant(t)} {
		if got := h.replayRun(t, tenant, id, runID, http.StatusNotFound); details(got) != "["+ReasonRunNotFound+"]" {
			t.Fatalf("run %s of no run of the tenant = %v", runID, got)
		}
	}
	// The other tenant cannot replay its own run against this tenant's draft either.
	h.replayRun(t, other, id, foreign, http.StatusNotFound)

	many := make([]recorded, MaxRunDecisions+1)
	for i := range many {
		many[i] = recorded{"kb.search", "allow", ""}
	}
	tooLarge, _ := h.recordRun(t, key, tenant, many)
	if got := h.replayRun(t, tenant, id, tooLarge, http.StatusBadRequest); details(got) != "["+ReasonRunTooLarge+"]" {
		t.Fatalf("a run above the cap = %v", got)
	}
	if after := h.must(t, operator(tenant), http.StatusOK, "GET", "/v1/policy/drafts/"+id, ""); after["test_run"] != nil || after["revision"] != draft["revision"] {
		t.Fatalf("a refused replay stored a run: %v", after["test_run"])
	}
	atCap, _ := h.recordRun(t, key, tenant, many[:MaxRunDecisions])
	got := h.replayRun(t, tenant, id, atCap, http.StatusOK)
	if _, sums := replayOf(t, got); fmt.Sprint(sums) != totals(MaxRunDecisions, MaxRunDecisions, 0, 0) {
		t.Fatalf("a run at the cap: %v (timed out %v)", sums, got["test_run"].(map[string]any)["replay"].(map[string]any)["timed_out"])
	}
}

// steerReason is the reason the fixture overlays' steer to dataset.summary names (: the
// decision row records it and a replay compares it).
func steerReason(alternative string) string {
	if alternative == "dataset.summary" {
		return "Read the summary."
	}
	return ""
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
