//go:build integration

package policyadvisor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const proposalsPath = "/v1/policy/advisor/proposals"

func decodeProposal(t testing.TB, raw string) Proposal {
	t.Helper()
	var p Proposal
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		t.Fatalf("%v in %s", err, raw)
	}
	return p
}

// amp is s as encoding/json writes it inside a string: an ampersand becomes its unicode escape.
func amp(s string) string {
	return strings.ReplaceAll(s, "&", string([]byte{0x5c})+"u0026")
}

// run is "run now" through the route.
func (w *world) run(a actorSpec) RunResult {
	w.t.Helper()
	got := w.must(a, http.StatusOK, "POST", "/v1/policy/advisor/run", "")
	var out RunResult
	dec := json.NewDecoder(strings.NewReader(got.raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		w.t.Fatalf("%v in %s", err, got.raw)
	}
	return out
}

// TestRerunRefreshesAnOpenProposalAndNeverRaisesADecidedOne is the fingerprint rule: a second
// run refreshes the evidence of the open proposal (counted unchanged); a dismissed proposal and
// a converted one are not raised again; a proposal with another action for the same agent,
// capability and reason is a different proposal.
func TestRerunRefreshesAnOpenProposalAndNeverRaisesADecidedOne(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	agent := w.agent("support-agent")
	w.alwaysApproved(agent, 5)
	w.clustered(agent, "crm.export", "policy", "policy_unmatched", 5)

	first := w.run(op)
	if first.Created != 2 || first.Unchanged != 0 || first.Open != 2 || !first.RanAt.Equal(w.clock()) {
		t.Fatalf("first run %+v", first)
	}
	before := w.ofRule(RuleAlwaysApproved)[0]
	if got := w.count(`SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = $1 AND fingerprint = $2`, w.tenant,
		Fingerprint(RuleAlwaysApproved, agent, "billing.lookup", "", ActionCappedPreApproval)); got != 1 {
		t.Fatalf("the stored fingerprint is not the digest of rule, agent, capability, reason and action kind (%d rows)", got)
	}

	// One more approved call an hour later: the same proposal, refreshed.
	w.advance(time.Hour)
	w.approved(agent, "billing.lookup", w.ago(10*time.Minute))
	second := w.run(op)
	if second.Created != 0 || second.Unchanged != 2 || second.Open != 2 {
		t.Fatalf("second run %+v", second)
	}
	after := w.ofRule(RuleAlwaysApproved)[0]
	if after.ID != before.ID || !after.CreatedAt.Equal(before.CreatedAt) || !after.UpdatedAt.Equal(w.clock()) || after.Evidence.Counts.Approved != 6 ||
		!after.Evidence.To.Equal(w.clock()) || params(t, after)["max_per_day"] != float64(8) || !strings.Contains(after.Summary, "6 calls of billing.lookup") {
		t.Fatalf("refreshed proposal %+v (was %+v)", after, before)
	}
	if n := w.count(`SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = $1`, w.tenant); n != 2 {
		t.Fatalf("%d rows after two runs, want 2", n)
	}

	// Dismissed: not raised again, and not touched by a run.
	dismissed := decodeProposal(t, w.must(op, http.StatusOK, "POST", proposalsPath+"/"+after.ID+"/dismiss", `{"reason":"The hold is deliberate for billing."}`).raw)
	if dismissed.Status != StatusDismissed || dismissed.DismissedBy == nil || *dismissed.DismissedBy != operator1 || dismissed.DismissedAt == nil ||
		!dismissed.DismissedAt.Equal(w.clock()) || dismissed.DismissReason == nil || *dismissed.DismissReason != "The hold is deliberate for billing." {
		t.Fatalf("dismissed %+v", dismissed)
	}
	w.advance(time.Hour)
	w.approved(agent, "billing.lookup", w.ago(10*time.Minute))
	third := w.run(op)
	if third.Created != 0 || third.Unchanged != 1 || third.Open != 1 {
		t.Fatalf("run after a dismissal %+v", third)
	}
	still := decodeProposal(t, w.must(op, http.StatusOK, "GET", proposalsPath+"/"+after.ID, "").raw)
	if !reflect.DeepEqual(still, dismissed) {
		t.Fatalf("a run changed a dismissed proposal:\n%+v\n%+v", still, dismissed)
	}

	// Converted: not raised again either.
	cluster := w.ofRule(RuleClusteredDenials)[0]
	w.must(op, http.StatusOK, "POST", proposalsPath+"/"+cluster.ID+"/convert", "")
	w.advance(time.Hour)
	fourth := w.run(op)
	if fourth.Created != 0 || fourth.Unchanged != 0 || fourth.Open != 0 {
		t.Fatalf("run after a conversion %+v", fourth)
	}
	if got := len(w.proposals(StatusConverted)); got != 1 {
		t.Fatalf("converted proposals = %d", got)
	}

	// The same agent, capability and reason with another action is another proposal: once a
	// delegation grants the capability, the advisor proposes revoking it.
	grant := w.grant(grant{grantee: agent, capabilities: []string{"crm.export"}, created: w.ago(time.Hour)})
	fifth := w.run(op)
	if fifth.Created != 1 || fifth.Open != 1 {
		t.Fatalf("run with a grant %+v", fifth)
	}
	if p := w.ofRule(RuleClusteredDenials)[0]; p.Action.Kind != ActionDelegationRevoke || params(t, p)["delegation_id"] != grant {
		t.Fatalf("proposal after the grant %+v", p)
	}

	// The status follows the runs.
	var status Status
	if err := json.Unmarshal([]byte(w.must(auditor(w.tenant), http.StatusOK, "GET", "/v1/policy/advisor/status", "").raw), &status); err != nil {
		t.Fatal(err)
	}
	if status.Enabled || status.WindowDays != DefaultWindowDays || status.LastRunAt == nil || !status.LastRunAt.Equal(w.clock()) || status.Open != 1 {
		t.Fatalf("status %+v", status)
	}
}

// TestProposalJSONIsTheContractByteForByte pins the bytes of a proposal and of the other
// answers: field names, their order, null for an absent value, an empty array, RFC 3339 UTC.
func TestProposalJSONIsTheContractByteForByte(t *testing.T) {
	ids := []string{"01900000-0000-7000-8000-00000000aa01", "01900000-0000-7000-8000-00000000aa02", "01900000-0000-7000-8000-00000000aa03"}
	next := 0
	w := newWorld(t, WithIDs(func() (string, error) { next++; return ids[next-1], nil }))
	// A fixed clock with a fraction of a second, so the time format is pinned too.
	w.now = time.Date(2026, 10, 1, 12, 30, 0, 250_000_000, time.UTC)
	op := operator(w.tenant)
	agent := w.agent("support-agent")
	approvals := w.alwaysApproved(agent, 5)
	w.tool("ops.restart")
	denials := w.clustered("", "ops.restart", "capability", "no_capability", 5)
	grant := w.grant(grant{grantee: agent, capabilities: []string{"kb.search"}, created: w.ago(30 * day)})

	// The rules run in a fixed order, so the ids are assigned in it: always approved, clustered
	// denials, unused permission.
	if got := w.must(op, http.StatusOK, "POST", "/v1/policy/advisor/run", "").raw; got != `{"ran_at":"2026-10-01T12:30:00.25Z","created":3,"unchanged":0,"open":3}`+"\n" {
		t.Fatalf("run = %s", got)
	}
	if got := w.must(op, http.StatusOK, "GET", "/v1/policy/advisor/status", "").raw; got != `{"enabled":false,"window_days":7,"last_run_at":"2026-10-01T12:30:00.25Z","open":3}`+"\n" {
		t.Fatalf("status = %s", got)
	}
	const window = `"from":"2026-09-24T12:30:00.25Z","to":"2026-10-01T12:30:00.25Z"`
	const query = `from=2026-09-24T12%3A30%3A00.25Z&to=2026-10-01T12%3A30%3A00.25Z`
	quoted := func(ids []string) string { return `"` + strings.Join(ids, `","`) + `"` }

	wantPreApproval := `{"id":"` + ids[0] + `","status":"open","rule":"always_approved","title":"billing.lookup is always approved for support-agent",` +
		`"summary":"In the last 7 days, 5 calls of billing.lookup by support-agent were held for a person, and a person approved every one. ` +
		`No call was denied for another reason, and no approval request was denied or left to expire. ` +
		`Proposed: a pre-approval capped at 6 calls a day, so that these calls stop waiting for a person (the busiest day had 3).",` +
		`"capability":"billing.lookup","agent_id":"` + agent + `","agent_name":"support-agent","reason":null,` +
		`"action":{"kind":"capped_pre_approval","convertible":true,"params":{"agent_id":"` + agent + `","capability":"billing.lookup","max_per_day":6}},` +
		`"evidence":{` + window + `,"counts":{"calls":10,"allowed":5,"denied":5,"held":5,"approved":5},` +
		`"sample_decision_ids":[` + quoted(approvals) + `],` +
		`"decisions_query":"` + amp(`capability=billing.lookup&agent_id=`+agent+`&outcome=allowed&stage=approval&`+query) + `"},` +
		`"created_at":"2026-10-01T12:30:00.25Z","updated_at":"2026-10-01T12:30:00.25Z",` +
		`"dismissed_by":null,"dismissed_at":null,"dismiss_reason":null,"converted_by":null,"converted_at":null,"draft_id":null}` + "\n"
	if got := w.must(op, http.StatusOK, "GET", proposalsPath+"/"+ids[0], "").raw; got != wantPreApproval {
		t.Fatalf("pre-approval proposal:\n got %s\nwant %s", got, wantPreApproval)
	}

	// Dismissed, with no agent and an agent_id of null in the params.
	w.advance(time.Minute)
	wantDeny := `{"id":"` + ids[1] + `","status":"dismissed","rule":"clustered_denials","title":"ops.restart keeps being denied for callers that are not agents",` +
		`"summary":"In the last 7 days, callers that are not agents were denied ops.restart 5 times with the reason no_capability. ` +
		`No caller was allowed this capability in that time. Proposed: deny it for every caller in the policy, so that the refusal is a decision and not an omission.",` +
		`"capability":"ops.restart","agent_id":null,"agent_name":null,"reason":"no_capability",` +
		`"action":{"kind":"overlay_deny","convertible":true,"params":{"capability":"ops.restart","agent_id":null}},` +
		`"evidence":{` + window + `,"counts":{"calls":5,"allowed":0,"denied":5,"held":0,"approved":0},` +
		`"sample_decision_ids":[` + quoted(denials) + `],` +
		`"decisions_query":"` + amp(`capability=ops.restart&outcome=denied&reason=no_capability&`+query) + `"},` +
		`"created_at":"2026-10-01T12:30:00.25Z","updated_at":"2026-10-01T12:31:00.25Z",` +
		`"dismissed_by":"` + operator1 + `","dismissed_at":"2026-10-01T12:31:00.25Z","dismiss_reason":"Not a tool we run.",` +
		`"converted_by":null,"converted_at":null,"draft_id":null}` + "\n"
	if got := w.must(op, http.StatusOK, "POST", proposalsPath+"/"+ids[1]+"/dismiss", `{"reason":"Not a tool we run."}`).raw; got != wantDeny {
		t.Fatalf("dismissed proposal:\n got %s\nwant %s", got, wantDeny)
	}

	// A delegation kind, with no sample decisions: an empty array, never null.
	wantNarrow := `{"id":"` + ids[2] + `","status":"open","rule":"unused_permission","title":"kb.search is delegated to support-agent but not used",` +
		`"summary":"An active delegation has granted support-agent the capability kb.search for more than 7 days, and no call of it was allowed in the last 7 days. ` +
		`Proposed: narrow the delegation on the delegations page so that it no longer grants this capability.",` +
		`"capability":"kb.search","agent_id":"` + agent + `","agent_name":"support-agent","reason":null,` +
		`"action":{"kind":"delegation_narrow","convertible":false,"params":{"delegation_id":"` + grant + `","capability":"kb.search"}},` +
		`"evidence":{` + window + `,"counts":{"calls":0,"allowed":0,"denied":0,"held":0,"approved":0},"sample_decision_ids":[],` +
		`"decisions_query":"` + amp(`capability=kb.search&agent_id=`+agent+`&outcome=allowed&`+query) + `"},` +
		`"created_at":"2026-10-01T12:30:00.25Z","updated_at":"2026-10-01T12:30:00.25Z",` +
		`"dismissed_by":null,"dismissed_at":null,"dismiss_reason":null,"converted_by":null,"converted_at":null,"draft_id":null}` + "\n"
	if got := w.must(op, http.StatusOK, "GET", proposalsPath+"/"+ids[2], "").raw; got != wantNarrow {
		t.Fatalf("delegation proposal:\n got %s\nwant %s", got, wantNarrow)
	}

	// The list wraps the same objects, newest first (one run: by id), and ends with a null cursor.
	wantList := `{"items":[` + strings.TrimSuffix(wantNarrow, "\n") + `,` + strings.TrimSuffix(wantPreApproval, "\n") + `],"next_cursor":null}` + "\n"
	if got := w.must(op, http.StatusOK, "GET", proposalsPath, "").raw; got != wantList {
		t.Fatalf("list:\n got %s\nwant %s", got, wantList)
	}
	if got := w.must(op, http.StatusOK, "GET", proposalsPath+"?status=converted", "").raw; got != `{"items":[],"next_cursor":null}`+"\n" {
		t.Fatalf("empty list = %s", got)
	}

	// A conversion answers the proposal and the draft.
	w.advance(time.Minute)
	converted := w.must(op, http.StatusOK, "POST", proposalsPath+"/"+ids[0]+"/convert", "")
	draftID, _ := converted.body["draft_id"].(string)
	wantConverted := `{"proposal":` + strings.Replace(strings.Replace(strings.TrimSuffix(wantPreApproval, "\n"), `"status":"open"`, `"status":"converted"`, 1),
		`"updated_at":"2026-10-01T12:30:00.25Z","dismissed_by":null,"dismissed_at":null,"dismiss_reason":null,"converted_by":null,"converted_at":null,"draft_id":null}`,
		`"updated_at":"2026-10-01T12:32:00.25Z","dismissed_by":null,"dismissed_at":null,"dismiss_reason":null,"converted_by":"`+operator1+
			`","converted_at":"2026-10-01T12:32:00.25Z","draft_id":"`+draftID+`"}`, 1) + `,"draft_id":"` + draftID + `"}` + "\n"
	if !validUUID(draftID) || converted.raw != wantConverted {
		t.Fatalf("conversion:\n got %s\nwant %s", converted.raw, wantConverted)
	}

	// An error is the platform's envelope with the fixed reason as its first detail.
	wantError := `{"code":"ERROR_CODE_V1_ALREADY_EXISTS","details":["not_open"],"message":"conflict","request_id":"` + requestID + `"}` + "\n"
	if got := w.must(op, http.StatusConflict, "POST", proposalsPath+"/"+ids[0]+"/convert", "").raw; got != wantError {
		t.Fatalf("error:\n got %s\nwant %s", got, wantError)
	}
}

// TestListFiltersAndPages: the status and rule filters, the keyset pages, and the refusals.
func TestListFiltersAndPages(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	agent := w.agent("support-agent")
	for i := 0; i < 5; i++ {
		w.clustered(agent, fmt.Sprintf("crm.cap-%d", i), "policy", "policy_unmatched", 5)
	}
	w.alwaysApproved(agent, 5)
	w.run(op)
	w.advance(time.Hour)
	w.clustered(agent, "crm.later", "policy", "policy_unmatched", 5)
	w.run(op)

	all := w.proposals(StatusOpen)
	if len(all) != 7 || all[0].Capability != "crm.later" {
		t.Fatalf("open = %d, newest %q", len(all), all[0].Capability)
	}
	for i := 1; i < len(all); i++ {
		if all[i].CreatedAt.After(all[i-1].CreatedAt) || (all[i].CreatedAt.Equal(all[i-1].CreatedAt) && all[i].ID >= all[i-1].ID) {
			t.Fatalf("the list is not newest first at %d", i)
		}
	}
	// Pages of every size walk the same rows once, in the same order.
	for _, size := range []int{1, 2, 3, 6, 7, 8} {
		var walked []string
		cursor := ""
		for {
			path := fmt.Sprintf("%s?limit=%d", proposalsPath, size)
			if cursor != "" {
				path += "&cursor=" + cursor
			}
			var page Page
			if err := json.Unmarshal([]byte(w.must(auditor(w.tenant), http.StatusOK, "GET", path, "").raw), &page); err != nil {
				t.Fatal(err)
			}
			if len(page.Items) > size {
				t.Fatalf("a page of %d has %d items", size, len(page.Items))
			}
			for _, p := range page.Items {
				walked = append(walked, p.ID)
			}
			if page.NextCursor == nil {
				break
			}
			cursor = *page.NextCursor
		}
		var want []string
		for _, p := range all {
			want = append(want, p.ID)
		}
		if !reflect.DeepEqual(walked, want) {
			t.Fatalf("pages of %d walked %v, want %v", size, walked, want)
		}
	}
	if got := w.ofRule(RuleAlwaysApproved); len(got) != 1 || got[0].Rule != RuleAlwaysApproved {
		t.Fatalf("rule filter %+v", got)
	}
	w.must(op, http.StatusOK, "POST", proposalsPath+"/"+all[0].ID+"/dismiss", `{"reason":"no"}`)
	if got := w.proposals(StatusDismissed); len(got) != 1 || got[0].ID != all[0].ID {
		t.Fatalf("dismissed filter %+v", got)
	}
	if got := w.proposals(StatusOpen); len(got) != 6 {
		t.Fatalf("open after a dismissal = %d", len(got))
	}
	// A blank filter is absent (a GET form submits its blank fields): the default status is open.
	if got := w.must(op, http.StatusOK, "GET", proposalsPath+"?status=&rule=&limit=&cursor=", ""); len(got.body["items"].([]any)) != 6 {
		t.Fatalf("blank filters = %s", got.raw)
	}
	for _, bad := range []string{"?status=all", "?status=OPEN", "?rule=unknown", "?limit=0", "?limit=201", "?limit=05", "?limit=x", "?cursor=!!", "?cursor=djEuMS54",
		"?status=open&status=open", "?unknown=1", "?limit=%zz"} {
		if got := w.call(op, "GET", proposalsPath+bad, ""); got.code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d %s, want 400", bad, got.code, got.raw)
		}
	}
	for _, missing := range []string{"/01900000-0000-7000-8000-00000000ffff", "/not-an-id", "/" + strings.ToUpper(all[1].ID)} {
		if got := w.call(op, "GET", proposalsPath+missing, ""); got.code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", missing, got.code)
		}
	}
}

// TestDismissAndItsRefusals: the reason is required and bounded; a proposal is dismissed once;
// the decision is audited with the person as actor and without any id or any of their words.
func TestDismissAndItsRefusals(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	agent := w.agent("support-agent")
	w.alwaysApproved(agent, 5)
	p := w.only()
	path := proposalsPath + "/" + p.ID + "/dismiss"
	for _, bad := range []string{``, `{}`, `{"reason":""}`, `{"reason":"   "}`, `{"reason":null}`, `{"reason":5}`, `{"reason":"x","extra":1}`, `{"reason":"x"}{}`, `[]`,
		`{"reason":"` + strings.Repeat("x", MaxDismissReason+1) + `"}`, `{"reason":"a\u0000b"}`} {
		if got := w.call(op, "POST", path, bad); got.code != http.StatusBadRequest {
			t.Fatalf("dismiss %q = %d %s, want 400", bad, got.code, got.raw)
		}
	}
	if got := w.proposals(StatusOpen); len(got) != 1 {
		t.Fatal("a refused dismissal changed the proposal")
	}
	// The longest reason, counted in characters.
	longest := strings.Repeat("é", MaxDismissReason)
	done := decodeProposal(t, w.must(human(w.tenant, "agent-owner", owner1), http.StatusOK, "POST", path, `{"reason":"`+longest+`"}`).raw)
	if done.Status != StatusDismissed || *done.DismissedBy != owner1 || *done.DismissReason != longest {
		t.Fatalf("dismissed %+v", done)
	}
	for _, again := range [][2]string{{"/dismiss", `{"reason":"again"}`}, {"/convert", ""}} {
		got := w.call(op, "POST", proposalsPath+"/"+p.ID+again[0], again[1])
		if got.code != http.StatusConflict || got.details() != "["+ReasonNotOpen+"]" || got.body["code"] != "ERROR_CODE_V1_ALREADY_EXISTS" {
			t.Fatalf("POST %s on a dismissed proposal = %d %s", again[0], got.code, got.raw)
		}
	}
	rows := w.audits(ActionDismiss)
	if len(rows) != 1 || rows[0]["_outcome"] != "success" || rows[0]["_resource"] != "policy_advisor_proposal" ||
		rows[0]["_actor"] != principalDigest(w.tenant, owner1) || rows[0]["rule"] != RuleAlwaysApproved || rows[0]["action_kind"] != ActionCappedPreApproval ||
		rows[0]["capability"] != "billing.lookup" || rows[0]["proposal_sha256"] != digestOf(p.ID) || rows[0]["reason_characters"] != "500" {
		t.Fatalf("dismiss audit %+v", rows)
	}
	if strings.Contains(fmt.Sprint(rows[0]), "é") {
		t.Fatal("the audit row carries the person's words")
	}
}

// TestConvertAddsToTheTenantsPolicyDraft: both overlay kinds against the real draft store.
// The first conversion starts the draft (from the template's default overlay: nothing is
// published), the following ones add to that draft, a change that is already there adds
// nothing, and a second conversion of one proposal is refused. Nothing is proposed or
// published.
func TestConvertAddsToTheTenantsPolicyDraft(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	support, billing := w.agent("support-agent"), w.agent("billing-agent")
	w.alwaysApproved(support, 5)
	w.clustered(support, "crm.export", "policy", "policy_unmatched", 5)
	w.tool("ops.restart")
	w.clustered("", "ops.restart", "capability", "no_capability", 5)
	w.clustered(billing, "crm.export", "risk", "risk_exceeded", 5)
	w.grant(grant{grantee: billing, capabilities: []string{"crm.export"}, created: w.ago(time.Hour)})
	w.run(op)
	byKey := map[string]Proposal{}
	for _, p := range w.proposals(StatusOpen) {
		agent := ""
		if p.AgentID != nil {
			agent = *p.AgentID
		}
		byKey[p.Action.Kind+"/"+agent] = p
	}
	preApproval, denyAgent, denyAll, revoke := byKey[ActionCappedPreApproval+"/"+support], byKey[ActionOverlayDeny+"/"+support], byKey[ActionOverlayDeny+"/"],
		byKey[ActionDelegationRevoke+"/"+billing]
	if len(byKey) != 4 || preApproval.ID == "" || denyAgent.ID == "" || denyAll.ID == "" || revoke.ID == "" {
		t.Fatalf("seeded proposals %+v", byKey)
	}
	convert := func(p Proposal) (Proposal, string) {
		t.Helper()
		got := w.must(op, http.StatusOK, "POST", proposalsPath+"/"+p.ID+"/convert", "")
		var out Converted
		if err := json.Unmarshal([]byte(got.raw), &out); err != nil {
			t.Fatal(err)
		}
		if out.Proposal.Status != StatusConverted || out.Proposal.ConvertedBy == nil || *out.Proposal.ConvertedBy != operator1 || out.Proposal.ConvertedAt == nil ||
			!out.Proposal.ConvertedAt.Equal(w.clock()) || out.Proposal.DraftID == nil || *out.Proposal.DraftID != out.DraftID || out.Proposal.ID != p.ID {
			t.Fatalf("converted %+v", out)
		}
		return out.Proposal, out.DraftID
	}

	// A delegation kind is never converted.
	if got := w.call(op, "POST", proposalsPath+"/"+revoke.ID+"/convert", ""); got.code != http.StatusConflict || got.details() != "["+ReasonNotConvertible+"]" {
		t.Fatalf("convert of a delegation kind = %d %s", got.code, got.raw)
	}
	if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, w.tenant); n != 0 {
		t.Fatalf("a refused conversion wrote %d drafts", n)
	}

	// 1. No draft and nothing published: a draft is started from the template's default overlay.
	_, draftID := convert(preApproval)
	draft := w.draft(draftID)
	if draft["state"] != policystudio.StateDraft || draft["revision"] != float64(1) || draft["base_version"] != float64(0) || draft["template_id"] != OverlayTemplate ||
		draft["created_by"] != operator1 || draft["test_run"] != nil || draft["change_request_id"] != nil {
		t.Fatalf("started draft %v", draft)
	}
	if got, want := w.overlay(draftID), `{"capabilities":[],"pre_approvals":[{"agent_id":"`+support+`","capability":"billing.lookup","max_per_day":6}]}`; got != want {
		t.Fatalf("overlay after the first conversion:\n got %s\nwant %s", got, want)
	}

	// 2. The next conversions add to that same draft, the most recently changed one in state 'draft'.
	w.advance(time.Minute)
	if _, id := convert(denyAgent); id != draftID {
		t.Fatalf("the second conversion used draft %s, not %s", id, draftID)
	}
	w.advance(time.Minute)
	if _, id := convert(denyAll); id != draftID {
		t.Fatalf("the third conversion used draft %s, not %s", id, draftID)
	}
	want := `{"capabilities":[],"deny_agent_capabilities":[{"agent_id":"` + support + `","capability":"crm.export"}],"deny_capabilities":["ops.restart"],` +
		`"pre_approvals":[{"agent_id":"` + support + `","capability":"billing.lookup","max_per_day":6}]}`
	if got := w.overlay(draftID); got != want {
		t.Fatalf("overlay after three conversions:\n got %s\nwant %s", got, want)
	}
	draft = w.draft(draftID)
	if draft["revision"] != float64(3) || draft["state"] != policystudio.StateDraft || draft["updated_by"] != operator1 {
		t.Fatalf("draft after three conversions %v", draft)
	}

	// 3. A second conversion of the same proposal is refused and changes nothing.
	for _, p := range []Proposal{preApproval, denyAgent, denyAll} {
		if got := w.call(op, "POST", proposalsPath+"/"+p.ID+"/convert", ""); got.code != http.StatusConflict || got.details() != "["+ReasonNotOpen+"]" {
			t.Fatalf("second conversion = %d %s", got.code, got.raw)
		}
	}
	if got := w.overlay(draftID); got != want || w.draft(draftID)["revision"] != float64(3) {
		t.Fatalf("a refused conversion changed the draft: %s", got)
	}

	// Nothing was proposed or published, and the studio audited its own writes.
	if n := w.count(`SELECT (SELECT count(*) FROM policy_versions WHERE tenant_id = $1) + (SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1)
		+ (SELECT count(*) FROM policy_drafts WHERE tenant_id = $1 AND state <> 'draft')`, w.tenant); n != 0 {
		t.Fatalf("converting proposed or published something (%d rows)", n)
	}
	if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, w.tenant); n != 1 {
		t.Fatalf("%d drafts, want 1", n)
	}
	audits := w.audits(ActionConvert)
	if len(audits) != 3 || audits[0]["_actor"] != principalDigest(w.tenant, operator1) || audits[0]["_resource"] != "policy_advisor_proposal" ||
		audits[0]["_outcome"] != "success" || audits[0]["action_kind"] != ActionCappedPreApproval || audits[1]["action_kind"] != ActionOverlayDeny ||
		audits[0]["proposal_sha256"] != digestOf(preApproval.ID) {
		t.Fatalf("convert audits %+v", audits)
	}
	if created, updated := w.audits(policystudio.ActionDraftCreate), w.audits(policystudio.ActionDraftUpdate); len(created) != 1 || len(updated) != 2 ||
		created[0]["_actor"] != principalDigest(w.tenant, operator1) {
		t.Fatalf("the draft store's audits: %d create, %d update", len(created), len(updated))
	}
	if n := w.count(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = $2 AND event_type = $3`, w.tenant,
		"policy-advisor:convert:"+preApproval.ID, policystudio.EventDraftCreated); n != 1 {
		t.Fatalf("the draft store's event of the first conversion: %d", n)
	}
}

// TestConvertOfAChangeAlreadyInTheDraft: a proposal whose entry a person already wrote into the
// draft converts without duplicating it and without touching the draft; a pre-approval of the
// same agent and capability with another cap is updated, not added a second time.
func TestConvertOfAChangeAlreadyInTheDraft(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	agent := w.agent("support-agent")
	w.alwaysApproved(agent, 5)
	w.clustered(agent, "crm.export", "policy", "policy_unmatched", 5)
	w.tool("ops.restart")
	w.clustered("", "ops.restart", "capability", "no_capability", 5)
	w.run(op)

	// A person edits a draft by hand: the two denies are there, and a pre-approval with another cap.
	created := serve(w.studio, as(t, op), "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	if created.code != http.StatusCreated {
		t.Fatalf("create draft = %d %s", created.code, created.raw)
	}
	draftID := created.body["id"].(string)
	byHand := `{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}],` +
		`"deny_agent_capabilities":[{"agent_id":"` + agent + `","capability":"crm.export"}],"deny_capabilities":["ops.restart"],` +
		`"pre_approvals":[{"agent_id":"` + agent + `","capability":"kb.search","max_per_day":3},{"agent_id":"` + agent + `","capability":"billing.lookup","max_per_day":50}]}`
	if put := serve(w.studio, as(t, op), "PUT", "/v1/policy/drafts/"+draftID, `{"revision":1,"overlay":`+byHand+`,"test_cases":[]}`); put.code != http.StatusOK {
		t.Fatalf("edit draft = %d %s", put.code, put.raw)
	}
	canonicalByHand := w.overlay(draftID)

	for _, p := range w.ofRule(RuleClusteredDenials) {
		w.advance(time.Minute)
		got := w.must(op, http.StatusOK, "POST", proposalsPath+"/"+p.ID+"/convert", "")
		if got.body["draft_id"] != draftID {
			t.Fatalf("converted into draft %v, not the tenant's %s", got.body["draft_id"], draftID)
		}
	}
	// Both denies were already there: the draft is exactly as the person left it.
	if got := w.overlay(draftID); got != canonicalByHand || w.draft(draftID)["revision"] != float64(2) {
		t.Fatalf("a change that was already in the draft changed it:\n got %s\nwant %s", got, canonicalByHand)
	}
	if n := len(w.audits(policystudio.ActionDraftUpdate)); n != 1 {
		t.Fatalf("draft updates audited = %d, want only the person's own", n)
	}
	if n := len(w.proposals(StatusConverted)); n != 2 {
		t.Fatalf("converted = %d, want 2", n)
	}

	// The pre-approval exists with another cap: it is updated to the proposed one, in place.
	w.advance(time.Minute)
	w.must(op, http.StatusOK, "POST", proposalsPath+"/"+w.ofRule(RuleAlwaysApproved)[0].ID+"/convert", "")
	want := strings.Replace(canonicalByHand, `"capability":"billing.lookup","max_per_day":50`, `"capability":"billing.lookup","max_per_day":6`, 1)
	if got := w.overlay(draftID); got != want || w.draft(draftID)["revision"] != float64(3) {
		t.Fatalf("pre-approval update:\n got %s\nwant %s", got, want)
	}
}

// TestConvertStartsTheDraftFromTheCurrentVersion: with a published version and no draft being
// edited, the draft a conversion starts holds the current version's overlay plus the change.
func TestConvertStartsTheDraftFromTheCurrentVersion(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	published := w.publish(`{"capabilities":[{"capability":"kb.search","principal_types":["agent","user"],"max_risk":"medium"}],"deny_capabilities":["crm.export"]}`)
	agent := w.agent("support-agent")
	w.clustered(agent, "repo.write_file", "policy", "policy_unmatched", 5)
	w.run(op)
	p := w.ofRule(RuleClusteredDenials)[0]
	w.advance(time.Minute)
	got := w.must(op, http.StatusOK, "POST", proposalsPath+"/"+p.ID+"/convert", "")
	draftID := got.body["draft_id"].(string)
	if draftID == published {
		t.Fatal("the conversion wrote into the published draft")
	}
	draft := w.draft(draftID)
	if draft["state"] != policystudio.StateDraft || draft["base_version"] != float64(1) || draft["revision"] != float64(1) {
		t.Fatalf("draft %v", draft)
	}
	want := `{"capabilities":[{"capability":"kb.search","max_risk":"medium","principal_types":["agent","user"]}],` +
		`"deny_agent_capabilities":[{"agent_id":"` + agent + `","capability":"repo.write_file"}],"deny_capabilities":["crm.export"]}`
	if overlay := w.overlay(draftID); overlay != want {
		t.Fatalf("overlay:\n got %s\nwant %s", overlay, want)
	}
	// The published version is what it was: one version, and its draft is still published.
	if n := w.count(`SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, w.tenant); n != 1 || w.draft(published)["state"] != policystudio.StatePublished {
		t.Fatalf("versions = %d", n)
	}
}

// TestConvertNeverStartsFromAnUnverifiedCurrentVersion: a conversion starts
// a draft from the tenant's current version only when that version verifies. With the stored
// overlay altered (as the test's superuser, the guard trigger off for the transaction) and no
// draft being edited, converting is 412 current_version_unverified: no draft is started and the
// proposal stays open. With the row put back the same conversion goes through.
func TestConvertNeverStartsFromAnUnverifiedCurrentVersion(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	w.publish(`{"capabilities":[{"capability":"kb.search","principal_types":["agent","user"],"max_risk":"medium"}],"deny_capabilities":["crm.export"]}`)
	agent := w.agent("support-agent")
	w.clustered(agent, "repo.write_file", "policy", "policy_unmatched", 5)
	w.run(op)
	p := w.ofRule(RuleClusteredDenials)[0]
	w.advance(time.Minute)
	alter := func(overlay string) {
		t.Helper()
		tx, err := w.fx.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err = tx.Exec(`SET LOCAL session_replication_role = replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(`UPDATE policy_versions SET overlay = $2::jsonb WHERE tenant_id = $1 AND version = 1`, w.tenant, overlay); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	var published string
	if err := w.fx.admin.QueryRow(`SELECT overlay::text FROM policy_versions WHERE tenant_id = $1 AND version = 1`, w.tenant).Scan(&published); err != nil {
		t.Fatal(err)
	}
	alter(strings.Replace(published, "crm.export", "crm.exporu", 1))
	t.Cleanup(func() { alter(published) })

	drafts := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, w.tenant)
	got := w.call(op, "POST", proposalsPath+"/"+p.ID+"/convert", "")
	if got.code != http.StatusPreconditionFailed || got.body["code"] != "ERROR_CODE_V1_FAILED_PRECONDITION" || got.details() != "["+policystudio.ReasonCurrentUnverified+"]" {
		t.Fatalf("convert over an altered current version = %d %s", got.code, got.raw)
	}
	if still := decodeProposal(t, w.must(op, http.StatusOK, "GET", proposalsPath+"/"+p.ID, "").raw); still.Status != StatusOpen || still.DraftID != nil {
		t.Fatalf("a refused conversion decided the proposal: %+v", still)
	}
	if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, w.tenant); n != drafts || len(w.audits(ActionConvert)) != 0 {
		t.Fatalf("a refused conversion started a draft or was audited (%d drafts, were %d)", n, drafts)
	}

	alter(published)
	converted := w.must(op, http.StatusOK, "POST", proposalsPath+"/"+p.ID+"/convert", "")
	if overlay := w.overlay(converted.body["draft_id"].(string)); !strings.Contains(overlay, `"crm.export"`) || strings.Contains(overlay, "crm.exporu") ||
		!strings.Contains(overlay, `"repo.write_file"`) {
		t.Fatalf("the draft started from the verified version: %s", overlay)
	}
}

// TestConvertIsOneTransaction: when the draft store refuses the change, the proposal stays open
// and the draft is untouched; when the proposal cannot be marked, the draft is untouched too.
func TestConvertIsOneTransaction(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	agent := w.agent("support-agent")
	w.clustered(agent, "crm.export", "policy", "policy_unmatched", 5)
	w.run(op)
	p := w.ofRule(RuleClusteredDenials)[0]

	// A draft whose deny_agent_capabilities list is full: one more entry violates the schema.
	created := serve(w.studio, as(t, op), "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	draftID := created.body["id"].(string)
	var full []string
	for i := 0; i < 200; i++ {
		full = append(full, fmt.Sprintf(`{"agent_id":"01900000-0000-7000-8000-%012d","capability":"crm.export"}`, i))
	}
	overlay := `{"capabilities":[],"deny_agent_capabilities":[` + strings.Join(full, ",") + `]}`
	if put := serve(w.studio, as(t, op), "PUT", "/v1/policy/drafts/"+draftID, `{"revision":1,"overlay":`+overlay+`,"test_cases":[]}`); put.code != http.StatusOK {
		t.Fatalf("edit draft = %d %s", put.code, put.raw)
	}
	before := w.overlay(draftID)
	got := w.call(op, "POST", proposalsPath+"/"+p.ID+"/convert", "")
	if got.code != http.StatusPreconditionFailed || got.body["code"] != "ERROR_CODE_V1_FAILED_PRECONDITION" ||
		got.details() != "["+policystudio.ReasonOverlayInvalid+" /deny_agent_capabilities]" {
		t.Fatalf("convert into a full list = %d %s", got.code, got.raw)
	}
	if still := decodeProposal(t, w.must(op, http.StatusOK, "GET", proposalsPath+"/"+p.ID, "").raw); still.Status != StatusOpen || still.DraftID != nil {
		t.Fatalf("a refused conversion decided the proposal: %+v", still)
	}
	if w.overlay(draftID) != before || w.draft(draftID)["revision"] != float64(2) || len(w.audits(ActionConvert)) != 0 {
		t.Fatal("a refused conversion changed the draft or was audited")
	}

	// The other half: the draft store accepts, the proposal cannot be marked (its row refuses
	// the update), and the draft store's write is rolled back with it.
	other := newWorld(t)
	otherOp := operator(other.tenant)
	other.clustered(other.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	other.run(otherOp)
	q := other.ofRule(RuleClusteredDenials)[0]
	if _, err := other.fx.admin.Exec(`CREATE FUNCTION public.advisor_test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF NEW.status = 'converted' THEN RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER advisor_test_refuse BEFORE UPDATE ON policy_advisor_proposals FOR EACH ROW EXECUTE FUNCTION public.advisor_test_refuse()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = other.fx.admin.Exec(`DROP TRIGGER IF EXISTS advisor_test_refuse ON policy_advisor_proposals; DROP FUNCTION IF EXISTS public.advisor_test_refuse()`)
	})
	if got := other.call(otherOp, "POST", proposalsPath+"/"+q.ID+"/convert", ""); got.code != http.StatusServiceUnavailable {
		t.Fatalf("convert with an unmarkable proposal = %d %s", got.code, got.raw)
	}
	if n := other.count(`SELECT (SELECT count(*) FROM policy_drafts WHERE tenant_id = $1) + (SELECT count(*) FROM outbox_events WHERE tenant_id = $1)
		+ (SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.policy.%' AND action <> '`+ActionRun+`')`, other.tenant); n != 0 {
		t.Fatalf("the draft store's write outlived the failed conversion (%d rows)", n)
	}
	if still := other.ofRule(RuleClusteredDenials)[0]; still.Status != StatusOpen {
		t.Fatalf("proposal %+v", still)
	}
}

// TestConvertWithoutADraftStore: an installation that did not compose the studio answers a
// clear 503 and decides nothing.
func TestConvertWithoutADraftStore(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	w.run(op)
	p := w.ofRule(RuleClusteredDenials)[0]
	bare := NewHandler(NewService(w.fx.app, WithPack(on), WithClock(w.clock)))
	got := serve(bare, as(t, op), "POST", proposalsPath+"/"+p.ID+"/convert", "")
	if got.code != http.StatusServiceUnavailable || got.details() != "["+ReasonNoDrafts+"]" {
		t.Fatalf("convert without a draft store = %d %s", got.code, got.raw)
	}
	if still := w.ofRule(RuleClusteredDenials)[0]; still.Status != StatusOpen {
		t.Fatalf("proposal %+v", still)
	}
}

// TestTenantIsolation: tenant B's decisions never produce or appear in tenant A's proposals, in
// the runner and on every route; the tables are tenant data under forced RLS.
func TestTenantIsolation(t *testing.T) {
	a := newWorld(t)
	b := a.sibling()
	// One agent id calls in both tenants (a decision row has no registry key): three denials
	// each. Together they would be a cluster; in either tenant they are not.
	shared := newID(t)
	a.clustered(shared, "crm.shared", "policy", "policy_unmatched", 3)
	b.clustered(shared, "crm.shared", "policy", "policy_unmatched", 3)
	// B alone has what the three rules look for.
	agentB := b.agent("b-agent")
	b.alwaysApproved(agentB, 5)
	b.clustered(agentB, "crm.export", "policy", "policy_unmatched", 5)
	b.grant(grant{grantee: agentB, capabilities: []string{"kb.search"}, created: b.ago(30 * day)})
	// B's grant and B's denied approval request say nothing about A's agent.
	agentA := a.agent("a-agent")
	a.clustered(agentA, "crm.export", "risk", "risk_exceeded", 5)
	b.grant(grant{grantee: agentA, capabilities: []string{"crm.export"}, created: b.ago(30 * day)})
	a.alwaysApproved(agentA, 5)
	b.approvalRequest(agentA, newID(t), "billing.lookup", "denied", b.ago(time.Hour))

	// The runner runs A: B has nothing.
	if !a.tick() {
		t.Fatal("A was not run")
	}
	if n := a.count(`SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = $1`, b.tenant) + a.count(`SELECT count(*) FROM policy_advisor_runs WHERE tenant_id = $1`, b.tenant); n != 0 {
		t.Fatalf("a run of A wrote %d rows of B", n)
	}
	itemsA := a.proposals(StatusOpen)
	if len(itemsA) != 2 {
		t.Fatalf("A's proposals = %d, want its own two: %+v", len(itemsA), itemsA)
	}
	for _, p := range itemsA {
		if p.AgentID == nil || *p.AgentID != agentA || p.Capability == "crm.shared" || p.Action.Kind == ActionDelegationRevoke {
			t.Fatalf("A's proposal rests on B's data: %+v", p)
		}
	}
	if !b.tick() {
		t.Fatal("B was not run")
	}
	itemsB := b.proposals(StatusOpen)
	if len(itemsB) != 3 {
		t.Fatalf("B's proposals = %d, want 3: %+v", len(itemsB), itemsB)
	}
	for _, p := range itemsB {
		if p.AgentID == nil || *p.AgentID != agentB {
			t.Fatalf("B's proposal %+v", p)
		}
	}
	if len(a.proposals(StatusOpen)) != 2 {
		t.Fatal("a run of B changed A's list")
	}

	// Every route: B's proposal is a missing proposal to A, and A's writes do not reach it.
	opA := operator(a.tenant)
	for _, p := range itemsB {
		for _, route := range [][3]string{{"GET", "", ""}, {"POST", "/dismiss", `{"reason":"not mine"}`}, {"POST", "/convert", ""}} {
			if got := a.call(opA, route[0], proposalsPath+"/"+p.ID+route[1], route[2]); got.code != http.StatusNotFound {
				t.Fatalf("A %s %s of B's proposal = %d %s", route[0], route[1], got.code, got.raw)
			}
		}
	}
	if n := b.count(`SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = $1 AND status = 'open'`, b.tenant); n != 3 {
		t.Fatalf("B's open proposals after A's writes = %d", n)
	}
	if n := a.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = ANY ($1::uuid[])`, "{"+a.tenant+","+b.tenant+"}"); n != 0 {
		t.Fatalf("a refused conversion wrote %d drafts", n)
	}
	// "Run now" and the status are the caller's tenant only.
	if result := a.run(opA); result.Created != 0 || result.Unchanged != 2 || result.Open != 2 {
		t.Fatalf("A's run now %+v", result)
	}
	var status Status
	if err := json.Unmarshal([]byte(a.must(opA, http.StatusOK, "GET", "/v1/policy/advisor/status", "").raw), &status); err != nil || status.Open != 2 {
		t.Fatalf("A's status %+v %v", status, err)
	}

	// The tables themselves: nothing without a bound tenant, only one's own rows with one, and
	// no row of another tenant can be written.
	for _, table := range []string{"policy_advisor_proposals", "policy_advisor_runs"} {
		var visible int
		if err := a.fx.app.QueryRow(`SELECT count(*) FROM ` + table).Scan(&visible); err != nil || visible != 0 {
			t.Fatalf("%s without a tenant shows %d rows: %v", table, visible, err)
		}
		if err := a.appTx(func(ctx context.Context, tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table+` WHERE tenant_id <> $1`, a.tenant).Scan(&visible)
		}); err != nil || visible != 0 {
			t.Fatalf("%s bound to A shows %d rows of others: %v", table, visible, err)
		}
	}
	if err := a.appTx(func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO policy_advisor_runs (tenant_id, last_run_at, window_days, created, unchanged, open_proposals) VALUES ($1, now(), 7, 0, 0, 0)`,
			newID(t))
		return err
	}); err == nil {
		t.Fatal("a row of another tenant was written")
	}
	if err := a.appTx(func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM policy_advisor_proposals`)
		return err
	}); err == nil {
		t.Fatal("the application role deleted proposals")
	}
}

// TestAuthorization: the pack, the caller, the capability and the principal type are checked
// before anything else, on every route.
func TestAuthorization(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	w.clustered(agent, "crm.export", "policy", "policy_unmatched", 5)
	p := w.only()
	item := proposalsPath + "/" + p.ID
	reads := [][2]string{{"GET", proposalsPath}, {"GET", item}, {"GET", "/v1/policy/advisor/status"}}
	writes := [][3]string{{"POST", item + "/dismiss", `{"reason":"no"}`}, {"POST", item + "/convert", ""}, {"POST", "/v1/policy/advisor/run", ""}}

	// Pack off: every path, known or not, is the same 404.
	offHandler := NewHandler(NewService(w.fx.app, WithPack(off), WithDrafts(w.drafts)))
	absent := serve(offHandler, as(t, operator(w.tenant)), "GET", "/v1/policy/advisor/definitely-absent", "")
	if absent.code != http.StatusNotFound {
		t.Fatalf("absent = %d", absent.code)
	}
	for _, r := range append(append([][3]string{}, writes...), [3]string{"GET", proposalsPath, ""}, [3]string{"GET", item, ""}, [3]string{"GET", "/v1/policy/advisor/status", ""}) {
		got := serve(offHandler, as(t, operator(w.tenant)), r[0], r[1], r[2])
		if got.code != http.StatusNotFound || got.raw != absent.raw {
			t.Fatalf("%s %s with the pack off = %d %s, absent %s", r[0], r[1], got.code, got.raw, absent.raw)
		}
	}
	// No verified caller: 401. (bare is the tenant alone, as the runner binds it.)
	bare, err := tenancy.WithTenant(context.Background(), w.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if ran, _, err := NewService(w.fx.app, WithPack(off)).RunTenant(bare); ran || err != nil {
		t.Fatalf("the runner ran a tenant without the pack: %v %v", ran, err)
	}
	for _, r := range append(append([][3]string{}, writes...), [3]string{"GET", proposalsPath, ""}) {
		if got := serve(w.handler, bare, r[0], r[1], r[2]); got.code != http.StatusUnauthorized {
			t.Fatalf("%s %s without a caller = %d", r[0], r[1], got.code)
		}
	}
	if got := serve(w.handler, WithActor(context.Background(), Actor{PrincipalID: operator1, Role: "operator", RequestID: requestID, TraceID: traceID,
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}), "GET", proposalsPath, ""); got.code != http.StatusUnauthorized {
		t.Fatalf("a caller without a tenant = %d", got.code)
	}

	// Reads: audit.read or agent.manage. A reviewer holds neither.
	for _, role := range []string{"admin", "operator", "agent-owner", "auditor"} {
		for _, r := range reads {
			if got := w.call(human(w.tenant, role, admin1), r[0], r[1], ""); got.code != http.StatusOK {
				t.Fatalf("%s %s as %s = %d %s", r[0], r[1], role, got.code, got.raw)
			}
		}
	}
	for _, r := range reads {
		if got := w.call(human(w.tenant, "reviewer", reviewer1), r[0], r[1]+"?status=nonsense", ""); got.code != http.StatusForbidden {
			t.Fatalf("%s %s as reviewer = %d, want 403 before the parameters are read", r[0], r[1], got.code)
		}
	}

	// Writes: agent.manage. An auditor reads and decides nothing; the body is not even parsed.
	for _, role := range []string{"auditor", "reviewer"} {
		for _, r := range writes {
			if got := w.call(human(w.tenant, role, auditor1), r[0], r[1], `not json`); got.code != http.StatusForbidden || got.details() != "[]" {
				t.Fatalf("%s %s as %s = %d %s", r[0], r[1], role, got.code, got.raw)
			}
		}
	}
	// A person only: an agent or a service that holds agent.manage decides nothing.
	for _, kind := range []platformv1.PrincipalTypeV1{platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE,
		platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED} {
		for _, r := range writes {
			got := w.call(actorSpec{tenant: w.tenant, role: "operator", principal: agent, kind: kind}, r[0], r[1], r[2])
			if got.code != http.StatusForbidden || got.details() != "["+ReasonHumanOnly+"]" {
				t.Fatalf("%s %s as %v = %d %s", r[0], r[1], kind, got.code, got.raw)
			}
		}
	}
	if still := decodeProposal(t, w.must(auditor(w.tenant), http.StatusOK, "GET", item, "").raw); still.Status != StatusOpen {
		t.Fatalf("a refused write decided the proposal: %+v", still)
	}
	if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, w.tenant); n != 0 {
		t.Fatalf("a refused write wrote %d drafts", n)
	}

	// All of the above is decided before the database is touched: without one, an authorized
	// call is 503 and a refused one is still refused.
	noDB := NewHandler(NewService(nil, WithPack(on)))
	if got := serve(noDB, as(t, human(w.tenant, "reviewer", reviewer1)), "GET", proposalsPath, ""); got.code != http.StatusForbidden {
		t.Fatalf("refused read without a database = %d", got.code)
	}
	if got := serve(noDB, as(t, auditor(w.tenant)), "POST", "/v1/policy/advisor/run", ""); got.code != http.StatusForbidden {
		t.Fatalf("refused write without a database = %d", got.code)
	}
	for _, r := range append(append([][3]string{}, writes...), [3]string{"GET", proposalsPath, ""}, [3]string{"GET", "/v1/policy/advisor/status", ""}) {
		if got := serve(noDB, as(t, operator(w.tenant)), r[0], r[1], r[2]); got.code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s without a database = %d %s", r[0], r[1], got.code, got.raw)
		}
	}
	// Each of the three roles that hold agent.manage may decide.
	for i, role := range []string{"admin", "operator", "agent-owner"} {
		v := newWorld(t)
		v.clustered(v.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
		who := human(v.tenant, role, []string{admin1, operator1, owner1}[i])
		if result := v.run(who); result.Created != 1 {
			t.Fatalf("run as %s %+v", role, result)
		}
		q := v.proposals(StatusOpen)[0]
		verb, body := "/convert", ""
		if i == 0 {
			verb, body = "/dismiss", `{"reason":"no"}`
		}
		if got := v.call(who, "POST", proposalsPath+"/"+q.ID+verb, body); got.code != http.StatusOK {
			t.Fatalf("POST %s as %s = %d %s", verb, role, got.code, got.raw)
		}
	}
	// A body where none is expected is refused.
	if got := w.call(operator(w.tenant), "POST", item+"/convert", `{"draft_id":"x"}`); got.code != http.StatusBadRequest {
		t.Fatalf("convert with a body = %d", got.code)
	}
	if got := w.call(operator(w.tenant), "POST", "/v1/policy/advisor/run", `{"window_days":1}`); got.code != http.StatusBadRequest {
		t.Fatalf("run with a body = %d", got.code)
	}
}

// snapshot is a digest of every row of every table but the advisor's two.
func snapshot(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	rows, err := db.Query(`SELECT quote_ident(schemaname) || '.' || quote_ident(tablename) FROM pg_tables
		WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if err = rows.Close(); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, table := range tables {
		var n int
		var digest string
		if err = db.QueryRow(`SELECT count(*), coalesce(md5(string_agg(md5(t::text), '' ORDER BY md5(t::text))), '') FROM `+table+` t`).Scan(&n, &digest); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		out[table] = fmt.Sprintf("%d:%s", n, digest)
	}
	return out
}

// TestARunWritesOnlyTheAdvisorsOwnTables: the advisor proposes; it changes no policy, draft,
// delegation, approval request, decision, audit row or event. A periodic run and "run now"
// that raise all three rules leave every row of every other table exactly as it was, but for
// the one audit row of the run now.
func TestARunWritesOnlyTheAdvisorsOwnTables(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	agent := w.agent("support-agent")
	w.alwaysApproved(agent, 5)
	w.clustered(agent, "crm.export", "policy", "policy_unmatched", 5)
	w.clustered(agent, "repo.write_file", "risk", "risk_exceeded", 5)
	w.grant(grant{grantee: agent, capabilities: []string{"kb.search", "repo.write_file"}, created: w.ago(30 * day)})
	w.approvalRequest(agent, newID(t), "kb.search", "denied", w.ago(time.Hour))
	// A draft and a published version exist: a run leaves them alone too.
	w.publish(`{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}]}`)
	if created := serve(w.studio, as(t, op), "POST", "/v1/policy/drafts", `{"source":"current"}`); created.code != http.StatusCreated {
		t.Fatalf("create draft = %d %s", created.code, created.raw)
	}

	const proposals, runs = "public.policy_advisor_proposals", "public.policy_advisor_runs"
	check := func(step string, before, after map[string]string, audited bool) {
		t.Helper()
		if len(before) < 40 || before[proposals] == "" || before["public.policy_decisions"] == "" || before["public.audit_events"] == "" {
			t.Fatalf("the snapshot does not cover the schema: %d tables", len(before))
		}
		for table, was := range before {
			if audited && table == "public.audit_events" {
				continue
			}
			if table == proposals || table == runs {
				if after[table] == was {
					t.Fatalf("%s: %s did not change", step, table)
				}
				continue
			}
			if after[table] != was {
				t.Fatalf("%s changed %s: %s -> %s", step, table, was, after[table])
			}
		}
		if len(after) != len(before) {
			t.Fatalf("%s changed the set of tables", step)
		}
	}
	before := snapshot(t, w.fx.admin)
	if !w.tick() {
		t.Fatal("not run")
	}
	afterTick := snapshot(t, w.fx.admin)
	check("a periodic run", before, afterTick, false)
	if n := len(w.proposals(StatusOpen)); n != 5 {
		t.Fatalf("the run raised %d proposals, want all three rules (5)", n)
	}
	// The reads above wrote nothing either (a proposal is not audit evidence; reading it is not audited).
	w.advance(time.Hour)
	w.approved(agent, "billing.lookup", w.ago(time.Minute))
	beforeRunNow := snapshot(t, w.fx.admin)
	audits := w.count(`SELECT count(*) FROM audit_events`)
	if result := w.run(op); result.Unchanged != 5 {
		t.Fatalf("run now %+v", result)
	}
	check("run now", beforeRunNow, snapshot(t, w.fx.admin), true)
	if n := w.count(`SELECT count(*) FROM audit_events`); n != audits+1 || len(w.audits(ActionRun)) != 1 {
		t.Fatalf("run now wrote %d audit rows, want its one %s row", n-audits, ActionRun)
	}
}

// TestRunsOfOneTenantDoNotOverlap: while a run of a tenant holds its lock, the periodic run of
// that tenant is skipped, another tenant still runs, and "run now" waits and then runs.
func TestRunsOfOneTenantDoNotOverlap(t *testing.T) {
	w := newWorld(t)
	other := w.sibling()
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	other.clustered(other.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)

	// A run in progress: the tenant's advisory lock, held by an open transaction.
	holder, err := w.fx.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err = holder.Exec("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", w.tenant+":policy-advisor:run"); err != nil {
		t.Fatal(err)
	}
	if w.tick() {
		t.Fatal("a second run of the tenant overlapped the first")
	}
	if n := w.count(`SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = $1`, w.tenant); n != 0 {
		t.Fatalf("the skipped run wrote %d proposals", n)
	}
	if !other.tick() || len(other.proposals(StatusOpen)) != 1 {
		t.Fatal("another tenant did not run while the first was busy")
	}
	ctx := as(t, operator(w.tenant))
	done := make(chan response, 1)
	go func() { done <- serve(w.handler, ctx, "POST", "/v1/policy/advisor/run", "") }()
	select {
	case got := <-done:
		t.Fatalf("run now did not wait for the run in progress: %d %s", got.code, got.raw)
	case <-time.After(400 * time.Millisecond):
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got.code != http.StatusOK || got.body["created"] != float64(1) {
			t.Fatalf("run now after the wait = %d %s", got.code, got.raw)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("run now never ran")
	}
}

// TestTheProposalsTableGuardsItself: a decided proposal is final, what a proposal is about is
// immutable, one fingerprint is one row per tenant, and rows are retained, for the owner too.
func TestTheProposalsTableGuardsItself(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	w.alwaysApproved(w.agent("billing-agent"), 5)
	w.run(op)
	open, decided := w.ofRule(RuleAlwaysApproved)[0], w.ofRule(RuleClusteredDenials)[0]
	w.must(op, http.StatusOK, "POST", proposalsPath+"/"+decided.ID+"/dismiss", `{"reason":"no"}`)
	for name, stmt := range map[string]string{
		"reopen a dismissed proposal":        `UPDATE policy_advisor_proposals SET status = 'open', dismissed_by = NULL, dismissed_at = NULL, dismiss_reason = NULL WHERE id = '` + decided.ID + `'`,
		"edit a dismissed proposal":          `UPDATE policy_advisor_proposals SET summary = 'x' WHERE id = '` + decided.ID + `'`,
		"change what a proposal is about":    `UPDATE policy_advisor_proposals SET capability = 'kb.search' WHERE id = '` + open.ID + `'`,
		"change a proposal's fingerprint":    `UPDATE policy_advisor_proposals SET fingerprint = repeat('a', 64) WHERE id = '` + open.ID + `'`,
		"delete a proposal":                  `DELETE FROM policy_advisor_proposals WHERE id = '` + open.ID + `'`,
		"dismiss without a reason":           `UPDATE policy_advisor_proposals SET status = 'dismissed', dismissed_by = '` + operator1 + `', dismissed_at = now() WHERE id = '` + open.ID + `'`,
		"convert a proposal without a draft": `UPDATE policy_advisor_proposals SET status = 'converted', converted_by = '` + operator1 + `', converted_at = now() WHERE id = '` + open.ID + `'`,
		"a second row with one fingerprint": `INSERT INTO policy_advisor_proposals (id, tenant_id, fingerprint, status, rule, title, summary, capability, agent_id, action_kind,
			max_per_day, evidence_from, evidence_to, calls, allowed, denied, held, approved, sample_decision_ids, decisions_query, created_at, updated_at)
			SELECT '` + newID(t) + `', tenant_id, fingerprint, 'open', rule, title, summary, capability, agent_id, action_kind, max_per_day, evidence_from, evidence_to,
			calls, allowed, denied, held, approved, sample_decision_ids, decisions_query, created_at, updated_at FROM policy_advisor_proposals WHERE id = '` + open.ID + `'`,
		"a pre-approval without a cap": `UPDATE policy_advisor_proposals SET max_per_day = NULL WHERE id = '` + open.ID + `'`,
	} {
		if _, err := w.fx.admin.Exec(stmt); err == nil {
			t.Fatalf("the owner could %s", name)
		}
	}
	// A delegation kind can never be recorded as converted.
	w.grant(grant{grantee: *open.AgentID, capabilities: []string{"kb.search"}, created: w.ago(30 * day)})
	w.run(op)
	narrow := w.ofRule(RuleUnusedPermission)[0]
	if _, err := w.fx.admin.Exec(`UPDATE policy_advisor_proposals SET status = 'converted', converted_by = $1, converted_at = now(), draft_id = $2 WHERE id = $3`,
		operator1, newID(t), narrow.ID); err == nil {
		t.Fatal("a delegation proposal was recorded as converted")
	}
}

// TestTheDraftStoreChecksItsOwnCaller: the draft store does not take the advisor's word for who
// is converting. It checks the pack, the capability and the principal type from the actor the
// bridge bound for the studio, refuses a key it cannot use, and writes nothing when it refuses.
func TestTheDraftStoreChecksItsOwnCaller(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	w.run(op)
	p := w.ofRule(RuleClusteredDenials)[0]
	same := func(_ string, overlay json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"capabilities":[],"deny_capabilities":["crm.export"]}`), nil
	}
	amend := func(drafts Drafts, ctx context.Context, key string) error {
		tx, err := w.fx.app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if _, err = drafts.AmendDraftTx(ctx, tx, key, OverlayTemplate, same); err != nil {
			return err
		}
		return tx.Commit()
	}
	tenantOnly, err := tenancy.WithTenant(context.Background(), w.tenant)
	if err != nil {
		t.Fatal(err)
	}
	studioAs := func(role string, kind platformv1.PrincipalTypeV1) context.Context {
		return policystudio.WithActor(tenantOnly, policystudio.Actor{PrincipalID: operator1, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID,
			Environment: "local", PrincipalType: kind})
	}
	person := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
	for name, tc := range map[string]struct {
		drafts Drafts
		ctx    context.Context
		key    string
		want   error
	}{
		"the pack is off":          {policystudio.NewService(w.fx.app, policystudio.WithPack(off)), studioAs("operator", person), "policy-advisor:convert:x", policystudio.ErrNotFound},
		"no caller bound":          {w.drafts, tenantOnly, "policy-advisor:convert:x", policystudio.ErrUnauthenticated},
		"a caller who only reads":  {w.drafts, studioAs("auditor", person), "policy-advisor:convert:x", policystudio.ErrForbidden},
		"an agent":                 {w.drafts, studioAs("operator", platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT), "policy-advisor:convert:x", policystudio.ErrForbidden},
		"a key with a space":       {w.drafts, studioAs("operator", person), "not a key", policystudio.ErrInvalid},
		"a key that names a token": {w.drafts, studioAs("operator", person), "policy-advisor:token", policystudio.ErrInvalid},
		"no key":                   {w.drafts, studioAs("operator", person), "", policystudio.ErrInvalid},
	} {
		if err := amend(tc.drafts, tc.ctx, tc.key); !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	if n := w.count(`SELECT (SELECT count(*) FROM policy_drafts WHERE tenant_id = $1) + (SELECT count(*) FROM outbox_events WHERE tenant_id = $1)`, w.tenant); n != 0 {
		t.Fatalf("a refused amendment wrote %d rows", n)
	}
	// Through the advisor: a caller the bridge bound for the advisor but not for the studio
	// converts nothing, and the proposal stays open.
	advisorOnly := WithActor(tenantOnly, Actor{PrincipalID: operator1, Role: "operator", RequestID: requestID, TraceID: traceID, PrincipalType: person})
	if got := serve(w.handler, advisorOnly, "POST", proposalsPath+"/"+p.ID+"/convert", ""); got.code != http.StatusUnauthorized {
		t.Fatalf("convert without the studio's actor = %d %s", got.code, got.raw)
	}
	if still := w.ofRule(RuleClusteredDenials)[0]; still.Status != StatusOpen {
		t.Fatalf("proposal %+v", still)
	}
	// With the studio's actor bound, the same amendment is accepted.
	if err = amend(w.drafts, studioAs("operator", person), "policy-advisor:convert:x"); err != nil {
		t.Fatalf("an accepted amendment: %v", err)
	}
	if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1 AND overlay = '{"capabilities":[],"deny_capabilities":["crm.export"]}'::jsonb`, w.tenant); n != 1 {
		t.Fatalf("drafts after an accepted amendment = %d", n)
	}
}

// ---- the draft store under conversions --------------------------------------------------------

// convertAtOnce sends one conversion per id at the same moment and returns the answers in the
// order of the ids.
func (w *world) convertAtOnce(ids []string) []response {
	w.t.Helper()
	ctxs := make([]context.Context, len(ids))
	for i := range ids {
		ctxs[i] = as(w.t, operator(w.tenant))
	}
	out := make([]response, len(ids))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out[i] = serve(w.handler, ctxs[i], "POST", proposalsPath+"/"+id+"/convert", "")
		}()
	}
	close(start)
	wg.Wait()
	return out
}

// TestConversionsAtOnceShareOneDraft: six proposals converted at the same moment in a tenant
// with no draft start one draft, not six, and every change is in it.
func TestConversionsAtOnceShareOneDraft(t *testing.T) {
	w := newWorld(t)
	agent := w.agent("support-agent")
	var want []string
	for i := 1; i <= 6; i++ {
		capability := fmt.Sprintf("crm.export-%d", i)
		w.clustered(agent, capability, "policy", "policy_unmatched", 5)
		want = append(want, capability)
	}
	w.run(operator(w.tenant))
	var ids []string
	for _, p := range w.ofRule(RuleClusteredDenials) {
		ids = append(ids, p.ID)
	}
	if len(ids) != 6 {
		t.Fatalf("%d proposals, want 6", len(ids))
	}
	draftID := ""
	for i, got := range w.convertAtOnce(ids) {
		if got.code != http.StatusOK {
			t.Fatalf("conversion %d = %d %s", i, got.code, got.raw)
		}
		if id := got.body["draft_id"].(string); draftID == "" {
			draftID = id
		} else if id != draftID {
			t.Fatalf("conversion %d went to draft %s, the first to %s", i, id, draftID)
		}
	}
	if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, w.tenant); n != 1 {
		t.Fatalf("%d drafts, want 1", n)
	}
	draft := w.draft(draftID)
	var denied []string
	for _, entry := range draft["overlay"].(map[string]any)["deny_agent_capabilities"].([]any) {
		e := entry.(map[string]any)
		if e["agent_id"] != agent {
			t.Fatalf("entry %v", e)
		}
		denied = append(denied, e["capability"].(string))
	}
	slices.Sort(denied)
	if !slices.Equal(denied, want) || draft["revision"] != float64(6) || draft["state"] != policystudio.StateDraft {
		t.Fatalf("draft at revision %v denies %v, want %v at revision 6", draft["revision"], denied, want)
	}
	if created, updated, converted := len(w.audits(policystudio.ActionDraftCreate)), len(w.audits(policystudio.ActionDraftUpdate)), len(w.audits(ActionConvert)); created != 1 ||
		updated != 5 || converted != 6 || len(w.proposals(StatusConverted)) != 6 {
		t.Fatalf("audits: %d draft create, %d draft update, %d convert", created, updated, converted)
	}
}

// TestTheSameConversionAtOnceIsDoneOnce: four identical conversions at the same moment are one
// conversion. One answers 200, the others 409 not_open, and the draft is written once.
func TestTheSameConversionAtOnceIsDoneOnce(t *testing.T) {
	w := newWorld(t)
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	w.run(operator(w.tenant))
	p := w.ofRule(RuleClusteredDenials)[0]
	done, refused := 0, 0
	for i, got := range w.convertAtOnce([]string{p.ID, p.ID, p.ID, p.ID}) {
		switch {
		case got.code == http.StatusOK:
			done++
		case got.code == http.StatusConflict && got.details() == "["+ReasonNotOpen+"]":
			refused++
		default:
			t.Fatalf("conversion %d = %d %s", i, got.code, got.raw)
		}
	}
	if done != 1 || refused != 3 {
		t.Fatalf("%d converted, %d refused; want 1 and 3", done, refused)
	}
	if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1 AND revision = 1`, w.tenant); n != 1 {
		t.Fatalf("%d drafts at revision 1, want the one draft written once", n)
	}
	if created, updated, converted := len(w.audits(policystudio.ActionDraftCreate)), len(w.audits(policystudio.ActionDraftUpdate)), len(w.audits(ActionConvert)); created != 1 ||
		updated != 0 || converted != 1 {
		t.Fatalf("audits: %d draft create, %d draft update, %d convert", created, updated, converted)
	}
	if n := w.count(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1`, w.tenant); n != 1 {
		t.Fatalf("%d events, want the draft store's one", n)
	}
}

// TestConvertLeavesAnotherTenantsDraftAlone: the draft a conversion adds to is the caller's
// tenant's. Another tenant's draft in state 'draft', changed more recently, is not chosen and
// not touched: the conversion starts a draft of its own tenant.
func TestConvertLeavesAnotherTenantsDraftAlone(t *testing.T) {
	w := newWorld(t)
	other := w.sibling()
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	w.run(operator(w.tenant))
	p := w.ofRule(RuleClusteredDenials)[0]

	w.advance(time.Minute)
	theirs := serve(w.studio, as(t, operator(other.tenant)), "POST", "/v1/policy/drafts", `{"source":"template","template_id":"tool-access"}`)
	if theirs.code != http.StatusCreated {
		t.Fatalf("the other tenant's draft = %d %s", theirs.code, theirs.raw)
	}
	theirID := theirs.body["id"].(string)
	if put := serve(w.studio, as(t, operator(other.tenant)), "PUT", "/v1/policy/drafts/"+theirID,
		`{"revision":1,"overlay":{"capabilities":[{"capability":"kb.search","principal_types":["agent"],"max_risk":"low"}]},"test_cases":[]}`); put.code != http.StatusOK {
		t.Fatalf("edit the other tenant's draft = %d %s", put.code, put.raw)
	}
	rows := func() string {
		t.Helper()
		var out sql.NullString
		if err := w.fx.admin.QueryRow(`SELECT string_agg(to_jsonb(d)::text, ' ' ORDER BY d.id) FROM policy_drafts d WHERE tenant_id = $1`, other.tenant).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out.String
	}
	before := rows()

	got := w.must(operator(w.tenant), http.StatusOK, "POST", proposalsPath+"/"+p.ID+"/convert", "")
	mine := got.body["draft_id"].(string)
	if mine == theirID || w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1 AND id = $2`, w.tenant, mine) != 1 {
		t.Fatalf("the conversion went to draft %s (the other tenant's is %s)", mine, theirID)
	}
	if after := rows(); after != before || !strings.Contains(before, theirID) {
		t.Fatalf("the other tenant's drafts changed:\n got %s\nwant %s", after, before)
	}
	if n := w.count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action LIKE 'agp.policy.advisor.%'`, other.tenant); n != 0 {
		t.Fatalf("the conversion wrote %d audit rows for the other tenant", n)
	}
}

// TestConvertAtTheDraftCap: when a conversion has to start a draft and the tenant already holds
// the most drafts that are not published, it answers 412 too_many_drafts and decides nothing.
func TestConvertAtTheDraftCap(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	w.run(op)
	p := w.ofRule(RuleClusteredDenials)[0]
	// Fifty proposed drafts and none being edited, each taken through the studio: its draft, its
	// test run and its own change request.
	for i := 0; i < policystudio.MaxOpenDrafts; i++ {
		w.proposed(fmt.Sprintf(`{"capabilities":[{"capability":"kb.search-%d","principal_types":["agent"],"max_risk":"low"}]}`, i))
	}
	drafts := func() int {
		return w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1 AND state = 'proposed'`, w.tenant)
	}
	if n := drafts(); n != policystudio.MaxOpenDrafts {
		t.Fatalf("%d proposed drafts, want %d", n, policystudio.MaxOpenDrafts)
	}
	got := w.call(op, "POST", proposalsPath+"/"+p.ID+"/convert", "")
	if got.code != http.StatusPreconditionFailed || got.body["code"] != "ERROR_CODE_V1_FAILED_PRECONDITION" || got.details() != "["+policystudio.ReasonTooManyDrafts+"]" {
		t.Fatalf("convert at the cap = %d %s", got.code, got.raw)
	}
	if still := decodeProposal(t, w.must(op, http.StatusOK, "GET", proposalsPath+"/"+p.ID, "").raw); still.Status != StatusOpen || still.DraftID != nil {
		t.Fatalf("a refused conversion decided the proposal: %+v", still)
	}
	if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, w.tenant); n != policystudio.MaxOpenDrafts || drafts() != policystudio.MaxOpenDrafts ||
		len(w.audits(ActionConvert)) != 0 || len(w.audits(policystudio.ActionDraftCreate)) != policystudio.MaxOpenDrafts {
		t.Fatalf("a refused conversion wrote something: %d drafts", n)
	}
}

// TestRunNowIsThrottledAndAudited: a "run now" less than MinRunInterval after the
// tenant's last run is 429 run_throttled and runs nothing; one at the interval runs. Every run
// now writes one audit row with the person as actor and only counts; a periodic run writes none.
func TestRunNowIsThrottledAndAudited(t *testing.T) {
	w := newWorld(t, WithRunInterval(MinRunInterval))
	op := operator(w.tenant)
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	if got := w.run(op); got.Created != 1 {
		t.Fatalf("first run %+v", got)
	}
	w.advance(MinRunInterval - time.Second)
	got := w.call(op, "POST", "/v1/policy/advisor/run", "")
	if got.code != http.StatusTooManyRequests || got.details() != "["+ReasonRunThrottled+"]" || got.body["code"] != "ERROR_CODE_V1_RESOURCE_EXHAUSTED" {
		t.Fatalf("run now within the interval = %d %s", got.code, got.raw)
	}
	if rows := w.audits(ActionRun); len(rows) != 1 {
		t.Fatalf("a throttled run was audited: %v", rows)
	}
	w.advance(time.Second)
	if again := w.run(op); again.Unchanged != 1 {
		t.Fatalf("run at the interval %+v", again)
	}
	rows := w.audits(ActionRun)
	if len(rows) != 2 || rows[0]["_actor"] != principalDigest(w.tenant, operator1) || rows[0]["_resource"] != "policy_advisor_run" ||
		rows[0]["_outcome"] != "success" || rows[0]["created"] != "1" || rows[1]["unchanged"] != "1" || rows[1]["open"] != "1" ||
		rows[0]["window_days"] != strconv.Itoa(DefaultWindowDays) || len(rows[0]) != 7 {
		t.Fatalf("run audits %v", rows)
	}
	// The periodic runner is not throttled by run now and writes no audit row; it moves the
	// tenant's last run, so a run now right after it waits its turn.
	w.advance(MinRunInterval)
	if !w.tick() {
		t.Fatal("the periodic run did not run")
	}
	if rows := w.audits(ActionRun); len(rows) != 2 {
		t.Fatalf("a periodic run was audited: %v", rows)
	}
	if got := w.call(op, "POST", "/v1/policy/advisor/run", ""); got.code != http.StatusTooManyRequests {
		t.Fatalf("run now right after a periodic run = %d %s", got.code, got.raw)
	}
}

// TestConvertRechecksAnAlwaysApprovedProposal: an always_approved proposal is checked
// again when it is converted: after a person denied (or let expire) an approval of its agent
// and capability, or the gateway denied that pair for another reason than the hold, it is 412
// proposal_stale, stays open and writes nothing; a proposal whose evidence still holds converts.
func TestConvertRechecksAnAlwaysApprovedProposal(t *testing.T) {
	for name, stale := range map[string]func(w *world, agent string){
		"a person denied an approval": func(w *world, agent string) {
			w.approvalRequest(agent, newID(w.t), "billing.lookup", "denied", w.clock())
		},
		"an approval expired": func(w *world, agent string) {
			w.approvalRequest(agent, newID(w.t), "billing.lookup", "expired", w.clock())
		},
		"a denial of the agent's run": func(w *world, agent string) {
			w.approvalRequest(operator1, w.agentRun(agent), "billing.lookup", "denied", w.clock())
		},
		"the gateway denied the pair": func(w *world, agent string) {
			w.denied(agent, "billing.lookup", "policy", "policy_unmatched", w.clock())
		},
		"nothing changed (it converts)": nil,
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			op := operator(w.tenant)
			agent := w.agent("support-agent")
			w.alwaysApproved(agent, 5)
			w.run(op)
			p := w.only()
			if p.Rule != RuleAlwaysApproved {
				t.Fatalf("proposal %+v", p)
			}
			w.advance(time.Minute)
			// Not stale: another agent's denial, another capability's, and a hold.
			other := w.agent("billing-agent")
			w.approvalRequest(other, newID(w.t), "billing.lookup", "denied", w.clock())
			w.approvalRequest(agent, newID(w.t), "kb.search", "denied", w.clock())
			w.held(agent, "billing.lookup", w.clock())
			if stale == nil {
				w.must(op, http.StatusOK, "POST", proposalsPath+"/"+p.ID+"/convert", "")
				return
			}
			stale(w, agent)
			got := w.call(op, "POST", proposalsPath+"/"+p.ID+"/convert", "")
			if got.code != http.StatusPreconditionFailed || got.details() != "["+ReasonStale+"]" {
				t.Fatalf("convert of a stale proposal = %d %s", got.code, got.raw)
			}
			if again := w.only(); again.Status != StatusOpen || again.ID != p.ID {
				t.Fatalf("the stale proposal %+v", again)
			}
			if n := w.count(`SELECT count(*) FROM policy_drafts WHERE tenant_id = $1`, w.tenant); n != 0 || len(w.audits(ActionConvert)) != 0 {
				t.Fatalf("a refused conversion wrote %d drafts", n)
			}
		})
	}
}

// TestConvertedEditNamesTheAdvisor: the draft store's audit row of a conversion's edit
// names the advisor as its origin and carries the key digest the advisor's convert row carries.
func TestConvertedEditNamesTheAdvisor(t *testing.T) {
	w := newWorld(t)
	op := operator(w.tenant)
	w.clustered(w.agent("support-agent"), "crm.export", "policy", "policy_unmatched", 5)
	w.clustered(w.agent("billing-agent"), "crm.export", "policy", "policy_unmatched", 5)
	w.run(op)
	open := w.proposals(StatusOpen)
	if len(open) != 2 {
		t.Fatalf("proposals %+v", open)
	}
	for _, p := range open {
		w.advance(time.Minute)
		w.must(op, http.StatusOK, "POST", proposalsPath+"/"+p.ID+"/convert", "")
	}
	converts := w.audits(ActionConvert)
	created, updated := w.audits(policystudio.ActionDraftCreate), w.audits(policystudio.ActionDraftUpdate)
	if len(converts) != 2 || len(created) != 1 || len(updated) != 1 {
		t.Fatalf("audits: convert %v, draft create %v, draft update %v", converts, created, updated)
	}
	for i, edit := range []map[string]string{created[0], updated[0]} {
		if edit["origin"] != "policy-advisor" || edit["origin_key_sha256"] == "" || edit["origin_key_sha256"] != converts[i]["origin_key_sha256"] {
			t.Fatalf("edit %d %v, convert %v", i, edit, converts[i])
		}
	}
	if converts[0]["origin_key_sha256"] == converts[1]["origin_key_sha256"] {
		t.Fatal("two conversions carry one key digest")
	}
}
