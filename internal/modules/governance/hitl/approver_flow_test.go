package hitl

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
)

// A sponsor never counts as an approver of their own agent's call: the co-approval, the decision, the view and the
// Tool Gateway's lookup over a scripted database (approver_driver_test.go), with the sponsor stored under the id of
// their directory entry and signing in under another id. Two tenants throughout. The same flow on PostgreSQL is
// TestSponsorNeverCountsOnPostgres.

const (
	apTenantB  = "01999999-0000-7000-8000-0000000000b2"
	apAgent    = "01999999-0000-7000-8000-0000000a0001"
	apRun      = "01999999-0000-7000-8000-0000000a0002"
	apAgentB   = "01999999-0000-7000-8000-0000000b0001"
	apRunB     = "01999999-0000-7000-8000-0000000b0002"
	apHeld     = "01999999-0000-7000-8000-0000000a0003"
	apSponsor  = "01999999-0000-7000-8000-0000000a0010" // the sponsor's directory entry
	apFirst    = "01999999-0000-7000-8000-0000000a0011" // another person's directory entry
	apSecond   = "01999999-0000-7000-8000-0000000a0012" // a third person's directory entry
	apSpaced   = "01999999-0000-7000-8000-0000000a0013" // a second entry of the sponsor's login name
	apStranger = "01999999-0000-7000-8000-0000000a0014" // the stranger's entry, once tenant A lists them
	apGroup    = "01999999-0000-7000-8000-0000000a0015" // a group of tenant A
	apForeign  = "01999999-0000-7000-8000-0000000b0011" // a person of tenant B's directory
	apTool     = "payments.refund.execute"
	apDescribe = "the sponsor signs in under another id"
)

// signIn is one sign-in: the id it acts under, and the subject and the login name its session carries.
type signIn struct{ id, subject, name string }

var (
	inSponsor = signIn{"01999999-0000-7000-8000-0000000c0010", "sub-sponsor", "sam@example.test"}
	inFirst   = signIn{"01999999-0000-7000-8000-0000000c0011", "sub-first", "fay@example.test"}
	inSecond  = signIn{"01999999-0000-7000-8000-0000000c0012", "sub-second", "sol@example.test"}
	// inStranger is signed in and in no directory entry of tenant A; tenant B's directory lists them.
	inStranger = signIn{"01999999-0000-7000-8000-0000000c0013", "sub-stranger", "sy@example.test"}
)

// heldCall is one pending call of tenant A's agent, sponsored by apSponsor, with a directory of three people in
// tenant A and one in tenant B. Tool version 1 is high-consequence, version 2 is not, and version 3 has a flag in
// tenant B only.
func heldCall() *approverDB {
	db := &approverDB{}
	now := time.Now().UTC().Truncate(time.Microsecond)
	r := viewRequest()
	r.ID, r.AgentRunID, r.RequesterPrincipalID, r.Capability = apHeld, apRun, apAgent, apTool
	r.CreatedAt, r.ExpiresAt = now.Add(-time.Minute), now.Add(time.Hour)
	db.held = []heldRow{{r: r}}
	db.agents = []agentRow{{unitTenant, apAgent, apSponsor, apRun}, {apTenantB, apAgentB, apForeign, apRunB}}
	db.people = []personRow{
		{unitTenant, apSponsor, "user", inSponsor.subject, inSponsor.name},
		{unitTenant, apFirst, "user", inFirst.subject, inFirst.name},
		{unitTenant, apSecond, "user", inSecond.subject, inSecond.name},
		{unitTenant, apGroup, "group", inStranger.subject, ""}, // a group is nobody
		{apTenantB, apForeign, "user", inStranger.subject, inStranger.name},
	}
	db.flags = []flagRow{{unitTenant, 1, true}, {unitTenant, 2, false}, {apTenantB, 1, false}, {apTenantB, 3, false}}
	return db
}

type flow struct {
	t    *testing.T
	db   *approverDB
	h    http.Handler
	logs *bytes.Buffer
	keys int
}

func newFlow(t *testing.T, db *approverDB) *flow {
	t.Helper()
	f := &flow{t: t, db: db, logs: &bytes.Buffer{}}
	conn := db.open()
	flag := sod.NewConsequenceSource(conn)
	f.h = NewHandler(NewService(conn, WithPack(func(context.Context) bool { return true }), WithObjects(&nopObjects{}),
		WithWorkflows(&nopWorkflows{}), WithLogger(slog.New(slog.NewTextHandler(f.logs, nil))),
		WithConsequence(flag.Read)))
	t.Cleanup(func() {
		if len(db.unknown) > 0 {
			t.Errorf("the scripted driver has no answer for: %s", db.unknown[0])
		}
	})
	return f
}

type answer struct {
	status  int
	view    ApprovalRequest
	message string
	details []string
}

func (f *flow) call(who signIn, method, path string) answer {
	f.t.Helper()
	f.keys++
	ctx := unitCtx(f.t, unitTenant, who.id, "admin", "approver-flow-"+strings.Repeat("k", f.keys))
	actor, _ := actorFrom(ctx)
	actor.Subject, actor.UserName = who.subject, who.name
	rec := unitServe(f.t, f.h, WithActor(ctx, actor), method, path, "")
	out := answer{status: rec.Code}
	if rec.Code == http.StatusOK {
		out.view = decodeView(f.t, rec.Body.Bytes())
		return out
	}
	var body struct {
		Message string   `json:"message"`
		Details []string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		f.t.Fatalf("%v: %s", err, rec.Body.String())
	}
	out.message, out.details = body.Message, body.Details
	return out
}

func decodeView(t *testing.T, raw []byte) ApprovalRequest {
	t.Helper()
	var v ApprovalRequest
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (f *flow) coApprove(who signIn) answer {
	f.t.Helper()
	return f.call(who, http.MethodPost, "/v1/approvals/"+apHeld+"/co-approve")
}

func (f *flow) approve(who signIn) answer {
	f.t.Helper()
	return f.call(who, http.MethodPost, "/v1/approvals/"+apHeld+"/approve")
}

func (f *flow) needed() int {
	f.t.Helper()
	got := f.call(inSecond, http.MethodGet, "/v1/approvals/"+apHeld)
	if got.status != http.StatusOK {
		f.t.Fatalf("get = %d %s", got.status, got.message)
	}
	return got.view.CoApprovalsNeeded
}

// gateway is the Tool Gateway's lookup for the held call, once its token is issued, with its real time limit.
func (f *flow) gateway() string {
	f.t.Helper()
	f.db.mu.Lock()
	f.db.held[0].issued = true
	r := f.db.held[0].r
	f.db.mu.Unlock()
	digest := CallDigest(r.TenantID, r.AgentRunID, r.Capability, r.ToolVersion, r.ArgsSHA256)
	lookup := NewMakerCheckerLookup(f.db.open())
	lookup.logger = slog.New(slog.NewTextHandler(f.logs, nil))
	return lookup.Decision(context.Background(), r.TenantID, digest, r.AgentRunID, r.Capability, r.ToolVersion, r.ArgsSHA256, time.Now())
}

func wantRefused(t *testing.T, where string, got answer, reason string) {
	t.Helper()
	if got.status != http.StatusForbidden || !slices.Equal(got.details, []string{"reason=" + reason}) {
		t.Fatalf("%s = %d %v, want 403 [reason=%s]", where, got.status, got.details, reason)
	}
}

func wantOK(t *testing.T, where string, got answer) {
	t.Helper()
	if got.status != http.StatusOK {
		t.Fatalf("%s = %d %s %v, want 200", where, got.status, got.message, got.details)
	}
}

// wantUntouched: the call is still pending and nothing was written.
func (f *flow) wantUntouched(where string) {
	f.t.Helper()
	db := f.db
	if db.held[0].r.State != StatePending || len(db.co) != 0 || len(db.approvers) != 0 || len(db.events) != 0 || len(db.audits) != 0 {
		f.t.Fatalf("%s: state %s, %d co-approvals, %d approver records, %d events, %d audit rows, want pending and none", where,
			db.held[0].r.State, len(db.co), len(db.approvers), len(db.events), len(db.audits))
	}
}

// TestSponsorCannotCoApprove: the sponsor's sign-in id is not the id the agent names, and their co-approval is refused.
func TestSponsorCannotCoApprove(t *testing.T) {
	f := newFlow(t, heldCall())
	got := f.coApprove(inSponsor)
	wantRefused(t, "co-approve by the sponsor", got, "approver_is_sponsor")
	if !strings.Contains(got.message, "you sponsor this agent") {
		t.Fatalf("message = %q", got.message)
	}
	f.wantUntouched("after the sponsor's co-approve")
	if logs := f.logs.String(); !strings.Contains(logs, "hitl.approver_refused") || !strings.Contains(logs, "reason=approver_is_sponsor") ||
		!strings.Contains(logs, "request_id="+unitRequestID) || strings.Contains(logs, inSponsor.id) || strings.Contains(logs, apSponsor) || strings.Contains(logs, inSponsor.name) {
		t.Fatalf("log = %q, want the refusal with its reason and request id, and no person", logs)
	}
}

// TestSponsorCannotDecideHighConsequence: the decision is refused and the call stays pending, so that another person
// can still decide it.
func TestSponsorCannotDecideHighConsequence(t *testing.T) {
	f := newFlow(t, heldCall())
	wantRefused(t, "approve by the sponsor", f.approve(inSponsor), "approver_is_sponsor")
	f.wantUntouched("after the sponsor's approve")
	wantOK(t, "co-approve by another person", f.coApprove(inFirst))
	wantRefused(t, "approve by the sponsor after a co-approval", f.approve(inSponsor), "approver_is_sponsor")
	wantOK(t, "approve by a third person", f.approve(inSecond))
	if got := f.gateway(); got != MakerCheckerApproved {
		t.Fatalf("gateway after two other people = %q, want approved", got)
	}
	// Only an approval counts the sponsor out: they may still stop their own agent's call.
	denied := newFlow(t, heldCall())
	wantOK(t, "deny by the sponsor", denied.call(inSponsor, http.MethodPost, "/v1/approvals/"+apHeld+"/deny"))
	if state := denied.db.held[0].r.State; state != StateDenied || len(denied.db.approvers) != 0 {
		t.Fatalf("after the sponsor's deny: state %s with %d approver records, want denied and none", state, len(denied.db.approvers))
	}
}

// TestSponsorDecidesAnOrdinaryCall: one approver decides an ordinary call, and that may still be the sponsor.
func TestSponsorDecidesAnOrdinaryCall(t *testing.T) {
	db := heldCall()
	db.held[0].r.ToolVersion = 2
	f := newFlow(t, db)
	wantOK(t, "approve of an ordinary call by the sponsor", f.approve(inSponsor))
	if db.held[0].r.State != StateApproved {
		t.Fatalf("state = %s", db.held[0].r.State)
	}
	// The record is kept all the same: if the tool becomes high-consequence before the call resumes, it is judged by it.
	if len(db.approvers) != 1 || !slices.Equal(db.approvers[0].entries, []string{apSponsor}) {
		t.Fatalf("approver records = %+v, want the sponsor's directory entry", db.approvers)
	}
}

// TestTwoOtherPeopleApprove: two people who are not the sponsor approve the call; the view and the gateway agree, and
// each approval records the approver's directory entry and how it was found.
func TestTwoOtherPeopleApprove(t *testing.T) {
	f := newFlow(t, heldCall())
	if got := f.needed(); got != 1 {
		t.Fatalf("co_approvals_needed at first = %d, want 1", got)
	}
	co := f.coApprove(inFirst)
	wantOK(t, "co-approve", co)
	if co.view.CoApprovalsNeeded != 0 || f.needed() != 0 {
		t.Fatalf("co_approvals_needed after one = %d, want 0", co.view.CoApprovalsNeeded)
	}
	decided := f.approve(inSecond)
	wantOK(t, "approve", decided)
	if decided.view.CoApprovalsNeeded != 0 {
		t.Fatalf("co_approvals_needed after the decision = %d, want 0", decided.view.CoApprovalsNeeded)
	}
	want := []approverRow{{unitTenant, apHeld, inFirst.id, stepCoApproval, []string{apFirst}, "external_id"},
		{unitTenant, apHeld, inSecond.id, stepApproval, []string{apSecond}, "external_id"}}
	if len(f.db.approvers) != 2 {
		t.Fatalf("approver records = %+v, want %+v", f.db.approvers, want)
	}
	for i, w := range want {
		if g := f.db.approvers[i]; g.tenant != w.tenant || g.approval != w.approval || g.approver != w.approver || g.step != w.step || !slices.Equal(g.entries, w.entries) || g.matched != w.matched {
			t.Fatalf("approver record %d = %+v, want %+v", i, g, w)
		}
	}
	if got := f.gateway(); got != MakerCheckerApproved {
		t.Fatalf("gateway = %q, want approved", got)
	}
}

// TestApproverUnknownToTheDirectory: when the sponsor is a person of the directory and the approver is not found in
// it, nobody can tell them apart: refused with its own reason and what to do. Another tenant's directory does not help.
func TestApproverUnknownToTheDirectory(t *testing.T) {
	f := newFlow(t, heldCall())
	got := f.coApprove(inStranger)
	wantRefused(t, "co-approve by a person the directory does not list", got, "approver_unknown")
	if !strings.Contains(got.message, "add you to the directory") || !strings.Contains(got.message, "sign out and in again") {
		t.Fatalf("message = %q, want what to do", got.message)
	}
	wantRefused(t, "approve by a person the directory does not list", f.approve(inStranger), "approver_unknown")
	f.wantUntouched("after the unknown person's two tries")
}

// TestNobodyLockedOut: installs without a directory, and sign-ins whose subject is not the directory's external id,
// still approve with two people.
func TestNobodyLockedOut(t *testing.T) {
	saml := func(who signIn, nameID string) signIn { return signIn{who.id, nameID, ""} }
	cases := []struct {
		name          string
		change        func(*approverDB)
		first, second signIn
		matched       string
	}{
		{"no directory", func(db *approverDB) {
			db.people, db.agents[0].sponsor = nil, inSponsor.id
		}, inFirst, inSecond, "none"},
		{"no directory in this tenant, a sponsor id nobody has", func(db *approverDB) {
			db.people = []personRow{{apTenantB, apSponsor, "user", "sub-b", "b@example.test"}}
		}, inFirst, inSecond, "none"},
		{"SAML, the name id is the external id", nil, saml(inFirst, inFirst.subject), saml(inSecond, inSecond.subject), "external_id"},
		{"SAML, the name id is the user name", nil, saml(inFirst, strings.ToUpper(inFirst.name)), saml(inSecond, inSecond.name), "user_name"},
		{"the provider's subject is not the external id", nil, signIn{inFirst.id, "pairwise-1", inFirst.name}, signIn{inSecond.id, "pairwise-2", inSecond.name}, "user_name"},
		{"the sign-in acts under the directory id", nil, signIn{apFirst, "", ""}, signIn{apSecond, "", ""}, "external_id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := heldCall()
			if c.change != nil {
				c.change(db)
			}
			f := newFlow(t, db)
			wantOK(t, "co-approve", f.coApprove(c.first))
			if got := f.needed(); got != 0 {
				t.Fatalf("co_approvals_needed after the co-approval = %d, want 0", got)
			}
			wantOK(t, "approve", f.approve(c.second))
			if got := f.gateway(); got != MakerCheckerApproved {
				t.Fatalf("gateway = %q, want approved", got)
			}
			if len(db.approvers) != 2 || db.approvers[0].matched != c.matched || db.approvers[1].matched != c.matched {
				t.Fatalf("approver records = %+v, want two matched by %q", db.approvers, c.matched)
			}
		})
	}
}

// TestSponsorKnownUnderEveryId: however the sponsor signs in and however the agent names them, they are refused.
func TestSponsorKnownUnderEveryId(t *testing.T) {
	cases := []struct {
		name    string
		sponsor string
		who     signIn
	}{
		{apDescribe, apSponsor, inSponsor},
		{"the agent names the id they sign in with", inSponsor.id, inSponsor},
		{"SAML, the name id is the user name", apSponsor, signIn{inSponsor.id, "SAM@example.test", ""}},
		{"only the login name matches", apSponsor, signIn{inSponsor.id, "pairwise-9", inSponsor.name}},
		{"the sign-in acts under the directory id", apSponsor, signIn{apSponsor, "", ""}},
		{"a second entry matches by login name", apSponsor, signIn{inSponsor.id, inFirst.subject, inSponsor.name}},
		{"the entry's user name ends in a space", apSpaced, signIn{inSponsor.id, "pairwise-9", inSponsor.name}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := heldCall()
			db.agents[0].sponsor = c.sponsor
			// A second entry with the sponsor's login name, stored as the provider sent it.
			db.people = append(db.people, personRow{unitTenant, apSpaced, "user", "sub-spaced", inSponsor.name + " "})
			f := newFlow(t, db)
			wantRefused(t, "co-approve", f.coApprove(c.who), "approver_is_sponsor")
			wantRefused(t, "approve", f.approve(c.who), "approver_is_sponsor")
			f.wantUntouched("after both")
		})
	}
}

// TestRecordedSponsorNeverCounts: approvals that are already in the database. The sponsor's co-approval or decision,
// under their sign-in id, counts neither in the view nor at the gateway.
func TestRecordedSponsorNeverCounts(t *testing.T) {
	record := func(who signIn, entry string) approverRow {
		return approverRow{unitTenant, apHeld, who.id, stepCoApproval, []string{entry}, "external_id"}
	}
	cases := []struct {
		name        string
		co, decider signIn
		records     []approverRow
		pending     int
		approved    int
		gateway     string
	}{
		{"the sponsor co-approved", inSponsor, inFirst, []approverRow{record(inSponsor, apSponsor), record(inFirst, apFirst)}, 1, 1, MakerCheckerAbsent},
		{"the sponsor decided", inFirst, inSponsor, []approverRow{record(inFirst, apFirst), record(inSponsor, apSponsor)}, 0, 1, MakerCheckerAbsent},
		{"two others", inFirst, inSecond, []approverRow{record(inFirst, apFirst), record(inSecond, apSecond)}, 0, 0, MakerCheckerApproved},
		{"one person under two sign-in ids", inFirst, inSecond, []approverRow{record(inFirst, apFirst), record(inSecond, apFirst)}, 0, 1, MakerCheckerAbsent},
		{"no record: approved before the upgrade", inFirst, inSecond, nil, 1, 2, MakerCheckerAbsent},
		{"no record of the co-approver", inFirst, inSecond, []approverRow{record(inSecond, apSecond)}, 1, 1, MakerCheckerAbsent},
		{"another tenant's records", inFirst, inSecond, []approverRow{
			{apTenantB, apHeld, inFirst.id, stepCoApproval, []string{apFirst}, "external_id"}, {apTenantB, apHeld, inSecond.id, stepApproval, []string{apSecond}, "external_id"}}, 1, 2, MakerCheckerAbsent},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := heldCall()
			r := &db.held[0].r
			db.co = []coRow{{unitTenant, apHeld, c.co.id, CallDigest(r.TenantID, r.AgentRunID, r.Capability, r.ToolVersion, r.ArgsSHA256)}}
			db.approvers = c.records
			f := newFlow(t, db)
			if got := f.needed(); got != c.pending {
				t.Errorf("co_approvals_needed while pending = %d, want %d", got, c.pending)
			}
			at := r.CreatedAt.Add(time.Second)
			r.State, r.DeciderPrincipalID, r.DecidedAt = StateApproved, &c.decider.id, &at
			if got := f.needed(); got != c.approved {
				t.Errorf("co_approvals_needed once approved = %d, want %d", got, c.approved)
			}
			if got := f.gateway(); got != c.gateway {
				t.Errorf("gateway = %q, want %q", got, c.gateway)
			}
		})
	}
}

// TestApprovalsBeforeTheUpgrade: approvals without a record count as before when the sponsor is not a person of the
// directory; and a pending call co-approved before the upgrade is finished by two people after it.
func TestApprovalsBeforeTheUpgrade(t *testing.T) {
	t.Run("the sponsor is not in the directory", func(t *testing.T) {
		db := heldCall()
		db.agents[0].sponsor = inSponsor.id
		r := &db.held[0].r
		at := r.CreatedAt.Add(time.Second)
		db.co = []coRow{{unitTenant, apHeld, inFirst.id, CallDigest(r.TenantID, r.AgentRunID, r.Capability, r.ToolVersion, r.ArgsSHA256)}}
		r.State, r.DeciderPrincipalID, r.DecidedAt = StateApproved, &inSecond.id, &at
		if got := newFlow(t, db).gateway(); got != MakerCheckerApproved {
			t.Fatalf("gateway = %q, want approved as before", got)
		}
	})
	t.Run("the pending call is finished by another person", func(t *testing.T) {
		db := heldCall()
		r := db.held[0].r
		db.co = []coRow{{unitTenant, apHeld, inFirst.id, CallDigest(r.TenantID, r.AgentRunID, r.Capability, r.ToolVersion, r.ArgsSHA256)}}
		f := newFlow(t, db)
		if got := f.needed(); got != 1 {
			t.Fatalf("co_approvals_needed after the upgrade = %d, want 1", got)
		}
		wantOK(t, "co-approve by another person", f.coApprove(inSecond))
		// The earlier co-approver decides: that approval is recorded, and it is they and the new co-approver who count.
		wantOK(t, "approve by the earlier co-approver", f.approve(inFirst))
		if got := f.gateway(); got != MakerCheckerApproved {
			t.Fatalf("gateway = %q, want approved", got)
		}
	})
}

// TestCountedAsWhatWasRecorded: the directory or the agent changes between the co-approval, the decision and the call.
// Whoever is answered 200 is counted, and whoever would not be counted is refused while the call stays pending.
func TestCountedAsWhatWasRecorded(t *testing.T) {
	sponsorIs := func(db *approverDB, id string) {
		db.mu.Lock()
		defer db.mu.Unlock()
		db.agents[0].sponsor = id
	}
	t.Run("the co-approver becomes the sponsor before the decision", func(t *testing.T) {
		f := newFlow(t, heldCall())
		wantOK(t, "co-approve", f.coApprove(inFirst))
		sponsorIs(f.db, apFirst)
		wantRefused(t, "approve by the new sponsor", f.approve(inFirst), "approver_is_sponsor")
		if got := f.needed(); got != 1 {
			t.Fatalf("co_approvals_needed = %d, want 1: the new sponsor's co-approval no longer counts", got)
		}
		wantOK(t, "co-approve by another person", f.coApprove(inSecond))
		wantOK(t, "approve by the earlier sponsor", f.approve(inSponsor))
		if got := f.gateway(); got != MakerCheckerApproved {
			t.Fatalf("gateway = %q, want approved", got)
		}
	})
	t.Run("the decider becomes the sponsor before the call", func(t *testing.T) {
		f := newFlow(t, heldCall())
		wantOK(t, "co-approve", f.coApprove(inFirst))
		wantOK(t, "approve", f.approve(inSecond))
		sponsorIs(f.db, apSecond)
		if got := f.gateway(); got != MakerCheckerAbsent || f.needed() != 1 {
			t.Fatalf("gateway = %q needed %d, want absent and 1", got, f.needed())
		}
		if logs := f.logs.String(); !strings.Contains(logs, "hitl.two_approver_absent") || !strings.Contains(logs, "reason=not_enough_approvers") || strings.Contains(logs, apSecond) ||
			strings.Contains(logs, apRun) || strings.Contains(logs, apHeld) {
			t.Fatalf("log = %q, want the fixed reason and no id", logs)
		}
	})
	t.Run("an approver is added to the directory after co-approving", func(t *testing.T) {
		db := heldCall()
		sponsorIs(db, inSponsor.id) // a sponsor nobody lists: the stranger may co-approve
		f := newFlow(t, db)
		wantOK(t, "co-approve by a person nobody lists", f.coApprove(inStranger))
		sponsorIs(db, apSponsor)
		if got := f.needed(); got != 1 {
			t.Fatalf("co_approvals_needed once the sponsor is listed = %d, want 1", got)
		}
		wantRefused(t, "approve while not listed", f.approve(inStranger), "approver_unknown")
		db.people = append(db.people, personRow{unitTenant, apStranger, "user", inStranger.subject, inStranger.name})
		wantOK(t, "co-approve by another person", f.coApprove(inFirst))
		wantOK(t, "approve once listed", f.approve(inStranger))
		if got := f.gateway(); got != MakerCheckerApproved {
			t.Fatalf("gateway = %q, want approved: the person was answered 200", got)
		}
	})
	t.Run("the co-approval was recorded under the sponsor's second entry", func(t *testing.T) {
		db := heldCall()
		// Two entries match this sign-in: one by the subject, one by the login name.
		db.people = append(db.people, personRow{unitTenant, apSpaced, "user", "sub-old", inFirst.name})
		f := newFlow(t, db)
		wantOK(t, "co-approve", f.coApprove(inFirst))
		if len(db.approvers) != 1 || !slices.Equal(db.approvers[0].entries, []string{apFirst, apSpaced}) {
			t.Fatalf("approver records = %+v, want one with both entries", db.approvers)
		}
		sponsorIs(db, apSpaced)
		db.people = db.people[:len(db.people)-1]
		// Today's directory no longer says so, but the record does, and the record is what is counted.
		wantRefused(t, "approve by the person recorded as the sponsor", f.approve(inFirst), "approver_is_sponsor")
		if got := f.needed(); got != 1 {
			t.Fatalf("co_approvals_needed = %d, want 1", got)
		}
	})
	t.Run("the sponsor's entry is inactive and matches beside an active one", func(t *testing.T) {
		db := heldCall()
		// The person has a new entry, found by the subject; the one the agent names was deactivated and still has
		// their login name.
		db.people = append(db.people, personRow{unitTenant, apSpaced, "user", "sub-renewed", "renewed@example.test"})
		db.inactive = []string{apSponsor}
		f := newFlow(t, db)
		renewed := signIn{inSponsor.id, "sub-renewed", inSponsor.name}
		wantRefused(t, "co-approve by the sponsor of an inactive entry", f.coApprove(renewed), "approver_is_sponsor")
		wantRefused(t, "approve by the sponsor of an inactive entry", f.approve(renewed), "approver_is_sponsor")
		f.wantUntouched("after both")
	})
}

// TestTooManyEntries: a login name that more than 16 entries share tells nobody apart, so it counts as no match.
func TestTooManyEntries(t *testing.T) {
	db := heldCall()
	shared := signIn{inFirst.id, "sub-shared", "desk@example.test"}
	for i := 0; i < maxDirectoryEntries; i++ {
		db.people = append(db.people, personRow{unitTenant, fmt.Sprintf("01999999-0000-7000-8000-0000000d%04d", i), "user", fmt.Sprintf("sub-desk-%d", i), shared.name})
	}
	f := newFlow(t, db)
	wantOK(t, "co-approve with 16 entries", f.coApprove(shared))
	if len(db.approvers) != 1 || len(db.approvers[0].entries) != maxDirectoryEntries {
		t.Fatalf("approver records = %+v, want one with %d entries", db.approvers, maxDirectoryEntries)
	}
	db.people = append(db.people, personRow{unitTenant, apStranger, "user", "sub-desk-more", shared.name})
	wantRefused(t, "co-approve with 17 entries", f.coApprove(signIn{inStranger.id, shared.subject, shared.name}), "approver_unknown")
}

// TestConsequenceFlagOfADecision: the flag matters only to an approver who would not be counted. A version without a
// flag counts as high-consequence, as at the Tool Gateway; a flag that cannot be read decides nothing.
func TestConsequenceFlagOfADecision(t *testing.T) {
	version := func(v int) *approverDB {
		db := heldCall()
		db.held[0].r.ToolVersion = v
		return db
	}
	t.Run("no flag for the version", func(t *testing.T) {
		f := newFlow(t, version(3)) // tenant B has one, tenant A has none
		wantRefused(t, "approve by the sponsor", f.approve(inSponsor), "approver_is_sponsor")
		wantRefused(t, "approve by an unlisted person", f.approve(inStranger), "approver_unknown")
		f.wantUntouched("after both")
		wantOK(t, "approve by another person", f.approve(inFirst))
	})
	for name, set := range map[string]func(*approverDB){
		"the read fails":     func(db *approverDB) { db.fail = "FROM tool_high_consequence" },
		"the read times out": func(db *approverDB) { db.stall = "FROM tool_high_consequence" },
	} {
		t.Run(name, func(t *testing.T) {
			db := version(2) // an ordinary call, if only it could be read
			set(db)
			f := newFlow(t, db)
			if got := f.approve(inSponsor); got.status != http.StatusServiceUnavailable {
				t.Fatalf("approve by the sponsor = %d %s, want 503", got.status, got.message)
			}
			f.wantUntouched("after the sponsor's approve")
			if logs := f.logs.String(); !strings.Contains(logs, "hitl.approver_read_failed") || !strings.Contains(logs, "step=consequence") {
				t.Fatalf("log = %q, want step=consequence", logs)
			}
			wantOK(t, "approve by a person who counts", f.approve(inFirst))
		})
	}
}

// TestNoOwnerFound: an agent always has a sponsor, so a call without one is a row that could not be seen. Nobody
// approves it, the view counts nobody and the gateway refuses it. Another tenant's agent under the same ids is none.
func TestNoOwnerFound(t *testing.T) {
	db := heldCall()
	f := newFlow(t, db)
	wantOK(t, "co-approve", f.coApprove(inFirst))
	agent := db.agents[0]
	db.agents = []agentRow{{apTenantB, apAgent, inSponsor.id, apRun}}
	for name, got := range map[string]answer{"co-approve": f.coApprove(inSecond), "approve": f.approve(inSecond)} {
		if got.status != http.StatusServiceUnavailable {
			t.Fatalf("%s without an owner = %d %s, want 503", name, got.status, got.message)
		}
	}
	if logs := f.logs.String(); !strings.Contains(logs, "step=owners") {
		t.Fatalf("log without an owner = %q, want step=owners", logs)
	}
	if got := f.needed(); got != 1 {
		t.Fatalf("co_approvals_needed without an owner = %d, want 1", got)
	}
	db.agents = []agentRow{agent}
	wantOK(t, "approve", f.approve(inSecond))
	db.agents = []agentRow{{apTenantB, apAgent, inSponsor.id, apRun}}
	if got := f.gateway(); got != MakerCheckerAbsent || !strings.Contains(f.logs.String(), "reason=no_owner") {
		t.Fatalf("gateway without an owner = %q, log %q, want absent and reason=no_owner", got, f.logs.String())
	}
	// Not even an ordinary call is approved then: the consequence flag is not asked.
	ordinary := heldCall()
	ordinary.held[0].r.ToolVersion, ordinary.agents = 2, nil
	if got := newFlow(t, ordinary).approve(inFirst); got.status != http.StatusServiceUnavailable {
		t.Fatalf("approve of an ordinary call without an owner = %d %s, want 503", got.status, got.message)
	}
}

// TestSettledCallIsNotARefusal: a call that is decided or past its deadline answers 412 to everyone, the sponsor
// included, and is not logged as a refused approver.
func TestSettledCallIsNotARefusal(t *testing.T) {
	for name, change := range map[string]func(*ApprovalRequest){
		"past its deadline": func(r *ApprovalRequest) { r.ExpiresAt = time.Now().Add(-time.Second) },
		"denied": func(r *ApprovalRequest) {
			at := time.Now()
			r.State, r.DeciderPrincipalID, r.DecidedAt = StateDenied, &inFirst.id, &at
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := heldCall()
			change(&db.held[0].r)
			f := newFlow(t, db)
			for what, got := range map[string]answer{"co-approve": f.coApprove(inSponsor), "approve": f.approve(inSponsor)} {
				if got.status != http.StatusPreconditionFailed {
					t.Fatalf("%s = %d %v, want 412", what, got.status, got.details)
				}
			}
			if logs := f.logs.String(); strings.Contains(logs, "hitl.approver_refused") {
				t.Fatalf("log = %q, want no refused approver", logs)
			}
		})
	}
}

// TestSlowGatewayLookup: at the real time limit a lookup that cannot finish is absent, in time, and says why.
func TestSlowGatewayLookup(t *testing.T) {
	f := newFlow(t, heldCall())
	wantOK(t, "co-approve", f.coApprove(inFirst))
	wantOK(t, "approve", f.approve(inSecond))
	f.db.stall = "JOIN hitl_approval_approvers a"
	started := time.Now()
	got := f.gateway()
	took := time.Since(started)
	if got != MakerCheckerAbsent || took < MakerCheckerLookupTimeout || took > 5*time.Second {
		t.Fatalf("a stalled lookup = %q after %s, want absent at %s", got, took, MakerCheckerLookupTimeout)
	}
	if logs := f.logs.String(); !strings.Contains(logs, "reason=timeout") || !strings.Contains(logs, "step=approvers") {
		t.Fatalf("log = %q, want reason=timeout step=approvers", logs)
	}
	f.db.stall = ""
	if got := f.gateway(); got != MakerCheckerApproved {
		t.Fatalf("the same lookup without the stall = %q, want approved", got)
	}
}

// TestApproverReadFailures: when who the approver is, or who approved, cannot be read, nothing is approved, and the
// log names the step.
func TestApproverReadFailures(t *testing.T) {
	db := heldCall()
	f := newFlow(t, db)
	for _, c := range []struct{ fail, step string }{
		{"FROM principals p WHERE", "directory"},
		{"a.sponsor_principal_id", "owners"},
		{"JOIN hitl_approval_approvers a", "approvers"},
		{"INSERT INTO hitl_approval_approvers", "record"},
	} {
		db.fail = c.fail
		for name, try := range map[string]func(signIn) answer{"co-approve": f.coApprove, "approve": f.approve} {
			f.logs.Reset()
			if got := try(inFirst); got.status != http.StatusServiceUnavailable {
				t.Fatalf("%s while step %s fails = %d, want 503", name, c.step, got.status)
			}
			if logs := f.logs.String(); !strings.Contains(logs, "hitl.approver_read_failed") || !strings.Contains(logs, "step="+c.step) ||
				!strings.Contains(logs, "request_id="+unitRequestID) || strings.Contains(logs, inFirst.id) || strings.Contains(logs, inFirst.name) {
				t.Fatalf("%s log = %q, want step=%s and the request id, and no person", name, logs, c.step)
			}
		}
	}
	f.wantUntouched("after the failures")
	db.fail = ""
	wantOK(t, "co-approve", f.coApprove(inFirst))
	wantOK(t, "approve", f.approve(inSecond))
	db.fail = "JOIN hitl_approval_approvers a"
	if got := f.call(inSecond, http.MethodGet, "/v1/approvals/"+apHeld); got.status != http.StatusServiceUnavailable {
		t.Fatalf("get while the records cannot be read = %d, want 503", got.status)
	}
	f.logs.Reset()
	if got := f.gateway(); got != MakerCheckerAbsent || !strings.Contains(f.logs.String(), "reason=read_failed") || !strings.Contains(f.logs.String(), "step=approvers") {
		t.Fatalf("gateway while the records cannot be read = %q, log %q, want absent with reason=read_failed step=approvers", got, f.logs.String())
	}
}
