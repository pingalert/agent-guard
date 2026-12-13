//go:build integration

// mount: policyadvisor.NewHandler is mounted in the governance plane behind the full
// human chain, pinned to agp.policy, with its actor and the Policy Studio's bridged from one
// session, against PostgreSQL and Valkey (Testcontainers). Decisions are written the way the
// Tool Gateway writes them; a person runs the advisor, dismisses one proposal and adds another
// to the tenant's policy draft, which the studio's own routes then show. The composed periodic
// runner lists tenants through kill.tenant_ids() and never runs a tenant without the pack.

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policyadvisor"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// advisorDenials records n live policy denials of one capability for one agent in a tenant,
// each as the gateway does: the agp.tool.invoke audit row and its decision row in one
// tenant-bound transaction.
func advisorDenials(t *testing.T, app *sql.DB, tenant, agent, capability string, n int) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	const bundle = "demo-authz-v1@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	for i := 0; i < n; i++ {
		requestID, err := types.NewUUIDv7()
		if err != nil {
			t.Fatal(err)
		}
		tx, err := app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		written, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{OccurredAt: time.Now().UTC().Add(-time.Duration(i+1) * time.Minute),
			Actor: "principal:" + strings.Repeat("ab", 32), Action: "agp.tool.invoke", Resource: "agp.tool", Outcome: decisionlog.OutcomeDenied, RequestID: requestID,
			TraceID: "0123456789abcdef0123456789abcdef", PolicyBundle: bundle, Payload: json.RawMessage(`{"reason":"policy_unmatched"}`)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decisionlog.InsertTx(ctx, tx, decisionlog.Entry{AuditEventID: written.ID, OccurredAt: written.OccurredAt, Outcome: decisionlog.OutcomeDenied,
			Stage: "policy", Reason: "policy_unmatched", Reasons: []string{"unmatched"}, Capability: capability, ToolVersion: 1, Environment: "local",
			PrincipalType: decisionlog.PrincipalAgent, AgentID: agent, PolicyBundle: bundle, RequestID: requestID, TraceID: written.TraceID}); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompositionPolicyAdvisorMount(t *testing.T) {
	fx := newCompFx(t, false)
	const (
		proposals = "/v1/policy/advisor/proposals"
		status    = "/v1/policy/advisor/status"
		run       = "/v1/policy/advisor/run"
		agentOfA  = "01999999-0000-7000-8000-0000000ad0a1"
		agentOfB  = "01999999-0000-7000-8000-0000000ad0b1"
	)
	if _, err := fx.admin.Exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,'support_copilot','hosted','hosted','enforce','required',$3,true,now(),now(),'d16c-agent')`, agentOfA, tenantA, principalA); err != nil {
		t.Fatal(err)
	}
	advisorDenials(t, fx.app, tenantA, agentOfA, "crm.export", 5)
	advisorDenials(t, fx.app, tenantA, agentOfA, "repo.write_file", 6)
	advisorDenials(t, fx.app, tenantB, agentOfB, "crm.export", 7)
	decode := func(t *testing.T, got itResp, want int, into any) {
		t.Helper()
		if got.code != want {
			t.Fatalf("= %d %s, want %d", got.code, got.body, want)
		}
		if err := json.Unmarshal([]byte(got.body), into); err != nil {
			t.Fatalf("%v in %s", err, got.body)
		}
	}

	t.Run("unauthenticated 401, outside the capabilities 403, no CSRF 403, pack off 404", func(t *testing.T) {
		absent := fx.call(t, http.MethodGet, "/v1/definitely-absent", "", sessB, "", "")
		for _, route := range [][3]string{{http.MethodGet, proposals, ""}, {http.MethodGet, status, ""}, {http.MethodPost, run, ""},
			{http.MethodPost, proposals + "/" + agentOfA + "/dismiss", `{"reason":"no"}`}, {http.MethodPost, proposals + "/" + agentOfA + "/convert", ""}} {
			if got := fx.call(t, route[0], route[1], route[2], "", "", ""); got.code != http.StatusUnauthorized {
				t.Fatalf("%s %s without a session = %d %s", route[0], route[1], got.code, got.body)
			}
			if got := fx.call(t, route[0], route[1], route[2], sessReviewer, csrfR, "advisor-reviewer"); got.code != http.StatusForbidden {
				t.Fatalf("%s %s as a reviewer = %d %s", route[0], route[1], got.code, got.body)
			}
			// Tenant B is not entitled to agp.policy: the absent route's 404, with or without the CSRF token.
			for _, csrf := range []string{"", csrfB} {
				if got := fx.call(t, route[0], route[1], route[2], sessB, csrf, "advisor-packoff"); got.code != http.StatusNotFound || stripID(got.body) != stripID(absent.body) {
					t.Fatalf("%s %s with the pack off = %d %q, absent %q", route[0], route[1], got.code, got.body, absent.body)
				}
			}
		}
		if got := fx.call(t, http.MethodPost, run, "", sessionA, "", "advisor-nocsrf"); got.code != http.StatusForbidden {
			t.Fatalf("run without the CSRF token = %d %s", got.code, got.body)
		}
		if n := fx.countRows(t, `SELECT count(*) FROM policy_advisor_proposals`); n != 0 {
			t.Fatalf("refused calls wrote %d proposals", n)
		}
	})

	var page policyadvisor.Page
	t.Run("run now, list, status", func(t *testing.T) {
		var before policyadvisor.Status
		decode(t, fx.call(t, http.MethodGet, status, "", sessionA, "", ""), http.StatusOK, &before)
		if before.Enabled || before.WindowDays != policyadvisor.DefaultWindowDays || before.LastRunAt != nil || before.Open != 0 {
			t.Fatalf("status before any run %+v", before)
		}
		// "Run now" works with the periodic switch off, and needs no Idempotency-Key.
		var result policyadvisor.RunResult
		decode(t, fx.call(t, http.MethodPost, run, "", sessionA, csrfA, ""), http.StatusOK, &result)
		if result.Created != 2 || result.Unchanged != 0 || result.Open != 2 {
			t.Fatalf("run %+v", result)
		}
		decode(t, fx.call(t, http.MethodGet, proposals+"?rule=clustered_denials", "", sessionA, "", ""), http.StatusOK, &page)
		if len(page.Items) != 2 || page.NextCursor != nil {
			t.Fatalf("list %+v", page)
		}
		for _, p := range page.Items {
			if p.AgentID == nil || *p.AgentID != agentOfA || p.AgentName == nil || *p.AgentName != "support_copilot" || p.Action.Kind != policyadvisor.ActionOverlayDeny ||
				!p.Action.Convertible || p.Reason == nil || *p.Reason != "policy_unmatched" {
				t.Fatalf("proposal %+v", p)
			}
		}
		var after policyadvisor.Status
		decode(t, fx.call(t, http.MethodGet, status, "", sessionA, "", ""), http.StatusOK, &after)
		if after.LastRunAt == nil || !after.LastRunAt.Equal(result.RanAt) || after.Open != 2 {
			t.Fatalf("status after the run %+v", after)
		}
	})

	t.Run("dismiss and convert as the session's person", func(t *testing.T) {
		if len(page.Items) != 2 {
			t.Skip("no proposals")
		}
		byCapability := map[string]string{}
		for _, p := range page.Items {
			byCapability[p.Capability] = p.ID
		}
		var dismissed policyadvisor.Proposal
		decode(t, fx.call(t, http.MethodPost, proposals+"/"+byCapability["repo.write_file"]+"/dismiss", `{"reason":"The repository is read-only for agents on purpose."}`,
			sessionA, csrfA, "advisor-dismiss"), http.StatusOK, &dismissed)
		if dismissed.Status != policyadvisor.StatusDismissed || dismissed.DismissedBy == nil || *dismissed.DismissedBy != principalA {
			t.Fatalf("dismissed %+v", dismissed)
		}
		var converted policyadvisor.Converted
		decode(t, fx.call(t, http.MethodPost, proposals+"/"+byCapability["crm.export"]+"/convert", "", sessionA, csrfA, "advisor-convert"), http.StatusOK, &converted)
		if converted.Proposal.Status != policyadvisor.StatusConverted || converted.Proposal.ConvertedBy == nil || *converted.Proposal.ConvertedBy != principalA ||
			converted.DraftID == "" || converted.Proposal.DraftID == nil || *converted.Proposal.DraftID != converted.DraftID {
			t.Fatalf("converted %+v", converted)
		}
		// The studio's own route shows the draft: the session's person wrote it, nothing is proposed.
		var draft struct {
			State     string          `json:"state"`
			CreatedBy string          `json:"created_by"`
			Overlay   json.RawMessage `json:"overlay"`
		}
		decode(t, fx.call(t, http.MethodGet, "/v1/policy/drafts/"+converted.DraftID, "", sessionA, "", ""), http.StatusOK, &draft)
		if draft.State != "draft" || draft.CreatedBy != principalA ||
			string(draft.Overlay) != `{"capabilities":[],"deny_agent_capabilities":[{"agent_id":"`+agentOfA+`","capability":"crm.export"}]}` {
			t.Fatalf("draft %+v %s", draft, draft.Overlay)
		}
		// Decided once.
		for _, again := range [][2]string{{byCapability["crm.export"] + "/convert", ""}, {byCapability["repo.write_file"] + "/dismiss", `{"reason":"again"}`}} {
			got := fx.call(t, http.MethodPost, proposals+"/"+again[0], again[1], sessionA, csrfA, "advisor-again")
			if got.code != http.StatusConflict || !strings.Contains(got.body, `"details":["not_open"]`) {
				t.Fatalf("POST %s again = %d %s", again[0], got.code, got.body)
			}
		}
		for action, want := range map[string]int{policyadvisor.ActionDismiss: 1, policyadvisor.ActionConvert: 1, "agp.policy.draft.create": 1} {
			if n := fx.countRows(t, `SELECT count(*) FROM audit_events WHERE tenant_id = '`+tenantA+`' AND action = '`+action+`' AND outcome = 'success'`); n != want {
				t.Fatalf("%s audit rows = %d, want %d", action, n, want)
			}
		}
		if n := fx.countRows(t, `SELECT count(*) FROM policy_versions`) + fx.countRows(t, `SELECT count(*) FROM sod_change_requests`); n != 0 {
			t.Fatalf("converting published or proposed something (%d rows)", n)
		}
	})

	t.Run("the periodic runner runs entitled tenants only", func(t *testing.T) {
		seedKillTenants(t, fx.admin, tenantA, tenantB) // the runner lists tenants through kill.tenant_ids()
		n, err := newPolicyAdvisorRunner(fx.d)
		if err != nil {
			t.Fatal(err)
		}
		var before policyadvisor.Status
		decode(t, fx.call(t, http.MethodGet, status, "", sessionA, "", ""), http.StatusOK, &before)
		time.Sleep(5 * time.Millisecond)
		n.tick(context.Background())
		var after policyadvisor.Status
		decode(t, fx.call(t, http.MethodGet, status, "", sessionA, "", ""), http.StatusOK, &after)
		// A ran again; its dismissed and converted proposals were not raised again.
		if after.LastRunAt == nil || !after.LastRunAt.After(*before.LastRunAt) || after.Open != 0 {
			t.Fatalf("status after the pass %+v (before %+v)", after, before)
		}
		// B has seven denials and no pack: the pass wrote nothing of B.
		if rows := fx.countRows(t, `SELECT count(*) FROM policy_advisor_proposals WHERE tenant_id = '`+tenantB+`'`) +
			fx.countRows(t, `SELECT count(*) FROM policy_advisor_runs WHERE tenant_id = '`+tenantB+`'`); rows != 0 {
			t.Fatalf("the runner ran a tenant without the pack (%d rows)", rows)
		}
		// Entitled, B is run on the next pass, and its proposal is its own.
		enablePacks(t, fx.admin, tenantB, policyadvisor.Pack)
		n.tick(context.Background())
		var pageB policyadvisor.Page
		decode(t, fx.call(t, http.MethodGet, proposals, "", sessB, "", ""), http.StatusOK, &pageB)
		if len(pageB.Items) != 1 || pageB.Items[0].AgentID == nil || *pageB.Items[0].AgentID != agentOfB || pageB.Items[0].AgentName != nil ||
			pageB.Items[0].Evidence.Counts.Denied != 7 {
			t.Fatalf("B's proposals %+v", pageB.Items)
		}
		// A does not see B's proposal, by list or by id.
		var pageA policyadvisor.Page
		decode(t, fx.call(t, http.MethodGet, proposals, "", sessionA, "", ""), http.StatusOK, &pageA)
		if len(pageA.Items) != 0 {
			t.Fatalf("A's open proposals %+v", pageA.Items)
		}
		if got := fx.call(t, http.MethodGet, proposals+"/"+pageB.Items[0].ID, "", sessionA, "", ""); got.code != http.StatusNotFound {
			t.Fatalf("A reads B's proposal = %d %s", got.code, got.body)
		}
	})
}
