//go:build integration

package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/modules/governance/riskcontext"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// (N3) through tool-gw: the process booted exactly as main boots it, with
// AGP_RISK_CONTEXT=enabled, scores every invoke from the approved two-person governance
// values read at invoke time from Postgres, and from the worst case on a miss or when the
// source fails. (test-only companion of the boundary file gates.go: governance tests may
// not import internal/exec, so the through-tool-gw test lives in the composition root.)

const (
	n3Bob   = "01999999-0000-7000-8000-000000000c31"
	n3Carol = "01999999-0000-7000-8000-000000000c32"
)

// requireRiskContextMigration asserts the embedded runner applied governance 0013_risk_context
// (registered after 0012); there is no direct-apply path any more.
func requireRiskContextMigration(t *testing.T, admin *sql.DB) {
	t.Helper()
	versions, err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		if v.Module == "governance" && v.Version >= 13 {
			return
		}
	}
	t.Fatal("governance below 13: 0013_risk_context was not applied by the runner")
}

// n3Approve runs one proposal through the real maker-checker service: Alice proposes, Bob
// approves.
func n3Approve(t *testing.T, db *sql.DB, key string, in riskcontext.ProposalInput) {
	t.Helper()
	svc := riskcontext.NewService(db, riskcontext.WithPack(func(context.Context) bool { return true }))
	ctx := func(principal, idem string) context.Context {
		bound, err := tenancy.WithTenant(context.Background(), c2Tenant)
		if err != nil {
			t.Fatal(err)
		}
		return riskcontext.WithActor(bound, riskcontext.Actor{PrincipalID: principal, Role: "operator", RequestID: itActionID,
			TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: idem, Environment: "local",
			PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER})
	}
	p, err := svc.Propose(ctx(c2Alice, key), in)
	if err != nil {
		t.Fatalf("propose %s: %v", key, err)
	}
	_, err = svc.Approve(ctx(c2Alice, ""), p.ID)
	var refused *riskcontext.ReasonError
	if code, _ := riskcontext.StatusOf(err); code != http.StatusForbidden || !errors.As(err, &refused) || refused.Reason != riskcontext.ReasonSelfApproval {
		t.Fatalf("self-approval = %v (status %d), want 403 %s", err, code, riskcontext.ReasonSelfApproval)
	}
	if _, err = svc.Approve(ctx(n3Bob, ""), p.ID); err != nil {
		t.Fatalf("approve %s: %v", key, err)
	}
}

func readScore(blast, trust int) int {
	return risk.Score(risk.RiskInput{ToolName: "dataset.read", BaseRisk: 1, Labels: []string{"dataset", "internal", "read"}, Environment: "local",
		BlastRadius: blast, Reversible: true, TrustScore: trust, ChainDepth: 2}).Score
}

// TestInvokeBandUsesContext: approved values move dataset.read from the approve band (worst
// case, 412 hitl_required) through step_up (412 step_up_required) to allow (executes once);
// a source that times out, and the rollback switch, return it to the worst case.
func TestInvokeBandUsesContext(t *testing.T) {
	fx := startToolGWPostgres(t)
	requireRiskContextMigration(t, fx.admin)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	seedC2Grant(t, fx.app, c2Tenant, c2Alice, agent, "", 1, []string{"dataset.read", "dataset.purge"})

	// The score bands the test relies on (risk_map.rego: allow < 40, step_up < 70, approve < 90).
	if s := readScore(5, 0); s < 70 || s >= 90 {
		t.Fatalf("worst-case dataset.read score %d is not in the approve band", s)
	}
	if s := readScore(3, 50); s < 40 || s >= 70 {
		t.Fatalf("trust 50 / blast 3 score %d is not in the step_up band", s)
	}
	if s := readScore(1, 100); s >= 40 {
		t.Fatalf("trust 100 / blast 1 score %d is not in the allow band", s)
	}

	enabled := func(t *testing.T) { t.Setenv("AGP_RISK_CONTEXT", "enabled") }
	h := bootC2(t, fx, enabled, nil)
	if _, ok := installedRiskContext(t, fx.app).(trustedRiskContext); !ok {
		t.Fatalf("AGP_RISK_CONTEXT=enabled installed %T, want trustedRiskContext", installedRiskContext(t, fx.app))
	}
	n := 0
	invoke := func() (int, string) {
		n++
		return h.invoke(t, c2Envelope(c2Tenant, agent, "dataset.read", "n3-band-"+itoa(n), nil, c2Alice), bearer(h.mint(t, c2Tenant, agent)))
	}
	expect := func(step string, wantCode int, wantAudit string) {
		t.Helper()
		before := h.effects()
		code, body := invoke()
		if code != wantCode {
			t.Fatalf("%s: invoke = %d %s, want %d", step, code, body, wantCode)
		}
		if got := h.lastAudit(t, c2Tenant); got != wantAudit {
			t.Fatalf("%s: audit = %s, want %s", step, got, wantAudit)
		}
		if wantCode != http.StatusOK && h.effects() != before {
			t.Fatalf("%s: a refused call reached execute", step)
		}
		if wantCode == http.StatusOK && h.effects() == before {
			t.Fatalf("%s: allowed call did not execute", step)
		}
	}

	expect("no values (worst case)", http.StatusPreconditionFailed, "agp.tool.invoke:denied:hitl_required")

	n3Approve(t, fx.app, "n3-trust-50", riskcontext.ProposalInput{Kind: riskcontext.KindTrust, Subject: riskcontext.Subject{AgentID: agent}, Value: 50})
	expect("trust only (blast still worst)", http.StatusPreconditionFailed, "agp.tool.invoke:denied:hitl_required")

	n3Approve(t, fx.app, "n3-blast-3", riskcontext.ProposalInput{Kind: riskcontext.KindBlast,
		Subject: riskcontext.Subject{Tool: riskcontext.ToolSubject{ToolName: "dataset.read", ToolVersion: 1}}, Value: 3})
	expect("trust 50 / blast 3", http.StatusPreconditionFailed, "agp.tool.invoke:denied:step_up_required")

	n3Approve(t, fx.app, "n3-trust-100", riskcontext.ProposalInput{Kind: riskcontext.KindTrust, Subject: riskcontext.Subject{AgentID: agent}, Value: 100, BaseRevision: 1})
	n3Approve(t, fx.app, "n3-blast-1", riskcontext.ProposalInput{Kind: riskcontext.KindBlast,
		Subject: riskcontext.Subject{Tool: riskcontext.ToolSubject{ToolName: "dataset.read", ToolVersion: 1}}, Value: 1, BaseRevision: 1})
	expect("trust 100 / blast 1", http.StatusOK, "agp.tool.execute:success:executed")

	// Source failure: the value tables are locked, the 50ms read times out, the call is
	// scored worst case (never allowed, never an error that fails open).
	t.Run("source_timeout_worst_case", func(t *testing.T) {
		lock, err := fx.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback() }()
		if _, err = lock.Exec("LOCK TABLE agent_trust_scores, tool_blast_radius IN ACCESS EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		expect("source locked", http.StatusPreconditionFailed, "agp.tool.invoke:denied:hitl_required")
		_ = lock.Rollback()
		expect("source released", http.StatusOK, "agp.tool.execute:success:executed")
	})

	// Source failure: the gateway role loses read access to the values.
	t.Run("source_error_worst_case", func(t *testing.T) {
		if _, err := fx.admin.Exec("REVOKE SELECT ON tool_blast_radius FROM tenancy_app"); err != nil {
			t.Fatal(err)
		}
		expect("blast unreadable", http.StatusPreconditionFailed, "agp.tool.invoke:denied:hitl_required")
		if _, err := fx.admin.Exec("GRANT SELECT ON tool_blast_radius TO tenancy_app"); err != nil {
			t.Fatal(err)
		}
	})

	// Rollback: without the switch the same approved values are not read.
	t.Run("switch_off_fail_closed", func(t *testing.T) {
		off := bootC2(t, fx, func(t *testing.T) { t.Setenv("AGP_RISK_CONTEXT", "") }, nil)
		if _, ok := installedRiskContext(t, fx.app).(toolgw.FailClosedRiskContext); !ok {
			t.Fatalf("AGP_RISK_CONTEXT unset installed %T, want FailClosedRiskContext", installedRiskContext(t, fx.app))
		}
		code, body := off.invoke(t, c2Envelope(c2Tenant, agent, "dataset.read", "n3-off-1", nil, c2Alice), bearer(off.mint(t, c2Tenant, agent)))
		if code != http.StatusPreconditionFailed || !strings.Contains(body, "FAILED_PRECONDITION") {
			t.Fatalf("switch off = %d %s, want 412 (worst case)", code, body)
		}
	})
}

// TestTrustedRiskContextAdapter: only an agent principal is looked up for trust; another
// tenant's values are never used.
func TestTrustedRiskContextAdapter(t *testing.T) {
	fx := startToolGWPostgres(t)
	requireRiskContextMigration(t, fx.admin)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	n3Approve(t, fx.app, "n3-adapter-trust", riskcontext.ProposalInput{Kind: riskcontext.KindTrust, Subject: riskcontext.Subject{AgentID: agent}, Value: 90})
	n3Approve(t, fx.app, "n3-adapter-blast", riskcontext.ProposalInput{Kind: riskcontext.KindBlast,
		Subject: riskcontext.Subject{Tool: riskcontext.ToolSubject{ToolName: "dataset.read", ToolVersion: 1}}, Value: 2})
	adapter := trustedRiskContext{source: riskcontext.NewSource(fx.app)}
	call := toolgw.Call{TenantID: c2Tenant, Capability: "dataset.read", ToolVersion: 1}
	envelope := func(id string, kind platformv1.PrincipalTypeV1) *platformv1.ActionEnvelopeV1 {
		return &platformv1.ActionEnvelopeV1{Principal: &platformv1.PrincipalRefV1{Id: id, Type: kind}}
	}
	cases := map[string]struct {
		call     toolgw.Call
		envelope *platformv1.ActionEnvelopeV1
		want     toolgw.RiskContext
	}{
		"agent":             {call, envelope(agent, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT), toolgw.RiskContext{BlastRadius: 2, TrustScore: 90}},
		"user_same_id":      {call, envelope(agent, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER), toolgw.RiskContext{BlastRadius: 2, TrustScore: 0}},
		"service_principal": {call, envelope(agent, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE), toolgw.RiskContext{BlastRadius: 2, TrustScore: 0}},
		"no_principal":      {call, &platformv1.ActionEnvelopeV1{}, toolgw.RiskContext{BlastRadius: 2, TrustScore: 0}},
		"unknown_version":   {toolgw.Call{TenantID: c2Tenant, Capability: "dataset.read", ToolVersion: 2}, envelope(agent, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT), toolgw.RiskContext{BlastRadius: 5, TrustScore: 90}},
		"other_tenant":      {toolgw.Call{TenantID: "01999999-0000-7000-8000-000000000c2f", Capability: "dataset.read", ToolVersion: 1}, envelope(agent, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT), toolgw.RiskContext{BlastRadius: 5, TrustScore: 0}},
	}
	for name, tc := range cases {
		got, err := adapter.RiskContext(context.Background(), tc.call, tc.envelope)
		if err != nil || got != tc.want {
			t.Fatalf("%s = %+v %v, want %+v", name, got, err, tc.want)
		}
	}
}

// installedRiskContext runs the process's gate wiring for the current environment with
// recording registrars and returns the risk context it would install.
func installedRiskContext(t *testing.T, db *sql.DB) toolgw.RiskContextSource {
	t.Helper()
	rec := &recordingRegistrars{}
	if _, err := installGates(context.Background(), loadGateConfig(os.Getenv), db, nil, gateOptions{Registrars: rec.registrars()}); err != nil {
		t.Fatal(err)
	}
	if len(rec.risk) != 1 {
		t.Fatalf("risk gate installs = %d (calls %v)", len(rec.risk), rec.calls)
	}
	return rec.risk[0].Context
}

func itoa(n int) string {
	const digits = "0123456789"
	if n < 10 {
		return digits[n : n+1]
	}
	return itoa(n/10) + digits[n%10:n%10+1]
}
