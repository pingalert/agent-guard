//go:build integration

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/modules/governance/verdicts"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// through tool-gw: the process booted exactly as main boots it enforces a policy
// version that the Policy Studio itself published. Nothing here writes policy_versions: a
// draft is created, tested and proposed by an operator through policystudio.Service, approved
// by an auditor through the maker-checker service (internal/modules/governance/sod), and
// published by the studio's own publisher in sod.WorkflowActivities.ExecuteChange, which is
// what the Temporal workflow calls, all as the RLS-bound application role and under the
// table's guard trigger. The gateway reads the row with its own database handle and verifies
// it with the public key file named by TOOLGW_POLICY_PUBLIC_KEY_FILE. (Governance tests may
// not import internal/exec and internal/exec may not import the studio, so the through-the-
// process test lives in the composition root.)

const (
	studioOperator = "01999999-0000-7000-8000-000000000d61"
	studioAuditor  = "01999999-0000-7000-8000-000000000d62"
	studioRequest  = "01999999-0000-7000-8000-000000000d6f"
)

type studioWorkflows struct{}

func (studioWorkflows) StartChange(context.Context, string, string, time.Duration) error { return nil }
func (studioWorkflows) SignalChange(context.Context, string, string, string) error       { return nil }

type studioObjects struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (m *studioObjects) Put(ref object.ObjectRef, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects == nil {
		m.objects = map[string][]byte{}
	}
	m.objects[ref.Key] = append([]byte(nil), body...)
	return nil
}

func (m *studioObjects) Get(_ string, key string) (object.ObjectRef, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	body, ok := m.objects[key]
	if !ok {
		return object.ObjectRef{}, nil, errors.New("missing")
	}
	return object.ObjectRef{Key: key}, body, nil
}

// policyStudio is the studio and the maker-checker service over the gateway's database, with a
// signing key made for the test.
type policyStudio struct {
	studio    *policystudio.Service
	changes   *sod.Service
	publicPEM []byte
	n         int
}

func newPolicyStudio(t *testing.T, fx *toolGWITFixture) *policyStudio {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := policyversion.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := policyversion.NewVerifier(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("../../policies/governance/maker_checker.rego")
	if err != nil {
		t.Fatal(err)
	}
	makerChecker, err := sod.NewPolicy(string(source), sod.DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	on := func(context.Context) bool { return true }
	s := &policyStudio{publicPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
	publisher := policystudio.NewPublisher(policystudio.WithPublisherPack(on), policystudio.WithSigner(signer))
	s.changes = sod.NewService(fx.app, sod.WithPack(on), sod.WithObjects(&studioObjects{}), sod.WithWorkflows(studioWorkflows{}), sod.WithPolicy(makerChecker),
		sod.WithCapConfig(sod.DefaultCapConfig()), sod.WithOverlayPublisher(publisher))
	s.studio = policystudio.NewService(fx.app, policystudio.WithPack(on), policystudio.WithSandbox(policy.TemplateSandbox{}),
		policystudio.WithChangeRequests(s.changes), policystudio.WithVerifier(verifier))
	return s
}

func (s *policyStudio) as(t *testing.T, tenant, role, principal string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	s.n++
	key := fmt.Sprintf("d16b2-studio-%d-%d", time.Now().UnixNano(), s.n)
	ctx = sod.WithActor(ctx, sod.Actor{PrincipalID: principal, Role: role, RequestID: studioRequest, TraceID: "0af7651916cd43dd8448eb211c80319c",
		SpanID: "b7ad6b7169203331", IdempotencyKey: key, Environment: "local"})
	return policystudio.WithActor(ctx, policystudio.Actor{PrincipalID: principal, Role: role, RequestID: studioRequest, TraceID: "0af7651916cd43dd8448eb211c80319c",
		SpanID: "b7ad6b7169203331", IdempotencyKey: key, Environment: "local", PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER})
}

// publish takes an overlay from a draft to a published version: the operator drafts, tests and
// proposes, the auditor approves, the workflow's execute step publishes.
func (s *policyStudio) publish(t *testing.T, tenant, overlay string) policystudio.Current {
	t.Helper()
	operator := func() context.Context { return s.as(t, tenant, "operator", studioOperator) }
	draft, err := s.studio.CreateDraft(operator(), policystudio.CreateInput{Source: policystudio.FromTemplate, TemplateID: "tool-access"})
	if err != nil {
		t.Fatalf("create draft: %v", err)
	}
	if draft, err = s.studio.UpdateDraft(operator(), draft.ID, policystudio.UpdateInput{Revision: draft.Revision, Overlay: json.RawMessage(overlay),
		TestCases: []policystudio.Case{}}); err != nil {
		t.Fatalf("update draft: %v", err)
	}
	if draft, err = s.studio.TestDraft(operator(), draft.ID); err != nil || !draft.CanPropose {
		t.Fatalf("test draft: can propose %t, %v", draft.CanPropose, err)
	}
	if draft, err = s.studio.ProposeDraft(operator(), draft.ID); err != nil || draft.ChangeRequestID == nil {
		t.Fatalf("propose draft: %v", err)
	}
	if _, err = s.changes.Approve(s.as(t, tenant, "change-approver", studioAuditor), *draft.ChangeRequestID); err != nil {
		t.Fatalf("approve: %v", err)
	}
	outcome, err := (sod.WorkflowActivities{Service: s.changes}).ExecuteChange(context.Background(), tenant, *draft.ChangeRequestID)
	if err != nil || outcome != sod.ExecExecuted {
		t.Fatalf("execute = %s, %v", outcome, err)
	}
	current, err := s.studio.CurrentVersion(operator())
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	return current
}

type processDecision struct{ Outcome, Stage, Reason, Reasons, Capability, Bundle, AuditBundle, AuditReason, Risk, Band string }

func processDecisions(t *testing.T, fx *toolGWITFixture, tenant string) []processDecision {
	t.Helper()
	rows, err := fx.admin.Query(`SELECT d.outcome, d.stage, d.reason, array_to_string(d.reasons, ','), d.capability, d.policy_bundle, e.policy_bundle,
		e.payload_redacted->>'reason', coalesce(d.risk_score::text, ''), coalesce(d.risk_decision, '')
		FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id AND e.tenant_id = d.tenant_id WHERE d.tenant_id = $1 ORDER BY e.sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []processDecision
	for rows.Next() {
		var d processDecision
		if err = rows.Scan(&d.Outcome, &d.Stage, &d.Reason, &d.Reasons, &d.Capability, &d.Bundle, &d.AuditBundle, &d.AuditReason, &d.Risk, &d.Band); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestProcessEnforcesThePublishedVersion: before anything is published the process decides
// with the policy file (the platform default) under its own label; a version the studio
// published is enforced within the cache time with no restart, in both directions (what the
// file allows is denied, what the file denies is allowed) under the version's label; a second
// version replaces it; a capped pre-approval of the published overlay releases the approve
// band's hold up to its cap, counted in the limiter's Valkey; a process that trusts no key
// refuses the tenant.
func TestProcessEnforcesThePublishedVersion(t *testing.T) {
	const cacheTime = 400 * time.Millisecond
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	seedC2Grant(t, fx.app, c2Tenant, c2Alice, agent, "", 1, []string{"dataset.read", "dataset.denied"})
	studio := newPolicyStudio(t, fx)
	keyFile := writeTemp(t, "policy-public.pem", studio.publicPEM)
	verdictSeed := strings.Repeat("9e", 32)
	verdictFile := writeTemp(t, "verdict-seed", []byte(verdictSeed))
	withKey := func(t *testing.T) {
		t.Setenv(envPolicyPublicKeyFile, keyFile)
		t.Setenv(envVerdictKeyFile, verdictFile)
		t.Setenv(envVerdictKeyringFile, verdictKeyringPath(t, verdictSeed))
		t.Setenv(envPolicyVersionTTL, cacheTime.String())
	}
	rule := func(capability string) string {
		return `{"capability":"` + capability + `","principal_types":["agent"],"max_risk":"medium"}`
	}

	// Trust 100 and blast radius 1 put dataset.* in the risk gate's allow band.
	h := bootC2(t, fx, withKey, staticRiskContext{BlastRadius: 1, TrustScore: 100})
	n := 0
	invoke := func(h *c2Harness, capability string) (int, string) {
		n++
		return h.invoke(t, c2Envelope(c2Tenant, agent, capability, fmt.Sprintf("d16b2-process-%d", n), nil, c2Alice), bearer(h.mint(t, c2Tenant, agent)))
	}
	expect := func(h *c2Harness, step, capability string, want int) {
		t.Helper()
		if code, body := invoke(h, capability); code != want {
			t.Fatalf("%s: %s = %d %s, want %d", step, capability, code, body, want)
		}
	}

	// No version: the policy file decides (it allows every agent call but dataset.denied).
	expect(h, "no version", "dataset.read", http.StatusOK)
	expect(h, "no version", "dataset.denied", http.StatusForbidden)

	// Version 1, published by the studio: dataset.denied only.
	v1 := studio.publish(t, c2Tenant, `{"capabilities":[`+rule("dataset.denied")+`]}`)
	if v1.Version == nil || v1.Version.Version != 1 || v1.Version.SignatureStatus != "verified" {
		t.Fatalf("published version = %+v", v1.Version)
	}
	time.Sleep(cacheTime + 100*time.Millisecond)
	expect(h, "version 1", "dataset.denied", http.StatusOK)
	expect(h, "version 1", "dataset.read", http.StatusForbidden)

	// Version 2: dataset.read only, with one pre-approved call a day for this agent.
	v2 := studio.publish(t, c2Tenant, `{"capabilities":[`+rule("dataset.read")+`],"pre_approvals":[{"agent_id":"`+agent+`","capability":"dataset.read","max_per_day":1}]}`)
	if v2.Version == nil || v2.Version.Version != 2 {
		t.Fatalf("published version = %+v", v2.Version)
	}
	time.Sleep(cacheTime + 100*time.Millisecond)
	expect(h, "version 2", "dataset.read", http.StatusOK)
	expect(h, "version 2", "dataset.denied", http.StatusForbidden)

	// The same database behind a process that scores with the worst case (the production
	// default: the approve band) and counts in Valkey: the pre-approval releases one call.
	addr, password, _ := startHITLValkey(t)
	approveBand := bootC2(t, fx, func(t *testing.T) {
		withKey(t)
		t.Setenv("TOOLGW_VALKEY_ADDR", addr)
		t.Setenv("TOOLGW_VALKEY_PASSWORD", password)
		t.Setenv("TOOLGW_GATEWAY_PER_MINUTE", "600")
	}, nil)
	if got := bootGateState(t, approveBand.proc.metrics, "pre_approval"); got != "installed" {
		t.Fatalf("toolgw_boot_gates pre_approval = %q", got)
	}
	// bootC2 leaves the test limiter in place of the one build installed; the counter the risk
	// gate holds is the process's own.
	expect(approveBand, "pre-approved", "dataset.read", http.StatusOK)
	expect(approveBand, "above the cap", "dataset.read", http.StatusPreconditionFailed)

	// A process that trusts no policy signing key refuses the tenant: it has a version.
	noKey := bootC2(t, fx, nil, staticRiskContext{BlastRadius: 1, TrustScore: 100})
	expect(noKey, "no key", "dataset.read", http.StatusForbidden)

	label := func(c policystudio.Current) string {
		return fmt.Sprintf("tool-access-v%d@%s", c.Version.Version, c.Version.ContentDigest)
	}
	var defaultLabel string
	if err := fx.admin.QueryRow(`SELECT policy_bundle FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.invoke' ORDER BY sequence LIMIT 1`, c2Tenant).Scan(&defaultLabel); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(defaultLabel, "platform-authz-v1@sha256:") {
		t.Fatalf("label before any version = %q", defaultLabel)
	}
	row := func(outcome, stage, reason, reasons, capability, bundle, auditReason, risk, band string) processDecision {
		return processDecision{Outcome: outcome, Stage: stage, Reason: reason, Reasons: reasons, Capability: capability, Bundle: bundle, AuditBundle: bundle,
			AuditReason: auditReason, Risk: risk, Band: band}
	}
	got := processDecisions(t, fx, c2Tenant)
	if len(got) != 9 {
		t.Fatalf("decision rows = %d: %+v", len(got), got)
	}
	// The scores are the scorer's own; what is pinned here is the band and that the score is there.
	score := func(i int) string { return got[i].Risk }
	holdScore := got[6].Risk
	want := []processDecision{
		row("allowed", "policy", "policy_allow", "capability_allowed", "dataset.read", defaultLabel, "policy_allow", score(0), "allow"),
		row("denied", "policy", "policy_unmatched", "unmatched", "dataset.denied", defaultLabel, "policy_unmatched", "", ""),
		row("allowed", "policy", "policy_allow", "capability_allowed", "dataset.denied", label(v1), "policy_allow", score(2), "allow"),
		row("denied", "policy", "policy_unmatched", "unmatched", "dataset.read", label(v1), "policy_unmatched", "", ""),
		row("allowed", "policy", "policy_allow", "capability_allowed", "dataset.read", label(v2), "policy_allow", score(4), "allow"),
		row("denied", "policy", "policy_unmatched", "unmatched", "dataset.denied", label(v2), "policy_unmatched", "", ""),
		row("allowed", "pre_approval", "pre_approved", "pre_approved", "dataset.read", label(v2), "policy_allow", holdScore, "approve"),
		row("denied", "risk", "hitl_required", "hitl_required", "dataset.read", label(v2), "hitl_required", holdScore, "approve"),
		row("denied", "policy", "policy_version_invalid", "policy_version_invalid", "dataset.read", toolgw.UnverifiedPolicyLabel, "policy_version_invalid", "", ""),
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("decision %d\n got %+v\nwant %+v", i+1, got[i], want[i])
		}
	}
	if score(0) == "" || score(2) == "" || score(4) == "" || holdScore == "" || score(4) == holdScore {
		t.Fatalf("risk scores: allow band %q %q %q, approve band %q", score(0), score(2), score(4), holdScore)
	}
	// end to end: the decision the process signed and stored under version 1 (the third row)
	// replays against the version it recorded, through the studio's evaluator, with the same
	// outcome.
	var decided string
	if err := fx.admin.QueryRow(`SELECT d.id::text FROM policy_decisions d JOIN audit_events e ON e.id = d.audit_event_id AND e.tenant_id = d.tenant_id
		WHERE d.tenant_id = $1 ORDER BY e.sequence OFFSET 2 LIMIT 1`, c2Tenant).Scan(&decided); err != nil {
		t.Fatal(err)
	}
	verdictKey, err := decisionlog.ParseVerdictSeed([]byte(verdictSeed))
	if err != nil {
		t.Fatal(err)
	}
	replayCtx := verdicts.WithActor(studio.as(t, c2Tenant, "auditor", studioAuditor), verdicts.Actor{PrincipalID: studioAuditor, Role: "auditor", RequestID: studioRequest,
		TraceID: "0af7651916cd43dd8448eb211c80319c"})
	replayed, err := verdicts.NewService(fx.app, verdicts.WithPack(func(context.Context) bool { return true }), verdicts.WithKey(verdictKey),
		verdicts.WithEvaluator(studio.studio)).Replay(replayCtx, decided, verdicts.ReplayInput{})
	if err != nil || !replayed.Same || replayed.Recorded == nil || *replayed.Recorded != "allow" || replayed.Policy == nil || *replayed.Policy != label(v1) {
		t.Fatalf("replay of the stored decision = %+v, %v", replayed, err)
	}
	// The studio's rows are the only rows: the gateway wrote nothing to the table.
	var versions int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM policy_versions WHERE tenant_id = $1`, c2Tenant).Scan(&versions); err != nil || versions != 2 {
		t.Fatalf("policy_versions rows = %d, %v", versions, err)
	}
}
