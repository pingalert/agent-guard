package toolgw

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

func autonomyPolicyForTest(t *testing.T) *AutonomyPolicy {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "policies", "platform", "autonomy.rego"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewAutonomyPolicy(string(src))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// packLabel is the l4-autonomy-v1 table (the cmd/tool-gw adapter injects the real pack;
// TestAutonomyGateWiring there uses it).
func packLabel(f AutonomyFactors) (AutonomyLabel, error) {
	switch {
	case f.RiskDecision == "deny":
		return AutonomyLabel{Outcome: "deny", MakerCheckerRequired: f.HighConsequence}, nil
	case f.RiskDecision == "allow" && f.RiskScore < 20 && f.HITLDecision == HITLNotRequested:
		return AutonomyLabel{Label: "L4", Outcome: "allow", MakerCheckerRequired: f.HighConsequence}, nil
	case f.HITLDecision == HITLApproved:
		return AutonomyLabel{Label: "L3", Outcome: "allow", MakerCheckerRequired: f.HighConsequence}, nil
	}
	return AutonomyLabel{Label: "L3", Outcome: "hitl_required", MakerCheckerRequired: f.HighConsequence}, nil
}

type autonomyRig struct {
	high      bool
	decision  string
	lookups   int
	labelErr  error
	policySrc *AutonomyPolicy
}

func (r *autonomyRig) hook(t *testing.T) AutonomyGateHook {
	if r.policySrc == nil {
		r.policySrc = autonomyPolicyForTest(t)
	}
	return AutonomyGateHook{
		Label: func(f AutonomyFactors) (AutonomyLabel, error) {
			if r.labelErr != nil {
				return AutonomyLabel{}, r.labelErr
			}
			return packLabel(f)
		},
		HighConsequence: func(context.Context, string, string, int) bool { return r.high },
		MakerChecker: func(context.Context, Call, *platformv1.ActionEnvelopeV1) string {
			r.lookups++
			return r.decision
		},
		Policy: r.policySrc,
	}
}

func autonomyEnvelope(labels map[string]string) *platformv1.ActionEnvelopeV1 {
	return &platformv1.ActionEnvelopeV1{Version: "1", TenantId: "01900000-0000-7000-8000-0000000000a1", Purpose: "support",
		Capability: "refunds.issue", Environment: "staging", Classification: []string{"internal"}, Labels: labels,
		Principal: &platformv1.PrincipalRefV1{Id: "01900000-0000-7000-8000-0000000000a2", Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT},
		Resource:  &platformv1.ResourceRefV1{Type: "refund", Id: "01900000-0000-7000-8000-0000000000a3"}}
}

func stateCtx(decision string, score int, hitlApproved bool) context.Context {
	ctx := withCallState(context.Background())
	recordRisk(ctx, decision, score, true)
	if hitlApproved {
		recordHITLApproved(ctx)
	}
	return ctx
}

func reasonOf(err error) string {
	var d *DeniedError
	if errors.As(err, &d) {
		return d.Reason
	}
	var p *PreconditionError
	if errors.As(err, &p) {
		return "412:" + p.Reason
	}
	if err != nil {
		return "error"
	}
	return ""
}

var autonomyCall = Call{TenantID: "01900000-0000-7000-8000-0000000000a1", Capability: "refunds.issue", ToolVersion: 1}

// TestAutonomyGate (spec addendum table): the label, the trusted high_consequence flag and the
// verified maker-checker decision decide; every failure denies before any side effect.
func TestAutonomyGate(t *testing.T) {
	t.Run("l4_allow", func(t *testing.T) {
		r := &autonomyRig{}
		if err := r.hook(t).Authorize(stateCtx("allow", 10, false), autonomyCall, autonomyEnvelope(nil)); err != nil {
			t.Fatalf("L4 = %v", err)
		}
		if r.lookups != 0 {
			t.Fatal("maker-checker looked up for a call that is not high consequence")
		}
	})
	t.Run("l3_approved", func(t *testing.T) {
		r := &autonomyRig{}
		if err := r.hook(t).Authorize(stateCtx("approve", 75, true), autonomyCall, autonomyEnvelope(nil)); err != nil {
			t.Fatalf("L3 approved = %v", err)
		}
	})
	t.Run("l3_hitl_required", func(t *testing.T) {
		r := &autonomyRig{}
		if got := reasonOf(r.hook(t).Authorize(stateCtx("allow", 30, false), autonomyCall, autonomyEnvelope(nil))); got != "412:hitl_required" {
			t.Fatalf("L3 without HITL = %q", got)
		}
	})
	t.Run("maker_checker_approved", func(t *testing.T) {
		r := &autonomyRig{high: true, decision: "approved"}
		if err := r.hook(t).Authorize(stateCtx("approve", 75, true), autonomyCall, autonomyEnvelope(nil)); err != nil || r.lookups != 1 {
			t.Fatalf("approved two-approver decision = %v (lookups %d)", err, r.lookups)
		}
	})
	t.Run("maker_checker_required", func(t *testing.T) {
		for name, decision := range map[string]string{"absent": "absent", "expired": "absent", "other_tenant": "absent",
			"other_digest": "absent", "one_approver": "absent", "garbage": "APPROVED", "empty": ""} {
			t.Run(name, func(t *testing.T) {
				r := &autonomyRig{high: true, decision: decision}
				if got := reasonOf(r.hook(t).Authorize(stateCtx("approve", 75, true), autonomyCall, autonomyEnvelope(nil))); got != "maker_checker_required" {
					t.Fatalf("decision %q = %q, want maker_checker_required", decision, got)
				}
			})
		}
		r := &autonomyRig{high: true, decision: "approved"}
		if got := reasonOf(r.hook(t).Authorize(stateCtx("allow", 5, false), autonomyCall, autonomyEnvelope(nil))); got != "" {
			t.Fatalf("high consequence L4 with an approved record = %q", got)
		}
	})
	t.Run("label_missing", func(t *testing.T) {
		r := &autonomyRig{labelErr: errors.New("invalid input")}
		if got := reasonOf(r.hook(t).Authorize(stateCtx("allow", 10, false), autonomyCall, autonomyEnvelope(nil))); got != reasonAutonomyLabelMissing {
			t.Fatalf("pack error = %q", got)
		}
		if got := reasonOf((&autonomyRig{}).hook(t).Authorize(withCallState(context.Background()), autonomyCall, autonomyEnvelope(nil))); got != reasonAutonomyLabelMissing {
			t.Fatalf("no risk outcome = %q", got)
		}
		if got := reasonOf((&autonomyRig{}).hook(t).Authorize(context.Background(), autonomyCall, autonomyEnvelope(nil))); got != reasonAutonomyLabelMissing {
			t.Fatalf("no call state = %q", got)
		}
	})
	t.Run("risk_deny", func(t *testing.T) {
		if got := reasonOf((&autonomyRig{}).hook(t).Authorize(stateCtx("deny", 95, false), autonomyCall, autonomyEnvelope(nil))); got == "" {
			t.Fatal("risk deny allowed")
		}
	})
	t.Run("misconfigured", func(t *testing.T) {
		if err := InstallAutonomyGate(AutonomyGateHook{}); !errors.Is(err, errNilHook) {
			t.Fatalf("empty hook = %v", err)
		}
		if err := (AutonomyGateHook{}).Authorize(stateCtx("allow", 10, false), autonomyCall, autonomyEnvelope(nil)); !errors.Is(err, ErrDependency) {
			t.Fatalf("unconfigured hook = %v", err)
		}
	})
}

// TestMakerCheckerDecisionNotFromInput: a decision reference or autonomy claim in the
// envelope labels is ignored; only the injected server-side lookup decides.
func TestMakerCheckerDecisionNotFromInput(t *testing.T) {
	r := &autonomyRig{high: true, decision: "absent"}
	env := autonomyEnvelope(map[string]string{"maker_checker_decision": "approved", "autonomy_label": "L4", "high_consequence": "false",
		"approval_id": "01900000-0000-7000-8000-0000000000ff"})
	if got := reasonOf(r.hook(t).Authorize(stateCtx("approve", 75, true), autonomyCall, env)); got != "maker_checker_required" {
		t.Fatalf("labels claiming approval = %q, want maker_checker_required", got)
	}
	if r.lookups != 1 {
		t.Fatalf("lookups %d, want the server-side lookup once", r.lookups)
	}
}

// TestAutonomyGateRegistry: off by default (no-op); once registered it runs.
func TestAutonomyGateRegistry(t *testing.T) {
	t.Cleanup(resetAutonomyGate)
	resetAutonomyGate()
	if err := currentAutonomy().Authorize(context.Background(), autonomyCall, nil); err != nil {
		t.Fatalf("default gate = %v", err)
	}
	r := &autonomyRig{high: true, decision: "absent"}
	if err := InstallAutonomyGate(r.hook(t)); err != nil {
		t.Fatal(err)
	}
	if got := reasonOf(currentAutonomy().Authorize(stateCtx("approve", 75, true), autonomyCall, autonomyEnvelope(nil))); got != "maker_checker_required" {
		t.Fatalf("registered gate = %q", got)
	}
	if err := RegisterAutonomyGate(nil); !errors.Is(err, errNilHook) {
		t.Fatal("nil gate registered")
	}
}
