package hitl

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const unitVersion = "01999999-0000-7000-8000-00000000a501"

// recordingChecker is a kill.Checker that records every subject and answers decision or err.
type recordingChecker struct {
	decision kill.Decision
	err      error
	subjects []kill.Subject
}

func (c *recordingChecker) Check(_ context.Context, s kill.Subject) (kill.Decision, error) {
	c.subjects = append(c.subjects, s)
	return c.decision, c.err
}

func unitGuard(t *testing.T, c kill.Checker) *kill.Guard {
	t.Helper()
	g, err := kill.NewGuard(c)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func createInput(t *testing.T, body map[string]any) CreateInput {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	var in CreateInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

// TestHITLKillSubject: the held call's subject is built from the envelope as the Tool
// Gateway builds it, and an open request's subject from its run; SettleKilledPage refuses bad arguments
// (a bad tenant or cursor, a ctx bound to another tenant, a kill of another tenant) before any database
// call.
func TestHITLKillSubject(t *testing.T) {
	envelopeOf := func(body map[string]any) *platformv1.ActionEnvelopeV1 {
		t.Helper()
		raw, err := json.Marshal(body["invocation"].(map[string]any)["envelope"])
		if err != nil {
			t.Fatal(err)
		}
		env, err := contracts.ParseActionEnvelopeJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	agent := agentCreate(t)
	agent["invocation"].(map[string]any)["envelope"].(map[string]any)["labels"].(map[string]any)[agentVersionLabel] = unitVersion
	got := killSubject(unitTenant, envelopeOf(agent))
	want := kill.Subject{TenantID: unitTenant, AgentID: unitRequester, AgentVersionID: unitVersion, Tool: "payments.refund.execute",
		Purpose: "support.refund", Chain: []string{unitApprover}}
	if got.TenantID != want.TenantID || got.AgentID != want.AgentID || got.AgentVersionID != want.AgentVersionID || got.Tool != want.Tool ||
		got.Purpose != want.Purpose || !slices.Equal(got.Chain, want.Chain) || len(got.NotApplicable) != 0 || got.VersionProven {
		t.Fatalf("agent subject = %+v, want %+v", got, want)
	}
	person := validCreate(t)
	person["invocation"].(map[string]any)["envelope"].(map[string]any)["labels"].(map[string]any)[agentVersionLabel] = "v-1"
	if got = killSubject(unitTenant, envelopeOf(person)); got.AgentID != "" || got.AgentVersionID != "" || got.Tool != want.Tool {
		t.Fatalf("person subject = %+v, want no agent and no version (label not a UUIDv7)", got)
	}

	c := killCandidate{id: unitRequestID, capability: "payments.refund.execute", agent: unitRequester, version: unitVersion, purpose: "refund"}
	if s := c.subject(unitTenant); s.TenantID != unitTenant || s.AgentID != unitRequester || s.AgentVersionID != unitVersion ||
		s.Tool != "payments.refund.execute" || s.Purpose != "refund" || len(s.Chain) != 0 || len(s.NotApplicable) != 0 {
		t.Fatalf("request subject = %+v", s)
	}

	svc := NewService(nil)
	own := []kill.KillRecord{{ID: "01999999-0000-7000-8000-0000000b0002", TenantID: unitTenant, Scope: kill.ScopeTenant, ScopeID: unitTenant}}
	foreign := []kill.KillRecord{own[0], {ID: "01999999-0000-7000-8000-0000000b0003", TenantID: unitOther, Scope: kill.ScopeTenant, ScopeID: unitOther}}
	otherCtx, err := tenancy.WithTenant(context.Background(), unitOther)
	if err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"tenant": func() error {
			_, err := svc.SettleKilledPage(context.Background(), "tenant-1", nil, time.Now(), "")
			return err
		},
		"cursor": func() error {
			_, err := svc.SettleKilledPage(context.Background(), unitTenant, nil, time.Now(), "page-2")
			return err
		},
		"bound tenant": func() error {
			_, err := svc.SettleKilledPage(otherCtx, unitTenant, own, time.Now(), "")
			return err
		},
		"kill tenant": func() error {
			_, err := svc.SettleKilledPage(context.Background(), unitTenant, foreign, time.Now(), "")
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrInvalid) {
			t.Errorf("SettleKilledPage with a bad %s = %v, want ErrInvalid", name, err)
		}
	}
	bound, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SettleKilledPage(bound, unitTenant, own, time.Now(), ""); !errors.Is(err, ErrUnavailable) {
		t.Errorf("SettleKilledPage without a database = %v, want ErrUnavailable", err)
	}
}

// TestApprovalCreateKillGuard: Create judges the held call through the kill guard
// after validation and before anything is stored: a kill is 403 (ErrKilled, the guard's reason and kill
// inspectable) with no object and no wait; a guard that cannot decide, and no guard, are 503 before the
// database; a call no kill covers goes on to the database (nil here).
func TestApprovalCreateKillGuard(t *testing.T) {
	const killID = "01999999-0000-7000-8000-0000000b0001"
	in := createInput(t, validCreate(t))
	for _, tc := range []struct {
		name    string
		checker *recordingChecker
		noGuard bool
		want    func(error) bool
	}{
		{"killed", &recordingChecker{decision: kill.Decision{Denied: true, Scope: kill.ScopeTool, KillID: killID}}, false, func(err error) bool {
			var denied *kill.DeniedError
			return errors.Is(err, ErrKilled) && errors.Is(err, ErrForbidden) && errors.As(err, &denied) && denied.KillID == killID &&
				denied.Reason == kill.ReasonKillSwitch
		}},
		{"undecided", &recordingChecker{err: errors.New("kill_records unreadable")}, false, func(err error) bool { return errors.Is(err, errKillUnavailable) }},
		{"no guard", &recordingChecker{}, true, func(err error) bool { return errors.Is(err, errNoKillGuard) }},
		{"not killed", &recordingChecker{}, false, func(err error) bool {
			return errors.Is(err, ErrUnavailable) && !errors.Is(err, errKillUnavailable) && !errors.Is(err, errNoKillGuard) && !errors.Is(err, ErrKilled)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workflows, objects := &nopWorkflows{}, &nopObjects{}
			opts := []Option{WithPack(func(context.Context) bool { return true }), WithWorkflows(workflows), WithObjects(objects)}
			if !tc.noGuard {
				opts = append(opts, WithKillGuard(unitGuard(t, tc.checker)))
			}
			_, err := NewService(nil, opts...).Create(unitCtx(t, unitTenant, unitRequester, "agent-owner", "kill-create-1"), in)
			if !tc.want(err) {
				t.Fatalf("Create = %v", err)
			}
			if objects.puts+workflows.starts != 0 {
				t.Fatalf("a refused create stored %d objects and started %d waits", objects.puts, workflows.starts)
			}
			wantCalls := 1
			if tc.noGuard {
				wantCalls = 0
			}
			if len(tc.checker.subjects) != wantCalls {
				t.Fatalf("the guard decided %d subjects, want %d", len(tc.checker.subjects), wantCalls)
			}
			if wantCalls == 1 {
				if s := tc.checker.subjects[0]; s.TenantID != unitTenant || s.AgentID != "" || s.Tool != "payments.refund.execute" ||
					s.Purpose != "support.refund" || !slices.Equal(s.Chain, []string{unitApprover}) {
					t.Fatalf("subject = %+v", s)
				}
			}
		})
	}
	// An invalid request is refused before the guard decides anything.
	checker := &recordingChecker{decision: kill.Decision{Denied: true, Scope: kill.ScopeTenant, KillID: killID}}
	bad := validCreate(t)
	bad["risk_score"] = 101
	svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&nopWorkflows{}), WithObjects(&nopObjects{}),
		WithKillGuard(unitGuard(t, checker)))
	if _, err := svc.Create(unitCtx(t, unitTenant, unitRequester, "agent-owner", "kill-create-2"), createInput(t, bad)); !errors.Is(err, ErrInvalid) ||
		len(checker.subjects) != 0 {
		t.Fatalf("invalid create = %v after %d decisions, want ErrInvalid before any", err, len(checker.subjects))
	}
}
