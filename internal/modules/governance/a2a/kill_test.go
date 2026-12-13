package a2a

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
)

// snapshotChecker decides with kill.Evaluate over its records and records every subject; err set
// answers no decision.
type snapshotChecker struct {
	mu      sync.Mutex
	records []kill.KillRecord
	err     error
	seen    []kill.Subject
}

func (c *snapshotChecker) Check(_ context.Context, s kill.Subject) (kill.Decision, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, s)
	if c.err != nil {
		return kill.Decision{}, c.err
	}
	return kill.Evaluate(kill.KillSnapshotV1{TenantID: s.TenantID, Entries: c.records}, s, time.Now()), nil
}

const a2aKill = "01999999-0000-7000-8000-0000000000f7"

func a2aLiveKill(scope kill.Scope, scopeID, owner string) kill.KillRecord {
	return kill.KillRecord{ID: a2aKill, TenantID: unitTenant, Scope: scope, ScopeID: scopeID, AgentID: owner,
		CreatedAt: time.Now().Add(-time.Minute).UTC()}
}

// guardedService is unitService(true) with the kill guard over checker; its nil DB answers an allowed
// hop ErrUnavailable at the transaction.
func guardedService(t *testing.T, checker *snapshotChecker) *Service {
	t.Helper()
	guard, err := kill.NewGuard(checker)
	if err != nil {
		t.Fatal(err)
	}
	return NewService(nil, WithPack(func(context.Context) bool { return true }), WithAgents(stubAgents{}), WithGrants(stubGrants{}),
		WithClock(func() time.Time { return time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC) }), WithKillGuard(guard))
}

// TestCreateKillGuard: Create refuses a hop from or to a killed agent, or for a killed
// capability, with ErrKilled (403) before the transaction; a kill of another capability or a purpose kill
// does not refuse; the subjects are the caller then the callee, each with the hop's capability and no
// version or purpose; no guard is ErrUnavailable; validation still comes first.
func TestCreateKillGuard(t *testing.T) {
	ctx := unitCtx(t, "agent-owner", "unit-key")
	killedBy := func(t *testing.T, err error, reason string) {
		t.Helper()
		var denied *kill.DeniedError
		if !errors.Is(err, ErrKilled) || !errors.Is(err, ErrForbidden) || !errors.As(err, &denied) || denied.KillID != a2aKill || denied.Reason != reason {
			t.Fatalf("Create = %v, want ErrKilled, ErrForbidden and the *kill.DeniedError of %s (%s)", err, a2aKill, reason)
		}
	}
	notKilled := func(t *testing.T, err error) {
		t.Helper()
		if errors.Is(err, ErrKilled) || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Create = %v, want ErrUnavailable from the nil DB, not ErrKilled", err)
		}
	}
	create := func(t *testing.T, records ...kill.KillRecord) error {
		t.Helper()
		_, err := guardedService(t, &snapshotChecker{records: records}).Create(ctx, validInput())
		return err
	}
	t.Run("1 caller killed", func(t *testing.T) {
		killedBy(t, create(t, a2aLiveKill(kill.ScopeAgent, unitCaller, "")), kill.ReasonKillSwitch)
	})
	t.Run("2 callee killed", func(t *testing.T) {
		killedBy(t, create(t, a2aLiveKill(kill.ScopeAgent, unitCallee, "")), kill.ReasonKillSwitch)
	})
	t.Run("3 capability killed", func(t *testing.T) {
		if err := create(t, a2aLiveKill(kill.ScopeTool, "github.pr.merge", "")); !errors.Is(err, ErrKilled) {
			t.Fatalf("Create = %v, want ErrKilled", err)
		}
	})
	t.Run("4 another capability killed", func(t *testing.T) {
		notKilled(t, create(t, a2aLiveKill(kill.ScopeTool, "github.issue.close", "")))
	})
	t.Run("5 purpose kill", func(t *testing.T) {
		notKilled(t, create(t, a2aLiveKill(kill.ScopePurpose, "support.answer", "")))
	})
	t.Run("6 version kill owned by the caller", func(t *testing.T) {
		killedBy(t, create(t, a2aLiveKill(kill.ScopeAgentVersion, "01999999-0000-7000-8000-0000000000c9", unitCaller)), kill.ReasonVersionUnproven)
	})
	t.Run("7 subjects", func(t *testing.T) {
		checker := &snapshotChecker{}
		notKilled(t, func() error { _, err := guardedService(t, checker).Create(ctx, validInput()); return err }())
		na := []kill.Scope{kill.ScopeAgentVersion, kill.ScopePurpose}
		want := []kill.Subject{
			{TenantID: unitTenant, AgentID: unitCaller, Tool: "github.pr.merge", NotApplicable: na},
			{TenantID: unitTenant, AgentID: unitCallee, Tool: "github.pr.merge", NotApplicable: na},
		}
		if !reflect.DeepEqual(checker.seen, want) {
			t.Fatalf("subjects = %+v, want %+v", checker.seen, want)
		}
	})
	t.Run("8 no guard", func(t *testing.T) {
		if _, err := unitService(true).Create(ctx, validInput()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Create without a guard = %v, want ErrUnavailable", err)
		}
	})
	t.Run("9 validation first", func(t *testing.T) {
		checker := &snapshotChecker{records: []kill.KillRecord{a2aLiveKill(kill.ScopeTenant, unitTenant, "")}}
		in := validInput()
		in.Capability = strp("merge")
		if _, err := guardedService(t, checker).Create(ctx, in); !errors.Is(err, ErrInvalid) || len(checker.seen) != 0 {
			t.Fatalf("invalid Create = %v with %d subjects, want ErrInvalid and none", err, len(checker.seen))
		}
	})
}
