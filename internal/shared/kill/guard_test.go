package kill

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// fixedChecker answers one decision (or error) and records every subject it was asked about.
type fixedChecker struct {
	decision Decision
	err      error
	seen     []Subject
}

func (c *fixedChecker) Check(_ context.Context, s Subject) (Decision, error) {
	c.seen = append(c.seen, s)
	return c.decision, c.err
}

func boundTo(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// TestGuardRefusesWithReasonAndKill: the guard hands the subject to its checker
// unchanged and turns a deny into a *DeniedError that names the reason, the deciding kill and its
// scope, and matches ErrKilled but not ErrGuardUnavailable; no kill is nil.
func TestGuardRefusesWithReasonAndKill(t *testing.T) {
	subject := chainSubject(agentB)
	cases := []struct {
		name     string
		decision Decision
		want     *DeniedError
	}{
		{"no kill", Decision{}, nil},
		{"the subject itself", Decision{Denied: true, Scope: ScopeAgent, KillID: "k-agent"}, &DeniedError{Reason: ReasonKillSwitch, KillID: "k-agent", Scope: ScopeAgent}},
		{"a missing field denies", Decision{Denied: true, Scope: ScopeTool, KillID: "k-tool", Unidentified: true}, &DeniedError{Reason: ReasonKillSwitch, KillID: "k-tool", Scope: ScopeTool}},
		{"a snapshot of another tenant", Decision{Denied: true, Scope: ScopeTenant, Unidentified: true}, &DeniedError{Reason: ReasonKillSwitch, Scope: ScopeTenant}},
		{"a killed link", Decision{Denied: true, Scope: ScopeAgent, KillID: "k-link", Upstream: true}, &DeniedError{Reason: ReasonKilledUpstream, KillID: "k-link", Scope: ScopeAgent}},
		{"an unproven version", Decision{Denied: true, Scope: ScopeAgentVersion, KillID: "k-version", Unproven: true}, &DeniedError{Reason: ReasonVersionUnproven, KillID: "k-version", Scope: ScopeAgentVersion}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checker := &fixedChecker{decision: tc.decision}
			guard, err := NewGuard(checker)
			if err != nil {
				t.Fatal(err)
			}
			err = guard.Check(boundTo(t, tenantA), subject)
			if len(checker.seen) != 1 || !reflect.DeepEqual(checker.seen[0], subject) {
				t.Fatalf("checker saw %+v, want exactly %+v", checker.seen, subject)
			}
			if tc.want == nil {
				if err != nil {
					t.Fatalf("no kill: %v", err)
				}
				return
			}
			var denied *DeniedError
			if !errors.As(err, &denied) || *denied != *tc.want {
				t.Fatalf("err = %#v, want %#v", err, tc.want)
			}
			if !errors.Is(err, ErrKilled) || errors.Is(err, ErrGuardUnavailable) || err.Error() != "kill: denied: "+tc.want.Reason {
				t.Fatalf("err %q: Is(ErrKilled) %v, Is(ErrGuardUnavailable) %v", err, errors.Is(err, ErrKilled), errors.Is(err, ErrGuardUnavailable))
			}
		})
	}
}

// TestGuardFailsClosed: with no tenant bound to the context, a subject of another tenant
// or none, a nil guard, or a checker error (with or without a deny), the guard answers
// ErrGuardUnavailable, never nil and never ErrKilled; the tenant checks come before the checker.
func TestGuardFailsClosed(t *testing.T) {
	if _, err := NewGuard(nil); err == nil {
		t.Fatal("NewGuard(nil) accepted")
	}
	var none *Guard
	if err := none.Check(boundTo(t, tenantA), fullSubject()); !errors.Is(err, ErrGuardUnavailable) {
		t.Fatalf("nil guard = %v", err)
	}
	other := fullSubject()
	other.TenantID = tenantB
	blank := fullSubject()
	blank.TenantID = ""
	for name, tc := range map[string]struct {
		ctx     context.Context
		subject Subject
	}{
		"no tenant bound":        {context.Background(), fullSubject()},
		"a subject of tenant B":  {boundTo(t, tenantA), other},
		"a subject of no tenant": {boundTo(t, tenantA), blank},
	} {
		checker := &fixedChecker{}
		guard, err := NewGuard(checker)
		if err != nil {
			t.Fatal(err)
		}
		if err = guard.Check(tc.ctx, tc.subject); !errors.Is(err, ErrGuardUnavailable) || errors.Is(err, ErrKilled) {
			t.Fatalf("%s: err = %v", name, err)
		}
		if len(checker.seen) != 0 {
			t.Fatalf("%s: the checker was asked", name)
		}
	}
	for name, checker := range map[string]*fixedChecker{
		"checker error":             {err: ErrSnapshotUnavailable},
		"checker error with a deny": {decision: Decision{Denied: true, Scope: ScopeAgent, KillID: "k"}, err: errors.New("partial")},
	} {
		guard, err := NewGuard(checker)
		if err != nil {
			t.Fatal(err)
		}
		if err = guard.Check(boundTo(t, tenantA), fullSubject()); !errors.Is(err, ErrGuardUnavailable) || errors.Is(err, ErrKilled) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

// TestGuardOverPoller: the gateway's *Poller is a Checker. Over a signed snapshot the
// guard refuses the caller's own kill (kill_switch), a killed link (killed_upstream) and an unproven
// version (version_unproven) with the snapshot entry's id, lets a bystander through, and fails closed
// once no fresh snapshot verifies.
func TestGuardOverPoller(t *testing.T) {
	signer, verifier := testKey(t, "guard-key")
	clock := newClock(t0)
	primary, fallback := newMem(), newMem()
	killB := rec(ScopeAgent, agentB)
	version := owned(versionA2, agentA)
	primary.put(tenantA, signed(t, signer, tenantA, 1, t0, 2, killB, version))
	guard, err := NewGuard(newTestPoller(t, primary, fallback, verifier, 2*time.Second, clock))
	if err != nil {
		t.Fatal(err)
	}
	ctx := boundTo(t, tenantA)
	refused := func(step string, subject Subject, reason, killID string, scope Scope) {
		t.Helper()
		var denied *DeniedError
		if err := guard.Check(ctx, subject); !errors.As(err, &denied) || *denied != (DeniedError{Reason: reason, KillID: killID, Scope: scope}) {
			t.Fatalf("%s: err = %v, want %s %s", step, err, reason, killID)
		}
	}
	caller := fullSubject()
	caller.AgentID, caller.AgentVersionID = agentB, agentVersionB
	refused("the caller", caller, ReasonKillSwitch, killB.ID, ScopeAgent)
	link := Subject{TenantID: tenantA, Tool: "dataset.write", Purpose: "support.triage", Chain: []string{operatorID, agentB}}
	refused("a killed link", link, ReasonKilledUpstream, killB.ID, ScopeAgent)
	refused("an unproven version", fullSubject(), ReasonVersionUnproven, version.ID, ScopeAgentVersion)
	bystander := Subject{TenantID: tenantA, Tool: "dataset.write", Purpose: "support.triage", Chain: []string{operatorID}}
	if err := guard.Check(ctx, bystander); err != nil {
		t.Fatalf("bystander: %v", err)
	}
	clock.Advance(3 * time.Second) // past TTL + skew, nothing republished
	if err := guard.Check(ctx, bystander); !errors.Is(err, ErrGuardUnavailable) {
		t.Fatalf("stale snapshot: %v", err)
	}
}
