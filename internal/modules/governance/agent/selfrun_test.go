package agent

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// an agent principal may start, and end, only its own attached run. These tests
// need no database: the service has none, so a call that passes authorization ends at the
// database as ErrUnavailable, and a refusal is decided before it.

const (
	selfAgentX   = "01999999-0000-7000-8000-0000000000e7"
	selfAgentY   = "01999999-0000-7000-8000-0000000000e8"
	selfVersion  = "01999999-0000-7000-8000-0000000000e9"
	selfRunID    = "01999999-0000-7000-8000-0000000000ea"
	selfRequest  = "01999999-0000-7000-8000-0000000000eb"
	selfTraceHex = "0123456789abcdef0123456789abcdef"
	selfSpanHex  = "0123456789abcdef"
)

func selfService(on bool, opts ...Option) *Service {
	return NewService(nil, append([]Option{WithPack(func(context.Context) bool { return on })}, opts...)...)
}

func selfActor(principal, role string, kind platformv1.PrincipalTypeV1, key string) Actor {
	return Actor{PrincipalID: principal, Role: role, RequestID: selfRequest, TraceID: selfTraceHex, SpanID: selfSpanHex,
		IdempotencyKey: key, Environment: "local", PrincipalType: kind}
}

func selfContext(t *testing.T, actor Actor) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, actor)
}

func agentActor(key string) Actor {
	return selfActor(selfAgentX, "agent", platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, key)
}

var selfRunInput = RunInput{AgentVersionID: selfVersion, Purpose: "coding.agent", Environment: "local"}

// startAndEnd runs StartRun and EndRun on path agent with ctx and returns both errors.
func startAndEnd(ctx context.Context, s *Service, path types.AgentID, in RunInput) (error, error) {
	_, startErr := s.StartRun(ctx, path, in)
	_, endErr := s.EndRun(ctx, path, selfRunID, RunEndInput{State: RunSucceeded})
	return startErr, endErr
}

func wantBoth(t *testing.T, name string, startErr, endErr, want error) {
	t.Helper()
	if !errors.Is(startErr, want) || !errors.Is(endErr, want) {
		t.Fatalf("%s: start = %v, end = %v, want %v for both", name, startErr, endErr, want)
	}
}

// TestSelfRunAuthorization (F1-F5): the agent branch of authorizeRun, and every other caller
// authorized as before.
func TestSelfRunAuthorization(t *testing.T) {
	on := selfService(true)

	// 1. The agent's own path with a valid key passes authorization (the nil database answers).
	s, e := startAndEnd(selfContext(t, agentActor("agent-guard-hook.run.1")), on, selfAgentX, selfRunInput)
	wantBoth(t, "own path", s, e, ErrUnavailable)

	// 2. Another agent's path: the indistinguishable 404, decided before the database.
	s, e = startAndEnd(selfContext(t, agentActor("agent-guard-hook.run.1")), on, selfAgentY, selfRunInput)
	wantBoth(t, "other agent's path", s, e, ErrNotFound)

	// 3. A missing key and a key that looks like a credential.
	for _, key := range []string{"", "token-1"} {
		s, e = startAndEnd(selfContext(t, agentActor(key)), on, selfAgentX, selfRunInput)
		wantBoth(t, "key "+key, s, e, ErrInvalid)
	}

	// 4. The pack off: 404 as for every caller.
	s, e = startAndEnd(selfContext(t, agentActor("agent-guard-hook.run.1")), selfService(false), selfAgentX, selfRunInput)
	wantBoth(t, "pack off", s, e, ErrNotFound)

	// 5. A person whose id equals the path agent is a person: RBAC decides (reviewer: 403, operator: through).
	user := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
	s, e = startAndEnd(selfContext(t, selfActor(selfAgentX, "reviewer", user, "agent-guard-hook.run.1")), on, selfAgentX, selfRunInput)
	wantBoth(t, "reviewer", s, e, ErrForbidden)
	s, e = startAndEnd(selfContext(t, selfActor(selfAgentX, "operator", user, "agent-guard-hook.run.1")), on, selfAgentX, selfRunInput)
	wantBoth(t, "operator", s, e, ErrUnavailable)

	// 6. Every other registry method still refuses the agent (it holds no RBAC capability).
	ctx := selfContext(t, agentActor("agent-guard-hook.run.1"))
	for name, call := range map[string]func() error{
		"Get":  func() error { _, err := on.Get(ctx, selfAgentX); return err },
		"List": func() error { _, err := on.List(ctx, ListFilter{}); return err },
		"CreateVersion": func() error {
			_, err := on.CreateVersion(ctx, selfAgentX, VersionInput{ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
				ConfigDigest: "sha256:" + strings.Repeat("b", 64)})
			return err
		},
		"GetRun":   func() error { _, err := on.GetRun(ctx, selfAgentX, selfRunID); return err },
		"ListRuns": func() error { _, err := on.ListRuns(ctx, RunListFilter{}); return err },
	} {
		if err := call(); !errors.Is(err, ErrForbidden) {
			t.Fatalf("%s for the agent = %v, want ErrForbidden", name, err)
		}
	}

	// 7. The agent's run input is validated as anyone's.
	bad := selfRunInput
	bad.Purpose = "Bad"
	if _, err := on.StartRun(ctx, selfAgentX, bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid run input = %v, want ErrInvalid", err)
	}
}

// TestSelfRunEnvelopeIsTheAgents (F11, F33): the envelope of an agent's own start or end names the
// agent and the agent's own capability; a person's and the cascade's are unchanged.
func TestSelfRunEnvelopeIsTheAgents(t *testing.T) {
	s := selfService(true)
	scope := tenancy.Scope{TenantID: unitTenant}
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name           string
		actor          Actor
		principal      string
		kind           platformv1.PrincipalTypeV1
		wantCapability string
	}{
		{"agent", agentActor("agent-guard-hook.run.1"), selfAgentX, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, "agent.run.self"},
		{"operator", selfActor(selfAgentY, "operator", platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, "k-1"), selfAgentY,
			platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, "agent.manage"},
		{"cascade", selfActor(cascadePrincipal, "operator", platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED, "k-2"), cascadePrincipal,
			platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, "agent.manage"},
	} {
		message, err := s.envelopeMessage(scope, tc.actor, now, "agent_run", selfRunID)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if message.GetPrincipal().GetId() != tc.principal || message.GetPrincipal().GetType() != tc.kind || message.GetCapability() != tc.wantCapability {
			t.Fatalf("%s: principal = %v, capability = %q", tc.name, message.GetPrincipal(), message.GetCapability())
		}
	}
	digest, err := s.envelope(scope, agentActor("agent-guard-hook.run.1"), now, "agent_run", selfRunID)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(digest) {
		t.Fatalf("agent envelope digest = %q (%v)", digest, err)
	}
}

// TestAttachedRunLease (F10): lease_until is started_at plus the configured lease, on an attached
// run only, and only when a lease is configured.
func TestAttachedRunLease(t *testing.T) {
	started := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	attached := AgentRun{ID: selfRunID, StartedAt: started, Attached: true, State: RunRunning}
	plain := attached
	plain.Attached = false

	got := selfService(true, WithAttachedRunLease(30*time.Minute)).leased(attached)
	if got.LeaseUntil == nil || !got.LeaseUntil.Equal(started.Add(30*time.Minute)) {
		t.Fatalf("attached lease_until = %v, want %v", got.LeaseUntil, started.Add(30*time.Minute))
	}
	if got := selfService(true, WithAttachedRunLease(30*time.Minute)).leased(plain); got.LeaseUntil != nil {
		t.Fatalf("a run that is not attached got lease_until %v", got.LeaseUntil)
	}
	for name, s := range map[string]*Service{"no option": selfService(true), "zero": selfService(true, WithAttachedRunLease(0)),
		"negative": selfService(true, WithAttachedRunLease(-time.Minute))} {
		if got := s.leased(attached); got.LeaseUntil != nil {
			t.Fatalf("%s: lease_until = %v", name, got.LeaseUntil)
		}
	}
	raw, err := json.Marshal(attached)
	if err != nil || strings.Contains(string(raw), "lease_until") {
		t.Fatalf("a run without a lease = %s (%v)", raw, err)
	}
	raw, err = json.Marshal(got)
	if err != nil || !strings.Contains(string(raw), `"lease_until":"2026-11-29T10:30:00Z"`) {
		t.Fatalf("a run with a lease = %s (%v)", raw, err)
	}
}
