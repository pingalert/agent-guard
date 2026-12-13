package contextfw

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"google.golang.org/protobuf/proto"
)

// snapshotChecker decides with kill.Evaluate over its records and records every subject; err set
// answers no decision. Its records may change between calls.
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

func (c *snapshotChecker) set(records ...kill.KillRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.records = records
}

// noKillGuard is a guard over a checker that never denies.
func noKillGuard() *kill.Guard {
	guard, err := kill.NewGuard(&snapshotChecker{})
	if err != nil {
		panic(err)
	}
	return guard
}

const (
	cfwKill      = "01999999-0000-7000-8000-0000000000f9"
	upstreamLink = "01999999-0000-7000-8000-0000000000a7"
	versionV     = "01999999-0000-7000-8000-0000000000b1"
	versionOther = "01999999-0000-7000-8000-0000000000b2"
)

func cfwLiveKill(scope kill.Scope, scopeID string) kill.KillRecord {
	return kill.KillRecord{ID: cfwKill, TenantID: tenantA, Scope: scope, ScopeID: scopeID, CreatedAt: time.Now().Add(-time.Minute).UTC()}
}

// killMediator is newTestMediator's mediator with the kill guard over checker (nil: no guard).
func killMediator(t *testing.T, authz Authorizer, src Source, checker kill.Checker, packOn bool) *Mediator {
	t.Helper()
	opts := []Option{WithPack(func(context.Context) bool { return packOn }), WithClock(func() time.Time { return fixedClock })}
	if checker != nil {
		guard, err := kill.NewGuard(checker)
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, WithKillGuard(guard))
	}
	return NewMediator(authz, src, opts...)
}

func wantKillDeny(t *testing.T, err error, reason string) {
	t.Helper()
	var deny *DenyError
	if !errors.As(err, &deny) || deny.Reason != reason || !errors.Is(err, ErrDenied) || !errors.Is(err, kill.ErrKilled) {
		t.Fatalf("err = %v, want a *DenyError %s matching ErrDenied and kill.ErrKilled", err, reason)
	}
}

// TestMediatorKillGuard: Retrieve checks the kill switch before the control plane and the
// source, and Deliver checks it again before the scans, the destination guard and the sink; the subject
// is the envelope's (agent principal, version label, capability, purpose, delegation chain); a guard that
// cannot decide, or none, is ErrUnavailable once the pack is on.
func TestMediatorKillGuard(t *testing.T) {
	ctx := tenantCtx(t, tenantA)
	dest := allowAuth().Destination
	type env struct {
		authz   *fakeAuthz
		src     *fakeSource
		guard   *countingGuard
		scanner *countingScanner
		sink    *recordingSink
		checker *snapshotChecker
		m       *Mediator
	}
	setup := func(t *testing.T, records ...kill.KillRecord) env {
		t.Helper()
		e := env{authz: &fakeAuthz{auth: allowAuth()}, src: &fakeSource{chunks: []RawChunk{benignChunk()}}, guard: &countingGuard{},
			scanner: &countingScanner{}, sink: &recordingSink{}, checker: &snapshotChecker{records: records}}
		withHooks(t, e.guard)
		if err := RegisterInjectionScanner(e.scanner); err != nil {
			t.Fatal(err)
		}
		e.m = killMediator(t, e.authz, e.src, e.checker, true)
		return e
	}
	refusedRetrieve := func(t *testing.T, e env, envelope *platformv1.ActionEnvelopeV1, reason string) {
		t.Helper()
		before := proto.Clone(envelope)
		got, err := e.m.Retrieve(ctx, baseRequest(), envelope)
		wantKillDeny(t, err, reason)
		if len(got.Chunks) != 0 || e.authz.calls != 0 || e.src.calls != 0 || !proto.Equal(before, envelope) {
			t.Fatalf("refused Retrieve: chunks=%d authz=%d source=%d envelope changed=%v", len(got.Chunks), e.authz.calls, e.src.calls, !proto.Equal(before, envelope))
		}
	}

	t.Run("1 no kill", func(t *testing.T) {
		e := setup(t)
		envelope := testEnvelope(tenantA)
		got, err := e.m.Retrieve(ctx, baseRequest(), envelope)
		if err != nil {
			t.Fatal(err)
		}
		if err = e.m.Deliver(ctx, envelope, got, dest, e.sink); err != nil || e.sink.calls != 1 {
			t.Fatalf("Deliver = %v, sink calls %d", err, e.sink.calls)
		}
	})
	t.Run("2 agent kill on the principal", func(t *testing.T) {
		e := setup(t, cfwLiveKill(kill.ScopeAgent, principalA))
		refusedRetrieve(t, e, testEnvelope(tenantA), kill.ReasonKillSwitch)
	})
	t.Run("3 Deliver re-checks", func(t *testing.T) {
		e := setup(t)
		envelope := testEnvelope(tenantA)
		got, err := e.m.Retrieve(ctx, baseRequest(), envelope)
		if err != nil {
			t.Fatal(err)
		}
		scans := e.scanner.calls
		e.checker.set(cfwLiveKill(kill.ScopeAgent, principalA))
		wantKillDeny(t, e.m.Deliver(ctx, envelope, got, dest, e.sink), kill.ReasonKillSwitch)
		if e.scanner.calls != scans || e.guard.calls != 0 || e.sink.calls != 0 {
			t.Fatalf("refused Deliver reached scans=%d guard=%d sink=%d", e.scanner.calls-scans, e.guard.calls, e.sink.calls)
		}
	})
	t.Run("4 killed delegation link", func(t *testing.T) {
		e := setup(t, cfwLiveKill(kill.ScopeAgent, upstreamLink))
		envelope := testEnvelope(tenantA)
		envelope.DelegationChain = []*platformv1.PrincipalRefV1{{Id: upstreamLink, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT}}
		refusedRetrieve(t, e, envelope, kill.ReasonKilledUpstream)
	})
	t.Run("5 tool kill", func(t *testing.T) {
		e := setup(t, cfwLiveKill(kill.ScopeTool, "context.retrieve"))
		refusedRetrieve(t, e, testEnvelope(tenantA), kill.ReasonKillSwitch)
		other := setup(t, cfwLiveKill(kill.ScopeTool, "github.pr.merge"))
		if _, err := other.m.Retrieve(ctx, baseRequest(), testEnvelope(tenantA)); err != nil {
			t.Fatalf("kill of another capability refused: %v", err)
		}
	})
	t.Run("6 version label", func(t *testing.T) {
		labelled := func() *platformv1.ActionEnvelopeV1 {
			envelope := testEnvelope(tenantA)
			envelope.Labels = map[string]string{"agent_version_id": versionV}
			return envelope
		}
		e := setup(t, cfwLiveKill(kill.ScopeAgentVersion, versionV))
		refusedRetrieve(t, e, labelled(), kill.ReasonKillSwitch)
		other := setup(t, cfwLiveKill(kill.ScopeAgentVersion, versionOther))
		if _, err := other.m.Retrieve(ctx, baseRequest(), labelled()); err != nil {
			t.Fatalf("unowned kill of another version refused: %v", err)
		}
	})
	t.Run("7 checker error", func(t *testing.T) {
		e := setup(t)
		envelope := testEnvelope(tenantA)
		got, err := e.m.Retrieve(ctx, baseRequest(), envelope)
		if err != nil {
			t.Fatal(err)
		}
		calls := e.authz.calls
		e.checker.err = errors.New("kills unreadable")
		if _, err = e.m.Retrieve(ctx, baseRequest(), testEnvelope(tenantA)); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrDenied) || e.authz.calls != calls {
			t.Fatalf("Retrieve = %v, authz calls %d; want ErrUnavailable before the authorizer", err, e.authz.calls-calls)
		}
		if err = e.m.Deliver(ctx, envelope, got, dest, e.sink); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrDenied) || e.sink.calls != 0 {
			t.Fatalf("Deliver = %v, sink calls %d; want ErrUnavailable", err, e.sink.calls)
		}
	})
	t.Run("8 no guard, pack on", func(t *testing.T) {
		e := setup(t)
		envelope := testEnvelope(tenantA)
		got, err := e.m.Retrieve(ctx, baseRequest(), envelope)
		if err != nil {
			t.Fatal(err)
		}
		calls := e.authz.calls
		bare := killMediator(t, e.authz, e.src, nil, true)
		if _, err = bare.Retrieve(ctx, baseRequest(), testEnvelope(tenantA)); !errors.Is(err, ErrUnavailable) || e.authz.calls != calls {
			t.Fatalf("Retrieve without a guard = %v, authz calls %d", err, e.authz.calls-calls)
		}
		if err = bare.Deliver(ctx, envelope, got, dest, e.sink); !errors.Is(err, ErrUnavailable) || e.sink.calls != 0 {
			t.Fatalf("Deliver without a guard = %v, sink calls %d", err, e.sink.calls)
		}
	})
	t.Run("9 pack off, no guard", func(t *testing.T) {
		e := setup(t)
		bare := killMediator(t, e.authz, e.src, nil, false)
		if _, err := bare.Retrieve(ctx, baseRequest(), testEnvelope(tenantA)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("pack off = %v, want ErrNotFound", err)
		}
	})
}
