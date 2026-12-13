package kill

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestLifecycleEntry: a tenant's lifecycle entry is a valid tenant-scope entry of that tenant
// only, with a stable id derived from the tenant alone (its known answer pinned: a cross-release contract,
// spec), in another domain than every kill id, the fixed lifecycle principal, the reason tenant_suspended, no
// expiry and created at the state change; it signs and verifies in the tenant's snapshot.
func TestLifecycleEntry(t *testing.T) {
	since := t0.Add(-time.Minute)
	e := LifecycleEntry(tenantA, since.In(time.FixedZone("x", 3600)))
	want := KillRecord{ID: LifecycleEntryID(tenantA), TenantID: tenantA, Scope: ScopeTenant, ScopeID: tenantA,
		Reason: "tenant_suspended", ActorPrincipalID: "00000000-0000-7000-8000-000000004179", CreatedAt: since}
	if e.ID != want.ID || e.TenantID != want.TenantID || e.Scope != want.Scope || e.ScopeID != want.ScopeID || e.Reason != want.Reason ||
		e.ActorPrincipalID != want.ActorPrincipalID || !e.CreatedAt.Equal(since) || e.CreatedAt.Location() != time.UTC || e.ExpiresAt != nil || e.AgentID != "" {
		t.Fatalf("entry = %+v, want %+v", e, want)
	}
	if err := e.Validate(tenantA); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if err := e.Validate(tenantB); err == nil {
		t.Fatal("tenant A's entry validates in tenant B's snapshot")
	}
	if LifecycleEntryID(tenantA) != LifecycleEntryID(tenantA) || LifecycleEntryID(tenantA) == LifecycleEntryID(tenantB) {
		t.Fatal("entry id is not stable per tenant or not distinct across tenants")
	}
	if !uuidV7.MatchString(LifecycleEntryID(tenantA)) {
		t.Fatalf("entry id %s is not UUIDv7-shaped", LifecycleEntryID(tenantA))
	}
	if got := LifecycleEntryID(tenantA); got != "f7d38ed5-d277-7df2-94f7-b5651d33e8b8" {
		t.Fatalf("LifecycleEntryID(%s) = %s, want the known answer f7d38ed5-d277-7df2-94f7-b5651d33e8b8", tenantA, got)
	}
	for _, key := range []string{"", "tenant_suspended", tenantA, "ent-harness/kill/tenant-lifecycle/v1:" + tenantA} {
		if KillID(tenantA, key) == LifecycleEntryID(tenantA) {
			t.Fatalf("KillID(%q) equals the lifecycle entry id", key)
		}
	}
	signer, verifier := testKey(t, "kill-test-1")
	snap, err := signer.Sign(KillSnapshotV1{Schema: SnapshotSchema, TenantID: tenantA, Version: 1, IssuedAt: t0, TTLSeconds: 2, Entries: []KillRecord{e}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	got, err := verifier.Verify(raw, tenantA)
	if err != nil || len(got.Entries) != 1 || got.Entries[0].ID != e.ID {
		t.Fatalf("verify = %+v %v", got, err)
	}
}

// TestEvaluateTenantSuspended: the lifecycle entry denies every subject of its tenant at
// scope tenant with Suspended set and its id; a more specific kill and a kill of the tenant itself are
// reported before it, whatever the entry order; a tenant kill that is not the entry is never Suspended; the
// guard names the refusal tenant_suspended.
func TestEvaluateTenantSuspended(t *testing.T) {
	entry := LifecycleEntry(tenantA, t0.Add(-time.Minute))
	snap := func(entries ...KillRecord) KillSnapshotV1 { return KillSnapshotV1{TenantID: tenantA, Entries: entries} }
	subject := Subject{TenantID: tenantA, AgentID: agentA, AgentVersionID: agentVersionA, Tool: "dataset.read", Purpose: "support.triage"}

	d := Evaluate(snap(entry), subject, t0)
	if !d.Denied || !d.Suspended || d.Scope != ScopeTenant || d.KillID != entry.ID || d.Unidentified || d.Upstream || d.Unproven {
		t.Fatalf("suspended tenant = %+v", d)
	}
	user := Subject{TenantID: tenantA, Tool: "dataset.read", Purpose: "support.triage"}
	if d := Evaluate(snap(entry), user, t0); !d.Denied || !d.Suspended {
		t.Fatalf("suspended tenant, user caller = %+v", d)
	}
	agentKill := KillRecord{ID: newTestID(), TenantID: tenantA, Scope: ScopeAgent, ScopeID: agentA, Reason: "r", ActorPrincipalID: operatorID, CreatedAt: t0.Add(-time.Hour)}
	if d := Evaluate(snap(entry, agentKill), subject, t0); !d.Denied || d.Suspended || d.Scope != ScopeAgent || d.KillID != agentKill.ID {
		t.Fatalf("agent kill and suspension = %+v, want the agent kill", d)
	}
	tenantKill := KillRecord{ID: newTestID(), TenantID: tenantA, Scope: ScopeTenant, ScopeID: tenantA, Reason: "tenant_suspended", ActorPrincipalID: operatorID, CreatedAt: t0.Add(-time.Hour)}
	for name, entries := range map[string][]KillRecord{"entry first": {entry, tenantKill}, "kill first": {tenantKill, entry}} {
		if d := Evaluate(snap(entries...), subject, t0); !d.Denied || d.Suspended || d.Scope != ScopeTenant || d.KillID != tenantKill.ID {
			t.Fatalf("%s: tenant kill and suspension = %+v, want the tenant kill", name, d)
		}
	}
	if d := Evaluate(snap(tenantKill), subject, t0); !d.Denied || d.Suspended {
		t.Fatalf("a tenant kill with the reason text is Suspended: %+v", d)
	}
	if d := Evaluate(snap(), subject, t0); d.Denied {
		t.Fatalf("no entry = %+v", d)
	}

	guard, err := NewGuard(&fixedChecker{decision: Evaluate(snap(entry), subject, t0)})
	if err != nil {
		t.Fatal(err)
	}
	var denied *DeniedError
	if err := guard.Check(boundTo(t, tenantA), subject); !errors.As(err, &denied) || !errors.Is(err, ErrKilled) ||
		denied.Reason != ReasonTenantSuspended || denied.KillID != entry.ID || denied.Scope != ScopeTenant {
		t.Fatalf("guard = %v (%+v), want tenant_suspended", err, denied)
	}
	if ReasonOf(Decision{Denied: true, Scope: ScopeTenant, KillID: entry.ID, Suspended: true}) != "tenant_suspended" {
		t.Fatal("ReasonOf does not name a suspension tenant_suspended")
	}
}

// TestMemoryRecordsLifecycle: the in-memory record store gives a tenant that is not active
// its lifecycle entry in every snapshot, the gateway's poller then refuses the tenant's calls
// tenant_suspended, another tenant is untouched, and setting the tenant active again removes the entry.
func TestMemoryRecordsLifecycle(t *testing.T) {
	signer, verifier := testKey(t, "kill-test-1")
	clock := newClock(t0)
	records := NewMemoryRecords(tenantA, tenantB)
	primary, fb := newMem(), newMem()
	pub := newTestPublisher(t, records, primary, fb, signer, verifier, clock)
	ctx := context.Background()
	gw := newTestPoller(t, primary, fb, verifier, 2*time.Second, clock)
	guard, err := NewGuard(gw)
	if err != nil {
		t.Fatal(err)
	}
	subjectOf := func(tenant string) Subject {
		return Subject{TenantID: tenant, Tool: "dataset.read", Purpose: "support.triage"}
	}
	publish := func(step string) {
		t.Helper()
		if _, err := pub.HeartbeatOnce(ctx); err != nil {
			t.Fatalf("%s: heartbeat: %v", step, err)
		}
		clock.Advance(1100 * time.Millisecond) // past half the TTL: the poller re-polls
	}
	publish("active")
	if err := guard.Check(boundTo(t, tenantA), subjectOf(tenantA)); err != nil {
		t.Fatalf("active tenant refused: %v", err)
	}
	for _, state := range []tenancy.TenantLifecycleState{tenancy.LifecycleSuspended, tenancy.LifecycleOffboarding} {
		records.SetLifecycle(tenantA, state, t0)
		publish(string(state))
		snap, err := pub.Current(ctx, tenantA)
		if err != nil || len(snap.Entries) != 1 || snap.Entries[0].ID != LifecycleEntryID(tenantA) {
			t.Fatalf("%s: snapshot = %+v %v", state, snap, err)
		}
		var denied *DeniedError
		if err := guard.Check(boundTo(t, tenantA), subjectOf(tenantA)); !errors.As(err, &denied) || denied.Reason != ReasonTenantSuspended {
			t.Fatalf("%s: tenant A = %v, want tenant_suspended", state, err)
		}
		if err := guard.Check(boundTo(t, tenantB), subjectOf(tenantB)); err != nil {
			t.Fatalf("%s: tenant B refused: %v", state, err)
		}
		if snap, err := pub.Current(ctx, tenantB); err != nil || len(snap.Entries) != 0 {
			t.Fatalf("%s: tenant B snapshot = %+v %v", state, snap, err)
		}
	}
	records.SetLifecycle(tenantA, tenancy.LifecycleActive, t0.Add(time.Minute))
	publish("resumed")
	if snap, err := pub.Current(ctx, tenantA); err != nil || len(snap.Entries) != 0 {
		t.Fatalf("resumed: snapshot = %+v %v", snap, err)
	}
	if err := guard.Check(boundTo(t, tenantA), subjectOf(tenantA)); err != nil {
		t.Fatalf("resumed tenant refused: %v", err)
	}
}

// TestAdmitTxFailsClosed: without a transaction, without a tenant on ctx, or with another tenant
// on ctx than the one named, admission cannot decide.
func TestAdmitTxFailsClosed(t *testing.T) {
	for name, ctx := range map[string]context.Context{"no tenant": context.Background(), "other tenant": boundTo(t, tenantB), "bound": boundTo(t, tenantA)} {
		if err := AdmitTx(ctx, nil, tenantA); !errors.Is(err, ErrGuardUnavailable) || errors.Is(err, ErrKilled) {
			t.Fatalf("%s, no tx: %v, want ErrGuardUnavailable", name, err)
		}
	}
	if err := AdmitTx(boundTo(t, tenantA), nil, ""); !errors.Is(err, ErrGuardUnavailable) {
		t.Fatalf("no tenant named: %v", err)
	}
}
