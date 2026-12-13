package toolgw

import (
	"reflect"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestKillRegisterDeniesSuspendedTenant: once the publisher signs a suspended tenant's
// lifecycle entry into its snapshot, the gateway refuses the tenant's calls at its next poll, before any side
// effect: 403 with the class tenant_suspended, a deny at stage kill with the reason tenant_suspended and the
// entry's id as kill_id, counted as a kill hit; a dry run likewise; tenant B on the same gateway is untouched;
// the published resume lets the calls through again.
func TestKillRegisterDeniesSuspendedTenant(t *testing.T) {
	low := platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW
	h, ids := explainedHarness(t, newHarness(t, trustedUser(tenantA, principalA, low), platformPolicy(t)))
	f := newKillFabric(t)
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	body := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)
	if rec := post(t, h.gw, body); rec.Code != 200 {
		t.Fatalf("before the suspend: %d %s", rec.Code, rec.Body.String())
	}
	publish := func(state tenancy.TenantLifecycleState) {
		t.Helper()
		f.records.SetLifecycle(tenantA, state, f.clock.Now())
		if _, err := f.publisher.Publish(t.Context(), tenantA); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(1100 * time.Millisecond) // past half the 2 s TTL: the gateway re-polls
	}

	publish(tenancy.LifecycleSuspended)
	effects, hits := h.sideEffects(), counterValue(t, h.registry, "toolgw_kill_hits_total", nil)
	rec := post(t, h.gw, body)
	assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	want := map[string]string{"decision_id": ids.last(), "reason_class": "tenant_suspended", "reason_family": "-", "reason_code": "-"}
	if got := whyOf(t, rec); !reflect.DeepEqual(got, want) || ids.last() == "" {
		t.Fatalf("suspended body = %s, want %v", rec.Body.String(), want)
	}
	assertFacts(t, lastRecord(t, h), "denied", kill.ReasonTenantSuspended,
		DecisionFacts{Stage: StageKill, Reasons: []string{kill.ReasonTenantSuspended}, PrincipalType: "user", KillID: kill.LifecycleEntryID(tenantA)})
	assertErrorV1(t, post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if h.sideEffects() != effects {
		t.Fatalf("a suspended tenant's call reached the executor: %d -> %d", effects, h.sideEffects())
	}
	if got := counterValue(t, h.registry, "toolgw_kill_hits_total", nil); got != hits+2 {
		t.Fatalf("kill hits = %v, want %v", got, hits+2)
	}

	hb := newHarness(t, trustedUser(tenantB, principalA, low), platformPolicy(t))
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	envB := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	envB["tenant_id"] = tenantB
	if rec := post(t, hb.gw, invocation(envB, 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("tenant B refused by tenant A's suspension: %d %s", rec.Code, rec.Body.String())
	}

	publish(tenancy.LifecycleActive)
	if rec := post(t, h.gw, body); rec.Code != 200 {
		t.Fatalf("after the resume: %d %s", rec.Code, rec.Body.String())
	}
}
