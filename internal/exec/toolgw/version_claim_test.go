package toolgw

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// unit tests: a version the caller's SVID proves decides the kill stage and is the call's
// version label, on the in-memory harness and the real signed-snapshot kill poller (no Docker).

// versionedSVID is the verified identity of one version of agent in tenant, trust domain td.
func versionedSVID(td, tenant, agent, version string) *wim.Identity {
	return &wim.Identity{Workload: wim.WorkloadID{TenantID: tenant, AgentID: agent, AgentVersionID: version},
		SPIFFEID: "spiffe://" + td + "/tenant/" + tenant + "/agent/" + agent + "/version/" + version}
}

// TestKillUsesProvenVersion (F9-F13): with an owned kill of agentVersionA2 live, a call whose SVID
// proves agentVersionA executes, with or without a label; one whose SVID proves agentVersionA2 is
// kill_switch whatever its label says, and its row names agentVersionA2; an SVID that proves no
// version, no verified identity, or a versioned SVID of another agent or tenant is version_unproven as
// before; an agent kill still stops a proven version.
func TestKillUsesProvenVersion(t *testing.T) {
	f := newKillFabric(t)
	h := newHarness(t, trustedAgent(tenantA, agentA), allowAllPolicy())
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	hits := func() float64 { return counterValue(t, h.registry, "toolgw_kill_hits_total", nil) }
	call := func(step, label string, id *wim.Identity, wantCode int, wantDelta float64) {
		t.Helper()
		env := agentEnvelope(agentA, label)
		env["idempotency_key"] = "proven-" + step
		before := hits()
		rec := postToken(t, h, invocation(env, 1, readArgs, false), id)
		if rec.Code != wantCode || hits()-before != wantDelta {
			t.Fatalf("%s: status %d, kill-hits delta %v; want %d and %v (%s)", step, rec.Code, hits()-before, wantCode, wantDelta, rec.Body.String())
		}
		if wantCode == http.StatusForbidden {
			assertErrorV1(t, rec, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		}
	}
	killV := f.engageVersion(t, tenantA, agentVersionA2, agentA)
	f.clock.Advance(1100 * time.Millisecond) // past half the 2s TTL: the gateway re-polls
	proven := versionedSVID("example.org", tenantA, agentA, agentVersionA)
	provenKilled := versionedSVID("example.org", tenantA, agentA, agentVersionA2)
	switchFacts := DecisionFacts{Stage: StageKill, Reasons: []string{kill.ReasonKillSwitch}, PrincipalType: "agent", KillID: killV}
	unproven := DecisionFacts{Stage: StageKill, Reasons: []string{ReasonVersionUnproven}, PrincipalType: "agent", KillID: killV}

	// 1. Another proven version executes: the kill names agentVersionA2 only.
	call("1-label", agentVersionA, proven, http.StatusOK, 0)
	call("1-no-label", "", proven, http.StatusOK, 0)
	if got := lastRecord(t, h); got.AgentVersionID != agentVersionA {
		t.Fatalf("1: row version %q, want the proven %q", got.AgentVersionID, agentVersionA)
	}

	// 2. The proven killed version is kill_switch whatever the label says; the row names it.
	call("2-other-label", agentVersionA, provenKilled, http.StatusForbidden, 1)
	got := lastRecord(t, h)
	assertFacts(t, got, "denied", kill.ReasonKillSwitch, switchFacts)
	if got.AgentVersionID != agentVersionA2 {
		t.Fatalf("2: row version %q, want the proven %q", got.AgentVersionID, agentVersionA2)
	}
	call("2-no-label", "", provenKilled, http.StatusForbidden, 1)
	assertFacts(t, lastRecord(t, h), "denied", kill.ReasonKillSwitch, switchFacts)

	// 3. Nothing proven: version_unproven, as before.
	for name, id := range map[string]*wim.Identity{
		"3-unversioned-svid":  svid("example.org", tenantA, agentA),
		"3-no-identity":       nil,
		"3-other-agent-svid":  versionedSVID("example.org", tenantA, agentB, agentVersionA),
		"3-other-tenant-svid": versionedSVID("example.org", tenantB, agentA, agentVersionA),
	} {
		call(name, agentVersionA, id, http.StatusForbidden, 1)
		assertFacts(t, lastRecord(t, h), "denied", ReasonVersionUnproven, unproven)
	}

	// 4. An agent kill still stops a proven version.
	killA := f.engage(t, tenantA, kill.ScopeAgent, agentA)
	f.clock.Advance(1100 * time.Millisecond)
	call("4-agent-kill", agentVersionA, proven, http.StatusForbidden, 1)
	assertFacts(t, lastRecord(t, h), "denied", kill.ReasonKillSwitch,
		DecisionFacts{Stage: StageKill, Reasons: []string{kill.ReasonKillSwitch}, PrincipalType: "agent", KillID: killA})
}

// TestProvenVersionLabel (F14-F18, F22): with the run-token stage absent and installed without a
// keyring, a proven version is set as the missing label, a matching label passes, and a label naming
// another version is 403 workload_identity_version_mismatch at stage run_token (counted, its row naming
// the proven version, the run taint not read); an SVID that proves no version, and a versioned SVID of
// another tenant or of another agent of the tenant, leave the label alone.
func TestProvenVersionLabel(t *testing.T) {
	counts := runTokenCounts(t)
	for _, installed := range []bool{false, true} {
		name := "stage absent"
		if installed {
			name = "stage without keyring"
			installRunTokenForTest(t, RunTokenHook{})
		}
		key := func(step string) string { return "proven-label-" + name[:5] + "-" + step }
		reader := &fakeRunReader{}
		installRunTaintForTest(t, RunTaintHook{Reader: reader})
		h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{}, 0)
		id := versionedSVID("example.org", tenantA, historyAgent, tokenVersion)

		for step, labels := range map[string]map[string]any{"missing": nil, "same": {AgentVersionLabel: tokenVersion}} {
			rec := postToken(t, h, runTaintCall(key(step), labels, true), id)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s, %s label: status %d %s", name, step, rec.Code, rec.Body.String())
			}
			got := lastRecord(t, h)
			if got.AgentVersionID != tokenVersion {
				t.Fatalf("%s, %s label: row version %q", name, step, got.AgentVersionID)
			}
			if in := storedInput(t, got); in.Labels[AgentVersionLabel] != tokenVersion {
				t.Fatalf("%s, %s label: policy input labels %v", name, step, in.Labels)
			}
		}

		before := counts(runTokenVersionMismatch)
		assertErrorV1(t, postToken(t, h, runTaintCall(key("other"), withRun(map[string]any{AgentVersionLabel: tokenOtherVersion}), true), id),
			http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		got := lastRecord(t, h)
		assertFacts(t, got, "denied", ReasonVersionMismatch, DecisionFacts{Stage: StageRunToken, Reasons: []string{ReasonVersionMismatch}, PrincipalType: "agent"})
		if got.AgentVersionID != tokenVersion {
			t.Fatalf("%s: mismatch row version %q, want the proven %q", name, got.AgentVersionID, tokenVersion)
		}
		if reads := reader.calls(); len(reads) != 0 {
			t.Fatalf("%s: the run taint was read: %v", name, reads)
		}
		if counts(runTokenVersionMismatch) != before+1 {
			t.Fatalf("%s: version_mismatch not counted", name)
		}

		rec := postToken(t, h, runTaintCall(key("unversioned"), map[string]any{AgentVersionLabel: tokenOtherVersion}, true), svid("example.org", tenantA, historyAgent))
		if rec.Code != http.StatusOK || lastRecord(t, h).AgentVersionID != tokenOtherVersion {
			t.Fatalf("%s: unversioned SVID: status %d, row version %q", name, rec.Code, lastRecord(t, h).AgentVersionID)
		}

		// F22: a versioned SVID of another tenant, or of another agent of the tenant, proves nothing on the
		// label path either.
		for step, other := range map[string]*wim.Identity{
			"other-tenant-svid": versionedSVID("example.org", tenantB, historyAgent, tokenVersion),
			"other-agent-svid":  versionedSVID("example.org", tenantA, agentA, tokenVersion),
		} {
			before := counts(runTokenVersionMismatch)
			rec := postToken(t, h, runTaintCall(key(step), map[string]any{AgentVersionLabel: tokenOtherVersion}, true), other)
			if got := lastRecord(t, h); rec.Code != http.StatusOK || got.Reason == ReasonVersionMismatch || got.AgentVersionID != tokenOtherVersion {
				t.Fatalf("%s, %s: status %d, reason %q, row version %q; want 200 naming the label's %q", name, step, rec.Code, got.Reason, got.AgentVersionID, tokenOtherVersion)
			}
			if counts(runTokenVersionMismatch) != before {
				t.Fatalf("%s, %s: version_mismatch counted", name, step)
			}
		}
	}
}

// versionKillOnRecheck is the shared guard over the kill fabric's poller (InstallKillPoller's hook); before
// its second decision, the re-check, it engages an owned kill of agentVersionA2 and advances the fabric's
// fake clock past half the 2s TTL: a kill the gateway sees only while the call is in the later gates.
type versionKillOnRecheck struct {
	t      *testing.T
	f      *killFabric
	inner  SharedKillPoller
	seen   atomic.Int32
	killID string
}

func (k *versionKillOnRecheck) Denied(ctx context.Context, call Call) (bool, error) {
	if k.seen.Add(1) == 2 {
		k.killID = k.f.engageVersion(k.t, tenantA, agentVersionA2, agentA)
		k.f.clock.Advance(1100 * time.Millisecond) // the gateway re-polls; no sleep
	}
	return k.inner.Denied(ctx, call)
}

// TestKillRecheckUsesProvenVersion (F23, re-check): the re-check evaluates the proven version
// too, although the call's AgentVersionID is still the label's, here none. With an owned kill of
// agentVersionA2 engaged only while the call is in the later gates (a fresh fabric per case), a call whose
// SVID proves agentVersionA2 is 403 kill_switch at the re-check, its row naming agentVersionA2 and the
// kill, and a call whose SVID proves agentVersionA executes; the hook is asked twice for each.
func TestKillRecheckUsesProvenVersion(t *testing.T) {
	for _, tc := range []struct {
		name     string
		version  string
		wantCode int
	}{
		{"killed version", agentVersionA2, http.StatusForbidden},
		{"other version", agentVersionA, http.StatusOK},
	} {
		f := newKillFabric(t)
		h := newHarness(t, trustedAgent(tenantA, agentA), allowAllPolicy())
		guard, err := kill.NewGuard(f.poller)
		if err != nil {
			t.Fatal(err)
		}
		hook := &versionKillOnRecheck{t: t, f: f, inner: SharedKillPoller{Guard: guard}}
		if err = RegisterKillPoller(hook); err != nil {
			t.Fatal(err)
		}
		env := agentEnvelope(agentA, "") // no label: the call's AgentVersionID stays empty
		env["idempotency_key"] = "proven-recheck-" + tc.version
		rec := postToken(t, h, invocation(env, 1, readArgs, false), versionedSVID("example.org", tenantA, agentA, tc.version))
		if rec.Code != tc.wantCode || hook.seen.Load() != 2 {
			t.Fatalf("%s: status %d, kill hook asked %d times; want %d and 2, the kill stage and the re-check (%s)",
				tc.name, rec.Code, hook.seen.Load(), tc.wantCode, rec.Body.String())
		}
		got := lastRecord(t, h)
		if got.AgentVersionID != tc.version {
			t.Fatalf("%s: row version %q, want the proven %q", tc.name, got.AgentVersionID, tc.version)
		}
		if tc.wantCode == http.StatusForbidden {
			assertErrorV1(t, rec, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
			assertFacts(t, got, "denied", kill.ReasonKillSwitch,
				DecisionFacts{Stage: StageKill, Reasons: []string{kill.ReasonKillSwitch}, PrincipalType: "agent", KillID: hook.killID})
			if h.sideEffects() != 0 {
				t.Fatalf("%s: side effects %d", tc.name, h.sideEffects())
			}
		}
	}
}

// TestProvenVersionRunToken (F15, F19): a versioned SVID holds its agent's run token (cnf names the
// agent); a token of a run of another version than the SVID proves is run_token_label_mismatch; a
// versioned SVID of another trust domain is run_token_not_holder.
func TestProvenVersionRunToken(t *testing.T) {
	kit := newRunTokenKit(t)
	counts := runTokenCounts(t)
	installRunTokenForTest(t, RunTokenHook{Verifier: kit.verifier})
	installRunTaintForTest(t, RunTaintHook{Reader: &fakeRunReader{}})
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{}, 0)
	token := kit.token(t, tenantA, historyAgent, historyRun) // version tokenVersion

	before := counts(runTokenVerified)
	rec := postToken(t, h, runTaintCall("proven-rt-own", nil, true), versionedSVID("example.org", tenantA, historyAgent, tokenVersion), token)
	if rec.Code != http.StatusOK || counts(runTokenVerified) != before+1 {
		t.Fatalf("the token's own version: status %d %s", rec.Code, rec.Body.String())
	}
	if got := lastRecord(t, h); got.AgentRunID != historyRun || got.AgentVersionID != tokenVersion {
		t.Fatalf("row run %q version %q", got.AgentRunID, got.AgentVersionID)
	}

	for _, tc := range []struct {
		key    string
		id     *wim.Identity
		reason string
	}{
		{"proven-rt-other-version", versionedSVID("example.org", tenantA, historyAgent, tokenOtherVersion), ReasonRunTokenLabelMismatch},
		{"proven-rt-other-domain", versionedSVID("other.example", tenantA, historyAgent, tokenVersion), ReasonRunJWSNotHolder},
	} {
		assertErrorV1(t, postToken(t, h, runTaintCall(tc.key, nil, true), tc.id, token), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		assertFacts(t, lastRecord(t, h), "denied", tc.reason, DecisionFacts{Stage: StageRunToken, Reasons: []string{tc.reason}, PrincipalType: "agent"})
	}
}
