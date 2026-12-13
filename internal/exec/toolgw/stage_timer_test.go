package toolgw

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/prometheus/client_golang/prometheus"
)

// oneSecondClock is the injected clock: every read advances it one second, so each stage lasts exactly one
// second (its enter read to the next read) and the histogram sums are deterministic.
type oneSecondClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *oneSecondClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(time.Second)
	return c.at
}

// stageSamples reads toolgw_stage_duration_seconds: the sample count and sum per stage label, and fails
// when a series carries any label but stage.
func stageSamples(t *testing.T, reg *prometheus.Registry) (counts map[string]uint64, sums map[string]float64) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	counts, sums = map[string]uint64{}, map[string]float64{}
	for _, f := range families {
		if f.GetName() != "toolgw_stage_duration_seconds" {
			continue
		}
		for _, m := range f.GetMetric() {
			if len(m.GetLabel()) != 1 || m.GetLabel()[0].GetName() != "stage" {
				t.Fatalf("stage histogram labels = %v, want only stage", m.GetLabel())
			}
			stage := m.GetLabel()[0].GetValue()
			counts[stage], sums[stage] = m.GetHistogram().GetSampleCount(), m.GetHistogram().GetSampleSum()
		}
	}
	return counts, sums
}

func wantStages(t *testing.T, reg *prometheus.Registry, want []string) {
	t.Helper()
	counts, sums := stageSamples(t, reg)
	got := map[string]uint64{}
	for _, stage := range want {
		got[stage] = 1
		if sums[stage] != 1 {
			t.Errorf("stage %s sum = %v seconds, want 1 (one clock step)", stage, sums[stage])
		}
	}
	if !reflect.DeepEqual(counts, got) {
		t.Fatalf("stages observed = %v, want exactly %v once each", counts, want)
	}
}

// TestStageHistogramObservesEveryStageOnce: an allowed live call observes each of the 19 stages exactly
// once, in the closed set, with no label but stage.
func TestStageHistogramObservesEveryStageOnce(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	h.gw.now = (&oneSecondClock{}).now
	if rec := post(t, h.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if len(latencyStages) != 19 {
		t.Fatalf("latencyStages has %d entries, want 19", len(latencyStages))
	}
	wantStages(t, h.registry, latencyStages)
}

// TestStageHistogramDenyObservesReachedStagesOnly: a call denied or failed at stage N observes the stages
// it entered up to and including N, once each, and no later stage.
func TestStageHistogramDenyObservesReachedStagesOnly(t *testing.T) {
	merge := map[string]any{"owner": "acme", "repo": "platform", "pull_number": 42}
	low := trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW)
	cases := []struct {
		name   string
		env    map[string]any
		args   any
		setup  func(*harness)
		status int
		last   string
	}{
		{"pack_off", envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(h *harness) { h.gw.pack = func(context.Context) bool { return false } }, 404, latPack},
		{"no_capability", envelopeDoc("slack.chat.post_message", "staging", "RISK_LEVEL_V1_LOW"), readArgs, nil, 403, latCapability},
		{"policy_deny", envelopeDoc("github.pr.merge", "prod-saas", "RISK_LEVEL_V1_LOW"), merge, nil, 403, latPolicy},
		{"kill_switch", envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(*harness) { _ = RegisterKillPoller(killAll{}) }, 403, latKill},
		{"observe_veto", envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(*harness) { _ = RegisterObserveGate(observeDeny{}) }, 403, latObserve},
		{"pre_execute_audit_down", envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), readArgs, func(h *harness) { h.recorder.failAllow = true }, 503, latAudit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, low, platformPolicy(t))
			h.gw.now = (&oneSecondClock{}).now
			if tc.setup != nil {
				tc.setup(h)
			}
			if rec := post(t, h.gw, invocation(tc.env, 1, tc.args, false)); rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			idx := -1
			for i, stage := range latencyStages {
				if stage == tc.last {
					idx = i
				}
			}
			wantStages(t, h.registry, latencyStages[:idx+1])
		})
	}

	t.Run("unauthenticated", func(t *testing.T) {
		h := newHarness(t, low, platformPolicy(t))
		reg := prometheus.NewRegistry()
		gw, err := New(Options{Authenticator: RejectAll{}, Capabilities: h.caps, Policy: platformPolicy(t), Recorder: h.recorder,
			PackEnabled: func(context.Context) bool { return true }, Registerer: reg, Logger: quietLogger(), Clock: (&oneSecondClock{}).now})
		if err != nil {
			t.Fatal(err)
		}
		if rec := post(t, gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)); rec.Code != 401 {
			t.Fatalf("status = %d", rec.Code)
		}
		wantStages(t, reg, []string{latAuthn})
	})
}

// TestStageTimerWithoutRegistryIsInert: a gateway with no Registerer has no metrics and no timer; the call
// still runs and nothing panics.
func TestStageTimerWithoutRegistryIsInert(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	gw, err := New(Options{Authenticator: h.gw.auth, Capabilities: h.caps, Policy: platformPolicy(t), Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if rec := post(t, gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)); rec.Code != 200 {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var nilTimer *stageTimer
	nilTimer.enter(latAuthn)
	nilTimer.finish()
}

// TestStageDropsUnknownStage: the stage label is a closed set; a name outside it is not recorded, so no
// tenant, tool or capability name can ever become a series.
func TestStageDropsUnknownStage(t *testing.T) {
	reg := prometheus.NewRegistry()
	m, err := newMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	m.stage(tenantA, time.Second)
	m.stage("dataset.read", time.Second)
	m.stage(latAuthn, time.Second)
	counts, _ := stageSamples(t, reg)
	if !reflect.DeepEqual(counts, map[string]uint64{latAuthn: 1}) {
		t.Fatalf("stages = %v, want only authn", counts)
	}
}
