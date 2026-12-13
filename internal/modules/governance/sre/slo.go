package sre

import "github.com/prometheus/client_golang/prometheus"

// SLO metric names. deploy/grafana/p5-agent-sre.json and deploy/alerts/p5-agent-sre.yaml
// reference these exact strings. There is deliberately no hand-maintained MetricNames()/
// MetricLabels() list any more: a first attempt at the dashboard/
// alert drift test compared the deploy artifacts against such a list instead of against
// what NewMetrics actually registers, so a collector silently dropped from — or a label
// silently added to — the registration in NewMetrics went undetected as long as the
// separate list was not updated to match. TestMetricNamesMatchDeployArtifacts
// (runaway_test.go) instead builds a real prometheus.Registry, calls NewMetrics(reg), and
// reads the registered metric/label names back from reg.Gather(), so the two can never
// silently drift apart structurally.
const (
	MetricAvailabilityRatio      = "agp_sre_availability_ratio"
	MetricMeanTimeToKillMillis   = "agp_sre_mttk_ms"
	MetricKillRecommendPrecision = "agp_sre_kill_recommend_precision"
)

// MetricLabelOrgID and MetricLabelReason are the only two labels any collector NewMetrics
// registers carries (spec "bounded attributes org_id hashed and no raw tenant labels": no
// per-agent or per-run label exists anywhere in this pack, which would be unbounded
// cardinality).
const (
	MetricLabelOrgID  = "org_id"
	MetricLabelReason = "reason"
)

// SLO is one service-level objective this pack tracks (spec "SLOs ... as availability,
// mttk_ms, kill_recommend_precision").
type SLO struct {
	// Name is the spec's literal SLO identifier.
	Name string
	// Metric is the Prometheus/OTel metric name backing this SLO's current value.
	Metric string
	// Target is the objective in Unit's terms: availability and kill_recommend_precision
	// are ratios in [0,1]; mttk_ms (mean time to kill-recommendation) is milliseconds.
	Target float64
	Unit   string
}

// SLOs are the three service-level objectives named in the spec, in the order named there.
var SLOs = []SLO{
	{Name: "availability", Metric: MetricAvailabilityRatio, Target: 0.999, Unit: "ratio"},
	{Name: "mttk_ms", Metric: MetricMeanTimeToKillMillis, Target: 300000, Unit: "ms"},
	{Name: "kill_recommend_precision", Metric: MetricKillRecommendPrecision, Target: 0.95, Unit: "ratio"},
}

// Metrics owns every Prometheus collector this pack exports, registered against an
// injected Registerer — never the global default — mirroring
// internal/shared/kill.newPollMetrics (internal/shared/kill/store.go). A nil *Metrics
// receiver makes every Observe*/Set* method a safe no-op, so callers that do not care
// about live export (most unit tests) can pass nil and skip wiring a registry entirely.
type Metrics struct {
	costMicros             *prometheus.CounterVec
	killRecommendations    *prometheus.CounterVec
	availability           prometheus.Gauge
	mttkMillis             prometheus.Gauge
	killRecommendPrecision prometheus.Gauge
}

// NewMetrics constructs every SRE collector and, when reg is non-nil, registers each one.
// The three SLO gauges are registered so the metric name/label surface deploy/grafana and
// deploy/alerts already read exists now; this change has no computation path for any of
// them (no uptime measurement, no MTTK measurement, no labelled precision data are in its
// boundary — see the evidence limitations), so nothing calls their setters yet. A
// follow-on task feeds real values through SetAvailability / SetMeanTimeToKillMillis /
// SetKillRecommendPrecision.
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
	m := &Metrics{
		costMicros: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: MetricCostMicrosTotal, Help: "Cost recorded into the org->agent->run ledger, by hashed org_id.",
		}, []string{MetricLabelOrgID}),
		killRecommendations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: MetricKillRecommendationsTotal, Help: "Runaway-detector kill recommendations, by reason.",
		}, []string{MetricLabelReason}),
		availability: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: MetricAvailabilityRatio, Help: "agp.sre availability SLO current value (ratio).",
		}),
		mttkMillis: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: MetricMeanTimeToKillMillis, Help: "agp.sre mean time to kill recommendation SLO current value (ms).",
		}),
		killRecommendPrecision: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: MetricKillRecommendPrecision, Help: "agp.sre kill recommendation precision SLO current value (ratio).",
		}),
	}
	if reg != nil {
		for _, c := range []prometheus.Collector{m.costMicros, m.killRecommendations, m.availability, m.mttkMillis, m.killRecommendPrecision} {
			if err := reg.Register(c); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

// ObserveCostMicros records one successful, newly-inserted cost-ledger append — never an
// idempotent replay, which must not double the total. The only label is the hashed org_id.
func (m *Metrics) ObserveCostMicros(tenantID string, micros int64) {
	if m == nil {
		return
	}
	m.costMicros.WithLabelValues(HashOrgID(tenantID)).Add(float64(micros))
}

// ObserveRecommendation records one successful, newly-recorded kill recommendation (never
// a replay), labelled by its reason.
func (m *Metrics) ObserveRecommendation(reason string) {
	if m == nil {
		return
	}
	m.killRecommendations.WithLabelValues(reason).Inc()
}

// SetAvailability sets the availability SLO gauge's current value (ratio).
func (m *Metrics) SetAvailability(ratio float64) {
	if m != nil {
		m.availability.Set(ratio)
	}
}

// SetMeanTimeToKillMillis sets the mttk_ms SLO gauge's current value.
func (m *Metrics) SetMeanTimeToKillMillis(ms float64) {
	if m != nil {
		m.mttkMillis.Set(ms)
	}
}

// SetKillRecommendPrecision sets the kill_recommend_precision SLO gauge's current value.
func (m *Metrics) SetKillRecommendPrecision(ratio float64) {
	if m != nil {
		m.killRecommendPrecision.Set(ratio)
	}
}
