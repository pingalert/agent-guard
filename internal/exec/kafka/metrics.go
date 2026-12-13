package kafka

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Metrics are the pack's Prometheus collectors. Labels are a closed vocabulary; there is no
// tenant, topic, broker or event label.
type Metrics struct {
	deliveries *prometheus.CounterVec
	skipped    *prometheus.CounterVec
	publish    prometheus.Histogram
	pending    prometheus.Gauge
}

// NewMetrics creates the collectors and registers them when registerer is not nil.
func NewMetrics(registerer prometheus.Registerer) *Metrics {
	m := &Metrics{
		deliveries: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "exec_events_kafka_deliveries_total", Help: "Kafka fan-out delivery attempts by outcome."}, []string{"outcome"}),
		skipped:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "exec_events_kafka_skipped_total", Help: "Outbox events recorded as skipped for Kafka, by reason."}, []string{"reason"}),
		publish:    prometheus.NewHistogram(prometheus.HistogramOpts{Name: "exec_events_kafka_publish_seconds", Help: "Time to produce one record and receive the broker acknowledgement.", Buckets: prometheus.DefBuckets}),
		pending:    prometheus.NewGauge(prometheus.GaugeOpts{Name: "exec_events_kafka_pending", Help: "Outbox events of the bound tenant not yet settled for Kafka."}),
	}
	if registerer != nil {
		registerer.MustRegister(m.deliveries, m.skipped, m.publish, m.pending)
	}
	return m
}

func (m *Metrics) outcome(outcome string) {
	if m != nil {
		m.deliveries.WithLabelValues(outcome).Inc()
	}
}

func (m *Metrics) skip(reason string) {
	if m != nil {
		m.deliveries.WithLabelValues("skipped").Inc()
		m.skipped.WithLabelValues(reason).Inc()
	}
}

func (m *Metrics) observe(d time.Duration) {
	if m != nil {
		m.publish.Observe(d.Seconds())
	}
}

func (m *Metrics) setPending(n int) {
	if m != nil {
		m.pending.Set(float64(n))
	}
}
