// Package kafka is the optional exec.events.kafka pack: Kafka fan-out
// downstream of the committed transactional outbox.
//
// The outbox (internal/shared/events, table outbox_events) stays canonical. This package
// never writes or locks it and holds no payload of its own: a Relay reads committed outbox
// rows of one tenant under row-level security, produces each one to that tenant's Kafka
// topic and records the outcome in the pack's delivery ledger (outbox_sink_deliveries, sink
// "kafka"). The HTTPS outbox publisher and its published_at cursor are independent of it.
//
// Delivery is at-least-once: a crash between the broker acknowledgement and the ledger
// commit produces the same record again, byte for byte. Consumers deduplicate on the
// idempotency-key header (Receiver).
//
// The pack is off by default. Only cmd/kafka-publisher imports this package, and only this
// package imports the Kafka client, so no other binary can open a Kafka socket.
package kafka

import "github.com/pingalert/agent-guard/internal/shared/kernel"

// PackID gates the kafka-publisher workload; nothing else belongs to the pack.
const PackID kernel.PackID = "exec.events.kafka"

const (
	// WorkloadName is the only workload the pack desires, and only when it is enabled.
	WorkloadName = "kafka-publisher"
	// ConsumerName names the pack's outbox consumer (the relay).
	ConsumerName = "exec.events.kafka.outbox-relay"
	// SinkName is the sink column value of the pack's delivery ledger rows.
	SinkName = "kafka"
)

// Pack is the kernel registration. The kernel calls Register only for an enabled pack, so a
// pack that is off, licensed or absent contributes no consumer and no workload.
type Pack struct{}

func (Pack) ID() kernel.PackID             { return PackID }
func (Pack) Dependencies() []kernel.PackID { return nil }
func (Pack) Register(r *kernel.Registration) {
	r.Consumers = append(r.Consumers, ConsumerName)
	r.Workloads = append(r.Workloads, kernel.Workload{Name: WorkloadName})
}
