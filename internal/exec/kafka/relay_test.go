package kafka

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
)

// fakeLedger hands out prepared claims and records how each one was settled.
type fakeLedger struct {
	claims     []*Claim
	settled    []string
	discovered int
	pending    int
	settleErr  error
}

type fakeSettler struct {
	ledger *fakeLedger
	id     string
}

func (s fakeSettler) delivered(context.Context) error {
	s.ledger.settled = append(s.ledger.settled, "delivered:"+s.id)
	return s.ledger.settleErr
}
func (s fakeSettler) skip(_ context.Context, reason string) error {
	s.ledger.settled = append(s.ledger.settled, "skip:"+s.id+":"+reason)
	return s.ledger.settleErr
}
func (s fakeSettler) retry(_ context.Context, attempts int, delay time.Duration) error {
	s.ledger.settled = append(s.ledger.settled, fmt.Sprintf("retry:%s:%d:%s", s.id, attempts, delay))
	return s.ledger.settleErr
}
func (s fakeSettler) release() { s.ledger.settled = append(s.ledger.settled, "release:"+s.id) }

func (f *fakeLedger) add(id string, attempts int, payload []byte, found bool) {
	f.claims = append(f.claims, &Claim{OutboxID: id, Attempts: attempts, Payload: payload, Found: found, s: fakeSettler{f, id}})
}
func (f *fakeLedger) Discover(context.Context, int) (int, error) { return f.discovered, nil }
func (f *fakeLedger) Pending(context.Context) (int, error)       { return f.pending, nil }
func (f *fakeLedger) Claim(context.Context) (*Claim, error) {
	if len(f.claims) == 0 {
		return nil, nil
	}
	next := f.claims[0]
	f.claims = f.claims[1:]
	return next, nil
}

// decisions are the ledger outcomes without the release bookkeeping.
func (f *fakeLedger) decisions() []string {
	var out []string
	for _, s := range f.settled {
		if !strings.HasPrefix(s, "release:") {
			out = append(out, s)
		}
	}
	return out
}

type fakeProducer struct {
	errs     []error
	produced []Record
}

func (p *fakeProducer) Produce(_ context.Context, r Record) error {
	var err error
	if len(p.errs) > 0 {
		err, p.errs = p.errs[0], p.errs[1:]
	}
	if err == nil {
		p.produced = append(p.produced, r)
	}
	return err
}
func (p *fakeProducer) Close() {}

func storedEvent(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/parity-cloudevent.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const parityID = "01999999-0000-7000-8000-0000000000a1"

func scoped(t testing.TB, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// registries maps each test Metrics to the registry it was registered on, so a test can read
// a sample back through the registry (the exposition a scrape would see).
var registries sync.Map

func testMetrics() *Metrics {
	registry := prometheus.NewRegistry()
	metrics := NewMetrics(registry)
	registries.Store(metrics, registry)
	return metrics
}

// sample returns one counter or gauge value; label is an optional name/value pair.
func sample(t testing.TB, metrics *Metrics, name string, label ...string) float64 {
	t.Helper()
	registry, ok := registries.Load(metrics)
	if !ok {
		t.Fatal("metrics not created by testMetrics")
	}
	families, err := registry.(*prometheus.Registry).Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			labels := metric.GetLabel()
			if len(label) == 0 && len(labels) == 0 || len(label) == 2 && len(labels) == 1 && labels[0].GetName() == label[0] && labels[0].GetValue() == label[1] {
				return metric.GetCounter().GetValue() + metric.GetGauge().GetValue()
			}
		}
	}
	return 0
}

func newRelay(ledger Ledger, producer Producer) (Relay, *prometheus.Registry) {
	metrics := testMetrics()
	registry, _ := registries.Load(metrics)
	return Relay{Ledger: ledger, Producer: producer, TopicPrefix: prefix, Metrics: metrics}, registry.(*prometheus.Registry)
}

// F8: a broker failure leaves the delivery pending (attempts +1, bounded backoff) and is never
// recorded as delivered; the same event is delivered once the broker answers.
func TestRelayBrokerFailureLeavesDeliveryPending(t *testing.T) {
	ledger, producer := &fakeLedger{}, &fakeProducer{errs: []error{ErrBrokerUnavailable, errors.New("EOF from 10.0.0.9:9092 user=publisher")}}
	relay, registry := newRelay(ledger, producer)
	ctx := scoped(t, tenantA)
	for attempt := 0; attempt < 2; attempt++ {
		ledger.add(parityID, attempt, storedEvent(t), true)
		worked, err := relay.DeliverOnce(ctx)
		if !worked || !errors.Is(err, ErrBrokerUnavailable) || err.Error() != ErrBrokerUnavailable.Error() {
			t.Fatalf("attempt %d: worked=%v err=%v", attempt, worked, err)
		}
	}
	want := []string{"retry:" + parityID + ":1:" + Backoff(1).String(), "retry:" + parityID + ":2:" + Backoff(2).String()}
	if !reflect.DeepEqual(ledger.decisions(), want) || len(producer.produced) != 0 {
		t.Fatalf("broker failure must only reschedule: %v", ledger.settled)
	}
	ledger.add(parityID, 2, storedEvent(t), true)
	if worked, err := relay.DeliverOnce(ctx); !worked || err != nil {
		t.Fatalf("delivery after recovery: %v %v", worked, err)
	}
	if got := ledger.decisions(); got[len(got)-1] != "delivered:"+parityID {
		t.Fatalf("not recorded as delivered: %v", got)
	}
	if len(producer.produced) != 1 || !reflect.DeepEqual(producer.produced[0], parityRecord(t)) {
		t.Fatalf("produced record differs from the encoded outbox event: %+v", producer.produced)
	}
	if sample(t, relay.Metrics, "exec_events_kafka_deliveries_total", "outcome", "retry") != 2 || sample(t, relay.Metrics, "exec_events_kafka_deliveries_total", "outcome", "delivered") != 1 {
		t.Fatal("delivery outcomes not counted")
	}
	// Every claim is released, whatever its outcome.
	releases := 0
	for _, s := range ledger.settled {
		if strings.HasPrefix(s, "release:") {
			releases++
		}
	}
	if releases != 3 {
		t.Fatalf("claims released: %d of 3", releases)
	}
	if worked, err := relay.DeliverOnce(ctx); worked || err != nil {
		t.Fatalf("idle ledger: %v %v", worked, err)
	}
	_ = registry
}

// F10: an outbox row purged before delivery is skipped with a metric and never blocks the
// rows behind it.
func TestRelaySkipsPurgedOutboxRow(t *testing.T) {
	ledger, producer := &fakeLedger{}, &fakeProducer{}
	relay, _ := newRelay(ledger, producer)
	ledger.add("01999999-0000-7000-8000-0000000000ff", 0, nil, false)
	ledger.add(parityID, 0, storedEvent(t), true)
	settled, err := relay.Cycle(scoped(t, tenantA), 10)
	if err != nil || settled != 2 {
		t.Fatalf("cycle: %d %v", settled, err)
	}
	want := []string{"skip:01999999-0000-7000-8000-0000000000ff:outbox_row_missing", "delivered:" + parityID}
	if !reflect.DeepEqual(ledger.decisions(), want) || len(producer.produced) != 1 {
		t.Fatalf("purged row handling: %v", ledger.settled)
	}
	if sample(t, relay.Metrics, "exec_events_kafka_skipped_total", "reason", ReasonOutboxRowMissing) != 1 || sample(t, relay.Metrics, "exec_events_kafka_deliveries_total", "outcome", "skipped") != 1 {
		t.Fatal("skip not counted")
	}
}

// F5/F11: a stored event that is malformed, incomplete or belongs to another tenant is
// skipped as invalid and never produced.
func TestRelaySkipsInvalidEvent(t *testing.T) {
	foreign := strings.Replace(string(storedEvent(t)), `"tenantid":"`+tenantA, `"tenantid":"`+tenantB, 1)
	incomplete := strings.Replace(string(storedEvent(t)), `"traceparent":"00-11111111111111111111111111111111-2222222222222222-01",`, "", 1)
	if foreign == string(storedEvent(t)) || incomplete == string(storedEvent(t)) {
		t.Fatal("fixture edit did not apply")
	}
	for name, payload := range map[string]string{"not json": "{", "foreign tenant": foreign, "incomplete": incomplete, "empty": ""} {
		ledger, producer := &fakeLedger{}, &fakeProducer{}
		relay, _ := newRelay(ledger, producer)
		ledger.add(parityID, 0, []byte(payload), true)
		ledger.add(parityID, 0, storedEvent(t), true)
		if settled, err := relay.Cycle(scoped(t, tenantA), 10); err != nil || settled != 2 {
			t.Fatalf("%s: cycle %d %v", name, settled, err)
		}
		want := []string{"skip:" + parityID + ":invalid_event", "delivered:" + parityID}
		if !reflect.DeepEqual(ledger.decisions(), want) || len(producer.produced) != 1 {
			t.Fatalf("%s: %v produced=%d", name, ledger.settled, len(producer.produced))
		}
	}
}

// F5: the relay's own check of the stored payload: a committed row that carries another
// tenant's event is a tenant mismatch, independently of the encoder's check.
func TestParseStoredRefusesForeignTenant(t *testing.T) {
	if event, err := parseStored(storedEvent(t), tenantA); err != nil || event.Id != parityID {
		t.Fatalf("own event refused: %v", err)
	}
	if event, err := parseStored(storedEvent(t), tenantB); !errors.Is(err, ErrTenantMismatch) || event != nil {
		t.Fatalf("foreign event accepted by the relay: %v", err)
	}
	if _, err := parseStored([]byte("{"), tenantA); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("malformed payload: %v", err)
	}
}

// F11: a record the broker can never accept is skipped, not retried forever.
func TestRelaySkipsOversizeRecord(t *testing.T) {
	ledger, producer := &fakeLedger{}, &fakeProducer{errs: []error{ErrRecordTooLarge}}
	relay, _ := newRelay(ledger, producer)
	ledger.add(parityID, 4, storedEvent(t), true)
	if worked, err := relay.DeliverOnce(scoped(t, tenantA)); !worked || err != nil {
		t.Fatalf("oversize: %v %v", worked, err)
	}
	if !reflect.DeepEqual(ledger.decisions(), []string{"skip:" + parityID + ":record_too_large"}) {
		t.Fatalf("oversize handling: %v", ledger.settled)
	}
	if sample(t, relay.Metrics, "exec_events_kafka_skipped_total", "reason", ReasonRecordTooLarge) != 1 {
		t.Fatal("skip not counted")
	}
}

func TestRelayCycleStopsOnBrokerFailure(t *testing.T) {
	ledger, producer := &fakeLedger{discovered: 3, pending: 7}, &fakeProducer{errs: []error{nil, ErrBrokerUnavailable}}
	relay, _ := newRelay(ledger, producer)
	for i := 0; i < 3; i++ {
		ledger.add(parityID, 0, storedEvent(t), true)
	}
	settled, err := relay.Cycle(scoped(t, tenantA), 10)
	if !errors.Is(err, ErrBrokerUnavailable) || settled != 1 || len(ledger.claims) != 1 {
		t.Fatalf("a failed produce must end the cycle: settled=%d left=%d err=%v", settled, len(ledger.claims), err)
	}
	if sample(t, relay.Metrics, "exec_events_kafka_pending") != 7 {
		t.Fatal("pending gauge not sampled")
	}
	// A ledger that cannot record the outcome is an error, never a silent success.
	failing := &fakeLedger{settleErr: errors.New("commit failed")}
	failing.add(parityID, 0, storedEvent(t), true)
	relay, _ = newRelay(failing, &fakeProducer{})
	if worked, err := relay.DeliverOnce(scoped(t, tenantA)); err == nil || errors.Is(err, ErrBrokerUnavailable) || !worked {
		t.Fatalf("ledger failure hidden: %v %v", worked, err)
	}
	if sample(t, relay.Metrics, "exec_events_kafka_deliveries_total", "outcome", "delivered") != 0 {
		t.Fatal("an unrecorded delivery was counted as delivered")
	}
}

func TestRelayRequiresTenantScope(t *testing.T) {
	ledger := &fakeLedger{}
	ledger.add(parityID, 0, storedEvent(t), true)
	relay, _ := newRelay(ledger, &fakeProducer{})
	if _, err := relay.DeliverOnce(context.Background()); !errors.Is(err, tenancy.ErrTenantContextRequired) {
		t.Fatalf("unscoped relay ran: %v", err)
	}
	if _, err := relay.Cycle(context.Background(), 10); !errors.Is(err, tenancy.ErrTenantContextRequired) {
		t.Fatalf("unscoped cycle ran: %v", err)
	}
	if len(ledger.claims) != 1 {
		t.Fatal("an unscoped relay claimed a row")
	}
	if _, err := (Relay{}).DeliverOnce(scoped(t, tenantA)); err == nil {
		t.Fatal("relay without ledger and producer ran")
	}
}

// F8: 1 s doubling, capped at five minutes, for any attempt count.
func TestRetryBackoffIsBounded(t *testing.T) {
	if Backoff(1) != time.Second || Backoff(2) != 2*time.Second || Backoff(4) != 8*time.Second {
		t.Fatalf("backoff start: %s %s %s", Backoff(1), Backoff(2), Backoff(4))
	}
	previous := time.Duration(0)
	for attempt := -3; attempt < 5000; attempt++ {
		d := Backoff(attempt)
		if d < time.Second || d > 5*time.Minute || d < previous {
			t.Fatalf("backoff(%d) = %s", attempt, d)
		}
		previous = d
	}
	if Backoff(1<<40) != 5*time.Minute || Backoff(9) != 256*time.Second || Backoff(10) != 5*time.Minute {
		t.Fatalf("backoff cap: %s %s %s", Backoff(1<<40), Backoff(9), Backoff(10))
	}
}

// F21: bounded label names and no tenant identifier anywhere in the exposition.
func TestMetricsHaveNoTenantLabel(t *testing.T) {
	ledger, producer := &fakeLedger{pending: 2}, &fakeProducer{errs: []error{nil, ErrRecordTooLarge, ErrBrokerUnavailable}}
	relay, registry := newRelay(ledger, producer)
	ledger.add("01999999-0000-7000-8000-0000000000ff", 0, nil, false)
	for i := 0; i < 3; i++ {
		ledger.add(parityID, 0, storedEvent(t), true)
	}
	if _, err := relay.Cycle(scoped(t, tenantA), 10); !errors.Is(err, ErrBrokerUnavailable) {
		t.Fatal(err)
	}
	families, err := registry.Gather()
	if err != nil || len(families) < 4 {
		t.Fatalf("gather: %d %v", len(families), err)
	}
	allowed := map[string]map[string]bool{
		"outcome": {"delivered": true, "retry": true, "skipped": true},
		"reason":  {ReasonOutboxRowMissing: true, ReasonInvalidEvent: true, ReasonRecordTooLarge: true},
	}
	for _, family := range families {
		if !strings.HasPrefix(family.GetName(), "exec_events_kafka_") || strings.Contains(family.GetHelp(), tenantA) {
			t.Fatalf("metric %s", family.GetName())
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if !allowed[label.GetName()][label.GetValue()] {
					t.Fatalf("%s carries label %s=%q", family.GetName(), label.GetName(), label.GetValue())
				}
			}
		}
	}
}
