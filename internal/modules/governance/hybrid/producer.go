package hybrid

// The production ledger's expiry (NT4). The eval-run producer that wrote
// hybrid_work_production rows and their dep.eval.* items left with the data plane:
// nothing in this build produces work, and Enqueue refuses an item carrying a descriptor. Rows
// and items written before stay readable; work-pull never delivers an expired item, and the
// retention sweep (Service.Prune) marks each ledger row whose lease ended expired once
// (expireProduction), with one audit row and one agp.hybrid.work.expired event each.

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	ProductionEnqueued = "enqueued"
	ProductionExpired  = "expired"

	actionWorkExpired  = "agp.hybrid.work.expired"
	productionResource = "hybrid_work_production"
	sweepActor         = "system:hybrid-retention"
	workEventSchema    = "https://schemas.agentguard.pingalert.io/v1/hybrid-work-event.json"
)

// ProducerMetrics are the producer's counters (no tenant or data-plane label).
type ProducerMetrics struct {
	Enqueued *prometheus.CounterVec
	Failures *prometheus.CounterVec
	Expired  prometheus.Counter
}

// NewProducerMetrics builds unregistered counters.
func NewProducerMetrics() *ProducerMetrics {
	return &ProducerMetrics{
		Enqueued: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "hybrid_producer_enqueued_items_total",
			Help: "Hybrid work items enqueued for data planes by the control-side producer, by kind (run, grade)."}, []string{"kind"}),
		Failures: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "hybrid_producer_enqueue_failures_total",
			Help: "Hybrid producer enqueues that failed after the source committed (retried by the source's replay), by reason."}, []string{"reason"}),
		Expired: prometheus.NewCounter(prometheus.CounterOpts{Name: "hybrid_producer_expired_total",
			Help: "Hybrid production-ledger rows whose lease ended, marked expired by the retention sweep."}),
	}
}

// Collectors lists the counters for registration.
func (m *ProducerMetrics) Collectors() []prometheus.Collector {
	return []prometheus.Collector{m.Enqueued, m.Failures, m.Expired}
}

// expiredPayload is the agp.hybrid.work.expired audit and event payload (strings only).
func expiredPayload(kind, source, dataplane string, items int, leaseUntil time.Time) map[string]string {
	return map[string]string{"source_kind": kind, "source_id": source, "dataplane_id": dataplane,
		"item_count": strconv.Itoa(items), "lease_until": leaseUntil.UTC().Format(time.RFC3339Nano)}
}

// expireProduction moves the data plane's ledger rows whose lease ended at or before now to
// expired (the guard trigger allows only enqueued -> expired, so each row expires once) and
// audits and emits each, in the caller's tenant-bound transaction.
func expireProduction(ctx context.Context, tx *sql.Tx, tenant, dataplane string, now time.Time) (int, error) {
	rows, err := tx.QueryContext(ctx, `UPDATE hybrid_work_production SET state = $4
		WHERE tenant_id = $1 AND dataplane_id = $2 AND state = $5 AND lease_until <= $3
		RETURNING source_kind, source_id::text, item_count, lease_until`, tenant, dataplane, now, ProductionExpired, ProductionEnqueued)
	if err != nil {
		return 0, ErrUnavailable
	}
	type expiredRow struct {
		kind, source string
		count        int
		lease        time.Time
	}
	var expired []expiredRow
	for rows.Next() {
		var r expiredRow
		if err = rows.Scan(&r.kind, &r.source, &r.count, &r.lease); err != nil {
			_ = rows.Close()
			return 0, ErrUnavailable
		}
		expired = append(expired, r)
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return 0, ErrUnavailable
	}
	_ = rows.Close()
	for _, r := range expired {
		if err = emitSystem(ctx, tx, tenant, now, sweepActor, actionWorkExpired, dataplane, "hybrid-work:"+r.source+":expired",
			expiredPayload(r.kind, r.source, dataplane, r.count, r.lease), true); err != nil {
			return 0, err
		}
	}
	return len(expired), nil
}

// emitSystem writes a system-actor audit row and, when event is true, its CloudEvent (type =
// action, subject = the data plane) in tx. Payload values are strings only.
func emitSystem(ctx context.Context, tx *sql.Tx, tenant string, now time.Time, actor, action, subject, key string, data map[string]string, event bool) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: tenant, OccurredAt: now, Actor: actor, Action: action, Resource: productionResource,
		Outcome: "success", PolicyBundle: envelopePurpose, Payload: payload,
	}); err != nil {
		return ErrUnavailable
	}
	if !event {
		return nil
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrUnavailable
	}
	fields := make(map[string]any, len(data))
	for k, v := range data {
		fields[k] = v
	}
	body, err := structpb.NewStruct(fields)
	if err != nil {
		return ErrUnavailable
	}
	var trace [24]byte
	if _, err = rand.Read(trace[:]); err != nil {
		return ErrUnavailable
	}
	traceID, spanID := hex.EncodeToString(trace[:16]), hex.EncodeToString(trace[16:])
	if err = (events.OutboxWriter{}).AddTx(ctx, tx, &platformv1.PlatformCloudEventV1{
		Specversion: "1.0", Id: id, Source: eventSource, Type: action, Subject: subject,
		Time: now.Format(time.RFC3339Nano), Datacontenttype: "application/json", Dataschema: workEventSchema,
		Tenantid: tenant, Idempotencykey: key, Traceparent: "00-" + traceID + "-" + spanID + "-01", Data: body,
	}); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ---- strict JSON (pure) -------------------------------------------------------------------

// exactObject requires raw to be one JSON object whose keys are exactly required (each once,
// exact case, non-null) plus any of optional, and nothing else. encoding/json would otherwise
// match keys case-insensitively and keep the last duplicate.
func exactObject(raw []byte, required, optional []string) error {
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, k := range required {
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || !allowed[key] || seen[key] {
			return ErrInvalid
		}
		seen[key] = true
		var v json.RawMessage
		if err = dec.Decode(&v); err != nil || string(v) == "null" {
			return ErrInvalid
		}
		if err = rejectDuplicates(v); err != nil {
			return ErrInvalid
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return ErrInvalid
	}
	if dec.More() {
		return ErrInvalid
	}
	if _, err := dec.Token(); err == nil {
		return ErrInvalid
	}
	for _, k := range required {
		if !seen[k] {
			return ErrInvalid
		}
	}
	return nil
}

// rejectDuplicates fails on any nested object that repeats a key.
func rejectDuplicates(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return walkUnique(dec)
}

func walkUnique(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kt.(string)
			if !ok || seen[k] {
				return ErrInvalid
			}
			seen[k] = true
			if err = walkUnique(dec); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	case json.Delim('['):
		for dec.More() {
			if err = walkUnique(dec); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	return nil
}
