package archive

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"google.golang.org/protobuf/encoding/protojson"
)

// validCloudEvent applies the P0 outbox contract parse (what OutboxWriter.AddTx enforces).
func validCloudEvent(ce *platformv1.PlatformCloudEventV1) error {
	if ce == nil {
		return ErrInvalid
	}
	_, err := contracts.ParseCloudEventJSON([]byte(protojson.MarshalOptions{EmitUnpopulated: true}.Format(ce)))
	return err
}

// memoryLedger implements ExportLedger with the Postgres ledger's state rules and keeps
// every audited attempt so tests can assert export audit.
type memoryLedger struct {
	mu         sync.Mutex
	records    map[string]ExportRecord
	audited    []ExportAttempt
	failBegin  bool
	failRecord bool
}

func newMemoryLedger() *memoryLedger { return &memoryLedger{records: map[string]ExportRecord{}} }

func (m *memoryLedger) Begin(ctx context.Context, rec ExportRecord) (ExportRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failBegin {
		return ExportRecord{}, false, ErrUnavailable
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != rec.TenantID {
		return ExportRecord{}, false, ErrNotFound
	}
	key := rec.TenantID + "/" + rec.IdempotencyKey
	if prior, ok := m.records[key]; ok {
		return prior, true, nil
	}
	rec.State = StatePending
	m.records[key] = rec
	return rec, false, nil
}

func (m *memoryLedger) RecordAttempt(ctx context.Context, a ExportAttempt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failRecord {
		return ErrUnavailable
	}
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return ErrUnauthenticated
	}
	if _, ce, err := exportAuditRecord(scope, "principal:test", a, "req", "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"); err != nil {
		return err
	} else if err := validCloudEvent(ce); err != nil {
		return err
	}
	key := scope.TenantID + "/" + a.IdempotencyKey
	rec := m.records[key]
	if next, ok := stateAfter(a.Result); ok {
		if rec.State == StateDelivered {
			return errors.New("delivered is terminal")
		}
		rec.State = next
		rec.Attempts = a.RetryCount + 1
		rec.ResponseStatus = a.HTTPStatus
		m.records[key] = rec
	}
	m.audited = append(m.audited, a)
	return nil
}

func (m *memoryLedger) attempts() []ExportAttempt {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ExportAttempt(nil), m.audited...)
}

func (m *memoryLedger) results() []string {
	var out []string
	for _, a := range m.attempts() {
		out = append(out, a.Result)
	}
	return out
}

func TestExportAudit(t *testing.T) {
	f := loadTrail(t)
	scope := tenancy.Scope{TenantID: f.TenantID}
	attempt := ExportAttempt{ExportID: ExportIDFor(f.TenantID, "k"), IdempotencyKey: "k", DestinationKind: "splunk_hec",
		BodySHA256: strings.Repeat("ab", 32), Result: ResultDelivered, RetryCount: 2, HTTPStatus: 202}
	event, cloud, err := exportAuditRecord(scope, "principal:abc", attempt, "req-1", "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331")
	if err != nil {
		t.Fatal(err)
	}
	if event.Action != ActionTrailExport || event.Resource != "agent_trail" || event.Outcome != ResultDelivered || event.TenantID != f.TenantID {
		t.Fatalf("audit event = %+v", event)
	}
	var payload map[string]any
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"export_id": attempt.ExportID, "destination_kind": "splunk_hec", "body_digest": "sha256:" + attempt.BodySHA256,
		"result": "delivered", "retry_count": "2", "http_status": "202"}
	if !reflect.DeepEqual(payload, want) {
		t.Fatalf("payload = %v", payload)
	}
	// Payload survives the P0 writer's redaction unchanged: strings only, no UUIDs, no secrets.
	clean, err := audit.Redact(payload)
	if err != nil || !reflect.DeepEqual(clean, payload) || audit.ScanSecrets(clean) != nil {
		t.Fatalf("payload not P0-safe: %v %v", clean, err)
	}
	if err := validCloudEvent(cloud); err != nil || cloud.Type != EventTrailExport || cloud.Tenantid != f.TenantID || cloud.Subject != attempt.ExportID || !strings.HasPrefix(cloud.Idempotencykey, attempt.ExportID+":") {
		t.Fatalf("cloud event = %+v", cloud)
	}
	_, cloud2, _ := exportAuditRecord(scope, "principal:abc", ExportAttempt{ExportID: attempt.ExportID, IdempotencyKey: "k", DestinationKind: "https", BodySHA256: attempt.BodySHA256, Result: ResultReplayed}, "req-2", "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331")
	if cloud2 == nil || cloud2.Idempotencykey == cloud.Idempotencykey {
		t.Fatal("each audited attempt needs its own outbox idempotency key")
	}
	if _, _, err := exportAuditRecord(scope, "principal:abc", ExportAttempt{ExportID: "not-an-export", Result: ResultDelivered, DestinationKind: "https", BodySHA256: attempt.BodySHA256}, "r", "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid export id audited: %v", err)
	}

	// Missing export audit fails the export: no ledger, no delivery.
	ctx := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)
	rx := newReceiver(t, testSecret)
	broken := newMemoryLedger()
	broken.failBegin = true
	if _, err := rx.exporter(t, broken).Export(ctx, ExportRequest{IdempotencyKey: "export-no-ledger", Sink: rx.sink(SinkHTTPS), Trail: fixtureTrail(t, f)}); !errors.Is(err, ErrUnavailable) || rx.received() != 0 {
		t.Fatalf("export without ledger: %v received=%d", err, rx.received())
	}
	unaudited := newMemoryLedger()
	unaudited.failRecord = true
	if _, err := rx.exporter(t, unaudited).Export(ctx, ExportRequest{IdempotencyKey: "export-no-audit", Sink: rx.sink(SinkHTTPS), Trail: fixtureTrail(t, f)}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unaudited export reported success: %v", err)
	}

	// Every attempt is audited with tenant, export ID, kind, digest, result and retry count.
	ledger := newMemoryLedger()
	rx2 := newReceiver(t, testSecret)
	rx2.fail = 1
	x := rx2.exporter(t, ledger)
	req := ExportRequest{IdempotencyKey: "export-audited", Sink: rx2.sink(SinkHTTPS), Trail: fixtureTrail(t, f)}
	first, err := x.Export(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.Export(ctx, req); err != nil {
		t.Fatal(err)
	}
	got := ledger.attempts()
	if len(got) != 3 {
		t.Fatalf("audited attempts = %+v", got)
	}
	for i, a := range got {
		if a.ExportID != first.ExportID || a.DestinationKind != "https" || a.BodySHA256 != first.BodySHA256 || a.IdempotencyKey != "export-audited" {
			t.Fatalf("attempt %d = %+v", i, a)
		}
	}
	if got[0].Result != ResultRetrying || got[1].Result != ResultDelivered || got[1].RetryCount != 1 || got[2].Result != ResultReplayed {
		t.Fatalf("attempt sequence = %+v", got)
	}
}
