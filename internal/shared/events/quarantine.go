package events

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"google.golang.org/protobuf/types/known/structpb"
)

// ErrQuarantineUnavailable reports that a poison outbox record could not be
// quarantined because of an infrastructure failure (no tenant context, no
// transaction, or a rejected write). It is never returned merely because a
// payload was malformed or unparseable: a poison message that cannot even be
// parsed is exactly what must be quarantined, not what aborts quarantine.
var ErrQuarantineUnavailable = errors.New("outbox quarantine unavailable")

// eventQuarantined is the outbox event type this package emits when a poison
// record is quarantined (spec "platform.outbox.quarantined").
const eventQuarantined = "platform.outbox.quarantined"

// Quarantine writes poison outbox records to a durable, tenant-scoped ledger
// (outbox_quarantine, migration 0009) instead of retrying them unbounded. It
// is additive shared code: it does not read or mutate outbox.go or
// publisher.go, and nothing in this package wires it into the relay's poll
// loop yet. A caller that has already decided a record is poison (the
// relay's own detection, a chaos drill, or an operator) supplies the outbox
// row id, a short reason, and the raw payload it rejected.
type Quarantine struct{}

// Put records one quarantine decision at most once per (tenant, outbox row).
// A second Put for the same outboxID in the same tenant is a no-op success:
// it neither duplicates the ledger row nor re-emits the audit/outbox event,
// so a caller that re-observes the same poison message on a later poll can
// never retry the write, or grow the ledger, unboundedly. It writes the
// tenant-RLS outbox_quarantine row, a redacted audit event, and a
// platform.outbox.quarantined outbox event, all inside the caller's already
// tenant-bound transaction (the same P0 transaction/outbox contract
// outbox.go's AddTx uses).
func (Quarantine) Put(ctx context.Context, tx *sql.Tx, outboxID, reason string, rawPayload []byte) (err error) {
	if tx == nil {
		return tenancy.ErrTenantContextRequired
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return tenancy.ErrTenantContextRequired
	}
	outboxID = strings.TrimSpace(outboxID)
	reason = strings.TrimSpace(reason)
	if outboxID == "" || reason == "" || len(reason) > 512 {
		return ErrQuarantineUnavailable
	}
	var bound string
	if err = tx.QueryRowContext(ctx, "SELECT current_setting('app.tenant_id', true)").Scan(&bound); err != nil {
		return ErrQuarantineUnavailable
	}
	if bound != scope.TenantID {
		return tenancy.ErrTenantContextRequired
	}
	id, err := types.NewUUIDv7()
	if err != nil {
		return ErrQuarantineUnavailable
	}
	redacted := redactPoisonPayload(rawPayload)
	var inserted string
	insertErr := tx.QueryRowContext(ctx, `INSERT INTO outbox_quarantine (id,tenant_id,outbox_id,reason,payload_redacted)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id, outbox_id) DO NOTHING RETURNING id`,
		id, bound, outboxID, reason, redacted).Scan(&inserted)
	if errors.Is(insertErr, sql.ErrNoRows) {
		// Already quarantined by an earlier Put: bounded and idempotent, so this
		// call succeeds without a duplicate audit event or outbox event.
		return nil
	}
	if insertErr != nil {
		return ErrQuarantineUnavailable
	}
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		Actor: "quarantine", Action: "outbox.quarantine", Resource: "outbox_event", Outcome: "failed",
	}); err != nil {
		return ErrQuarantineUnavailable
	}
	event, buildErr := quarantinedEvent(bound, inserted, outboxID)
	if buildErr != nil {
		return ErrQuarantineUnavailable
	}
	if err = (OutboxWriter{}).AddTx(ctx, tx, event); err != nil {
		return ErrQuarantineUnavailable
	}
	return nil
}

// redactPoisonPayload always returns a safe, storable JSON document. A poison
// payload is, by definition, something that already failed normal parsing or
// validation, so redaction here fails closed to a fixed placeholder rather
// than surfacing an error that would abort the quarantine write itself.
func redactPoisonPayload(raw []byte) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return `{"redacted":"unparseable"}`
	}
	if _, ok := value.(map[string]any); !ok {
		// Only a JSON object is stored as-is; anything else (array, bare
		// string/number/bool) is wrapped so payload_redacted is always an object.
		value = map[string]any{"raw": value}
	}
	clean, err := audit.Redact(value)
	if err != nil {
		return `{"redacted":"unsupported"}`
	}
	if err := audit.ScanSecrets(clean); err != nil {
		return `{"redacted":"withheld"}`
	}
	// audit.Redact only scrubs keyed secrets and bare credential/UUID strings; a
	// credential embedded in a URL's userinfo (e.g. https://user:pass@host) needs
	// the same URL-aware check outbox.go's validateEvent already uses on event
	// data. Reused, not forked: credentialDataURL lives in outbox.go.
	if credentialDataURL(clean) {
		return `{"redacted":"withheld"}`
	}
	out, err := json.Marshal(clean)
	if err != nil {
		return `{"redacted":"withheld"}`
	}
	return string(out)
}

// quarantinedEvent builds the platform.outbox.quarantined CloudEvent that
// AddTx enqueues in the same transaction as the ledger row. Its Data is
// empty: AddTx redacts any UUID-shaped string in Data unconditionally, so
// the outbox row id is carried only in Subject, matching the fixture event
// shape used elsewhere in this package (see outbox_integration_test.go).
func quarantinedEvent(tenantID, id, outboxID string) (*platformv1.PlatformCloudEventV1, error) {
	return &platformv1.PlatformCloudEventV1{
		Specversion:     "1.0",
		Id:              id,
		Tenantid:        tenantID,
		Source:          "urn:pingalert:agentguard:platform:events:quarantine",
		Type:            eventQuarantined,
		Subject:         outboxID,
		Time:            time.Now().UTC().Format(time.RFC3339Nano),
		Datacontenttype: "application/json",
		Dataschema:      "https://schemas.agentguard.pingalert.io/v1/outbox-quarantined.json",
		Idempotencykey:  "outbox-quarantine:" + outboxID,
		Traceparent:     "00-11111111111111111111111111111111-2222222222222222-01",
		Data:            &structpb.Struct{},
	}, nil
}
