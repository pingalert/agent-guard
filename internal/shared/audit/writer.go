package audit

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

var ErrInvalidEvent = errors.New("invalid audit event")
var safeField = regexp.MustCompile(`^[a-zA-Z0-9._:/ -]{1,256}$`)

type AuditWriter struct{}

// AppendTx only uses the caller's already bound business transaction; it never commits it.
func (AuditWriter) AppendTx(ctx context.Context, tx *sql.Tx, e Event) (Event, error) {
	if tx == nil {
		return Event{}, tenancy.ErrTenantContextRequired
	}
	valid := false
	defer func() {
		if !valid {
			_ = tx.Rollback()
		}
	}()
	scope, ok := tenancy.FromContext(ctx)
	if !ok {
		return Event{}, tenancy.ErrTenantContextRequired
	}
	var bound string
	if err := tx.QueryRowContext(ctx, "SELECT current_setting('app.tenant_id', true)").Scan(&bound); err != nil {
		return Event{}, err
	}
	if bound != scope.TenantID || (e.TenantID != "" && e.TenantID != bound) {
		return Event{}, tenancy.ErrTenantContextRequired
	}
	for _, field := range []string{e.Actor, e.Action, e.Resource, e.Outcome} {
		if !safeField.MatchString(field) || credential.MatchString(field) || uuidValue.MatchString(field) {
			return Event{}, ErrInvalidEvent
		}
	}
	for _, field := range []string{e.RequestID, e.TraceID, e.PolicyBundle} {
		if len(field) > 256 || credential.MatchString(field) {
			return Event{}, ErrInvalidEvent
		}
	}
	if e.ID == "" {
		id, err := eventID()
		if err != nil {
			return Event{}, err
		}
		e.ID = id
	}
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now().UTC()
	}
	e.OccurredAt = e.OccurredAt.UTC().Truncate(time.Microsecond)
	e.TenantID = bound
	if len(e.Payload) == 0 {
		e.Payload = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(strings.NewReader(string(e.Payload)))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return Event{}, ErrUnsafePayload
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Event{}, ErrUnsafePayload
	}
	if _, ok := raw.(map[string]any); !ok {
		return Event{}, ErrUnsafePayload
	}
	clean, err := Redact(raw)
	if err != nil {
		return Event{}, err
	}
	if err := ScanSecrets(clean); err != nil {
		return Event{}, err
	}
	e.Payload, err = json.Marshal(clean)
	if err != nil {
		return Event{}, ErrUnsafePayload
	}
	// Transaction advisory lock precedes head lookup, including concurrent first inserts.
	var isolation string
	if err := tx.QueryRowContext(ctx, "SHOW transaction_isolation").Scan(&isolation); err != nil {
		return Event{}, err
	}
	if isolation != "read committed" {
		return Event{}, ErrInvalidEvent
	}
	// an observer in ctx times the wait for this lock and, from its answer, the hold.
	observer := LockObserverFrom(ctx)
	if observer != nil {
		observer.Waiting()
	}
	_, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", bound)
	if observer != nil {
		observer.Acquired(err)
	}
	if err != nil {
		return Event{}, err
	}
	e.PreviousHash = strings.Repeat("0", 64)
	err = tx.QueryRowContext(ctx, "SELECT event_hash FROM audit_events WHERE tenant_id = $1 ORDER BY sequence DESC LIMIT 1", bound).Scan(&e.PreviousHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Event{}, err
	}
	e.EventHash = HashEvent(e, e.PreviousHash)
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events (id, tenant_id, occurred_at, actor, action, resource, outcome, request_id, trace_id, policy_bundle, payload_redacted, previous_hash, event_hash)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, e.ID, e.TenantID, e.OccurredAt, e.Actor, e.Action, e.Resource, e.Outcome, e.RequestID, e.TraceID, e.PolicyBundle, e.Payload, e.PreviousHash, e.EventHash)
	if err != nil {
		return Event{}, err
	}
	valid = true
	return e, nil
}

func eventID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	ms := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
