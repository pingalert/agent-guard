package events

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

var ErrInvalidOutboxEvent = errors.New("invalid outbox event")
var safeIdempotencyKey = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
var credentialKey = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)`)
var embeddedURL = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)

type OutboxWriter struct{}

func validateEvent(event *platformv1.PlatformCloudEventV1) error {
	if event == nil || !safeIdempotencyKey.MatchString(event.Idempotencykey) || credentialKey.MatchString(event.Idempotencykey) || strings.TrimSpace(event.Idempotencykey) == "" || event.Data == nil || credentialDataURL(event.Data.AsMap()) {
		return ErrInvalidOutboxEvent
	}
	source, parseErr := url.Parse(event.Source)
	if parseErr != nil || source.User != nil || strings.ContainsAny(event.Source, "?#%") || credentialKey.MatchString(event.Source) || credentialKey.MatchString(event.Subject) {
		return ErrInvalidOutboxEvent
	}
	schema, parseErr := url.Parse(event.Dataschema)
	if parseErr != nil || schema.User != nil || strings.ContainsAny(event.Dataschema, "?#%") || credentialKey.MatchString(event.Dataschema) {
		return ErrInvalidOutboxEvent
	}
	data := protojson.MarshalOptions{EmitUnpopulated: true}.Format(event)
	if _, err := contracts.ParseCloudEventJSON([]byte(data)); err != nil {
		return ErrInvalidOutboxEvent
	}
	return nil
}

func credentialDataURL(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if credentialDataURL(key) || credentialDataURL(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if credentialDataURL(child) {
				return true
			}
		}
	case string:
		for _, match := range embeddedURL.FindAllString(v, -1) {
			candidate := strings.TrimRight(match, ".,;)]}")
			u, err := url.Parse(candidate)
			if err != nil || u.User != nil || u.Hostname() == "" || strings.ContainsAny(candidate, "?#") {
				return true
			}
		}
	}
	return false
}

// AddTx appends only to the caller's already tenant-bound transaction and never commits it.
func (OutboxWriter) AddTx(ctx context.Context, tx *sql.Tx, event *platformv1.PlatformCloudEventV1) (err error) {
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
	var bound string
	if err = tx.QueryRowContext(ctx, "SELECT current_setting('app.tenant_id', true)").Scan(&bound); err != nil {
		return err
	}
	if bound != scope.TenantID || event == nil || event.Tenantid != bound {
		return tenancy.ErrTenantContextRequired
	}
	if err = validateEvent(event); err != nil {
		return err
	}
	// The CloudEvent envelope is canonical; only its data is redacted, never identity extensions.
	clean, redactErr := audit.Redact(event.Data.AsMap())
	if redactErr != nil {
		return ErrInvalidOutboxEvent
	}
	if redactErr = audit.ScanSecrets(clean); redactErr != nil {
		return ErrInvalidOutboxEvent
	}
	copyEvent := proto.Clone(event).(*platformv1.PlatformCloudEventV1)
	copyEvent.Data, redactErr = structpb.NewStruct(clean.(map[string]any))
	if redactErr != nil {
		return ErrInvalidOutboxEvent
	}
	payload, marshalErr := protojson.Marshal(copyEvent)
	if marshalErr != nil {
		return ErrInvalidOutboxEvent
	}
	// The database guard also rejects raw app-role inserts without an audit in this transaction.
	_, err = tx.ExecContext(ctx, `INSERT INTO outbox_events (id,tenant_id,event_type,aggregate_type,aggregate_id,payload,idempotency_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, event.Id, bound, event.Type, event.Type, event.Subject, payload, event.Idempotencykey)
	if err != nil {
		if postgresError, ok := err.(*pq.Error); ok {
			return fmt.Errorf("outbox insert rejected (SQLSTATE %s)", postgresError.Code)
		}
		return errors.New("outbox insert rejected")
	}
	return nil
}
