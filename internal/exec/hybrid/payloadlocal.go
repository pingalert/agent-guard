package hybrid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// DeclaredMetadataFields are the record fields payload-local metadata sync may send to
// control: the control_metadata, customer_authored_metadata, events and
// operational_counters data classes of the data-placement matrix. The
// payloads data class is never a member of this set: with hybrid.payloadLocal true, object
// payload bytes stay in the customer-operated object store and are never placed on a
// request this package sends to control.
var DeclaredMetadataFields = map[string]struct{}{
	"control_metadata":           {},
	"customer_authored_metadata": {},
	"events":                     {},
	"operational_counters":       {},
}

// ErrPayloadFieldNotDeclared fails closed rather than silently dropping an undeclared
// field, which could otherwise be used to smuggle payload bytes into the metadata sync
// path.
var ErrPayloadFieldNotDeclared = errors.New("hybrid: field is not a declared payload-local metadata field")

// PayloadLocalRecord is one syncable record. Payload never leaves the data plane's local
// object store when PayloadLocal is true: MetadataOnly never reads it, and
// PayloadLocalSyncer.Sync never marshals it onto the wire.
type PayloadLocalRecord struct {
	RecordID string
	Metadata map[string]json.RawMessage
	Payload  []byte
}

type metadataOnlyWire struct {
	RecordID string                     `json:"record_id"`
	Metadata map[string]json.RawMessage `json:"metadata"`
}

// MetadataOnly returns the declared-fields-only wire body payload-local sync sends to
// control. It fails closed on any undeclared metadata key rather than silently dropping
// it, and it never reads rec.Payload: the returned bytes structurally cannot carry it.
func MetadataOnly(rec PayloadLocalRecord) ([]byte, error) {
	for key := range rec.Metadata {
		if _, ok := DeclaredMetadataFields[key]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrPayloadFieldNotDeclared, key)
		}
	}
	return json.Marshal(metadataOnlyWire{RecordID: rec.RecordID, Metadata: rec.Metadata})
}

// ErrPayloadLocalNotConfigured reports a syncer missing a required field.
var ErrPayloadLocalNotConfigured = errors.New("hybrid: payload-local syncer not configured")

// ErrPayloadLocalDisabled is returned when PayloadLocal is false: this syncer's only sync
// path is the payload-local one (a topology that is not payload-local does not use it at
// all), so it refuses to run rather than silently sending metadata some other way.
var ErrPayloadLocalDisabled = errors.New("hybrid: payload-local sync called with PayloadLocal false")

// PayloadLocalSyncer sends only MetadataOnly(rec) to control over Client (built by
// NewMTLSClient in production; requireMTLSClient re-validates it on every call). Tenant
// identity is never carried as a header here: control derives it from the mTLS client
// certificate the request arrived on.
type PayloadLocalSyncer struct {
	Client       *http.Client
	Endpoint     string
	PayloadLocal bool
}

// Sync sends rec's declared metadata fields to control. Payload bytes are never included:
// MetadataOnly strips them structurally (the wire struct has no field for them), so there
// is nothing in the request that could carry rec.Payload even by accident.
func (s *PayloadLocalSyncer) Sync(ctx context.Context, rec PayloadLocalRecord) error {
	if s.Client == nil || s.Endpoint == "" {
		return ErrPayloadLocalNotConfigured
	}
	if err := requireMTLSClient(s.Client, s.Endpoint); err != nil {
		return err
	}
	if !s.PayloadLocal {
		return ErrPayloadLocalDisabled
	}
	body, err := MetadataOnly(rec)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "payload-local:"+rec.RecordID)
	resp, err := s.Client.Do(req)
	if err != nil {
		return classifyTransportError(err)
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("hybrid: payload-local sync: status %d", resp.StatusCode)
	}
	return nil
}
