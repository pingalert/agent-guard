package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

type Event struct {
	ID           string          `json:"id"`
	TenantID     string          `json:"tenant_id"`
	OccurredAt   time.Time       `json:"occurred_at"`
	Actor        string          `json:"actor"`
	Action       string          `json:"action"`
	Resource     string          `json:"resource"`
	Outcome      string          `json:"outcome"`
	RequestID    string          `json:"request_id"`
	TraceID      string          `json:"trace_id"`
	PolicyBundle string          `json:"policy_bundle"`
	Payload      json.RawMessage `json:"payload_redacted"`
	PreviousHash string          `json:"previous_hash"`
	EventHash    string          `json:"event_hash"`
}

// HashEvent frames UTF-8 byte lengths to match audit_crypto.audit_hash in migration 0003.
func HashEvent(e Event, previous string) string {
	if !json.Valid(e.Payload) || len(e.Payload) == 0 || e.OccurredAt.IsZero() {
		return ""
	}
	fields := []string{"ent-harness/audit/v1", e.ID, e.TenantID,
		e.OccurredAt.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z"),
		e.Actor, e.Action, e.Resource, e.Outcome, e.RequestID, e.TraceID,
		e.PolicyBundle, string(e.Payload), previous}
	h := sha256.New()
	for _, field := range fields {
		_, _ = h.Write([]byte(strconv.Itoa(len(field)) + ":" + field))
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum)
}
