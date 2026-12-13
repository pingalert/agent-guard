package archive

// the OCSF mapping of the audit chain. One audit row becomes one OCSF 1.3.0 API Activity
// record (class 6003), built from export projection (exportEvents: the same fields, the same
// re-redacted payload), so the continuous stream never exports more than the one-off export does: no
// actor, no policy bundle, no raw payload. Each record carries its hash-chain position (sequence,
// previous_hash, event_hash) so a SIEM can check that consecutive records link and nothing is missing.
// The record's JSON Schema is the catalogue
// entry platform.audit.recorded (api/events/schemas/platform.audit.recorded.schema.json). The event
// subscription stream (internal/modules/governance/eventsub, stream.go) reads, maps, signs and sends it.

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
)

const (
	// EventAuditRecorded is the catalogue type of the stream: one OCSF record per audit row.
	EventAuditRecorded = "platform.audit.recorded"
	// OCSFStreamFormat versions the signed stream body {format, dataschema, records}.
	OCSFStreamFormat = "ent-harness/ocsf-stream/v1"
	// OCSFRecordSchema is the catalogue entry's dataschema: the record shape every element of records has.
	OCSFRecordSchema = "https://schemas.agentguard.pingalert.io/v1/ocsf-audit-record.json"
	// OCSFVersion is the OCSF schema version the records follow.
	OCSFVersion = "1.3.0"

	ocsfCategoryUID  = 6
	ocsfCategoryName = "Application Activity"
	ocsfClassUID     = 6003
	ocsfClassName    = "API Activity"
	ocsfProduct      = "agent-guard"
	ocsfLogName      = "audit_events"
)

// OCSF activity and status ids (API Activity).
const (
	OCSFActivityCreate = 1
	OCSFActivityRead   = 2
	OCSFActivityUpdate = 3
	OCSFActivityDelete = 4
	OCSFActivityOther  = 99

	OCSFStatusSuccess = 1
	OCSFStatusFailure = 2
	OCSFStatusOther   = 99
)

var activityNames = map[int]string{OCSFActivityCreate: "Create", OCSFActivityRead: "Read", OCSFActivityUpdate: "Update",
	OCSFActivityDelete: "Delete", OCSFActivityOther: "Other"}

// verbActivity maps the last word of an audit action (after the last "." and "_") to an activity.
var verbActivity = map[string]int{
	"create": OCSFActivityCreate, "created": OCSFActivityCreate, "register": OCSFActivityCreate,
	"read": OCSFActivityRead, "list": OCSFActivityRead, "get": OCSFActivityRead, "export": OCSFActivityRead,
	"update": OCSFActivityUpdate, "updated": OCSFActivityUpdate, "replace": OCSFActivityUpdate, "rotate": OCSFActivityUpdate,
	"delete": OCSFActivityDelete, "deleted": OCSFActivityDelete, "revoke": OCSFActivityDelete, "remove": OCSFActivityDelete,
}

var outcomeStatus = map[string]int{
	"success": OCSFStatusSuccess, "succeeded": OCSFStatusSuccess, "allowed": OCSFStatusSuccess, "delivered": OCSFStatusSuccess,
	"failed": OCSFStatusFailure, "failure": OCSFStatusFailure, "denied": OCSFStatusFailure, "rejected": OCSFStatusFailure,
	"refused": OCSFStatusFailure, "error": OCSFStatusFailure,
}

// OCSFRecord is one audit row as an OCSF API Activity record. The key set is pinned by TestOCSFRecordKeySet.
type OCSFRecord struct {
	ActivityID   int            `json:"activity_id"`
	ActivityName string         `json:"activity_name"`
	CategoryUID  int            `json:"category_uid"`
	CategoryName string         `json:"category_name"`
	ClassUID     int            `json:"class_uid"`
	ClassName    string         `json:"class_name"`
	TypeUID      int            `json:"type_uid"`
	TypeName     string         `json:"type_name"`
	SeverityID   int            `json:"severity_id"`
	Severity     string         `json:"severity"`
	StatusID     int            `json:"status_id"`
	Status       string         `json:"status"`
	StatusDetail string         `json:"status_detail"`
	Time         int64          `json:"time"`
	Metadata     OCSFMetadata   `json:"metadata"`
	Actor        OCSFActor      `json:"actor"`
	API          OCSFAPI        `json:"api"`
	Resources    []OCSFResource `json:"resources"`
	Unmapped     OCSFUnmapped   `json:"unmapped"`
}

type OCSFMetadata struct {
	Version        string      `json:"version"`
	Product        OCSFProduct `json:"product"`
	UID            string      `json:"uid"`
	LogName        string      `json:"log_name"`
	TenantUID      string      `json:"tenant_uid"`
	CorrelationUID string      `json:"correlation_uid,omitempty"`
}

type OCSFProduct struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
}

// OCSFActor names the platform that recorded the row; the audit actor is not exported (parity).
type OCSFActor struct {
	AppName string `json:"app_name"`
}

type OCSFAPI struct {
	Operation string       `json:"operation"`
	Request   *OCSFRequest `json:"request,omitempty"`
}

type OCSFRequest struct {
	UID string `json:"uid"`
}

type OCSFResource struct {
	Type string `json:"type"`
}

// OCSFUnmapped holds what OCSF has no attribute for: the hash-chain position and the redacted payload.
type OCSFUnmapped struct {
	Chain   OCSFChain       `json:"chain"`
	Payload json.RawMessage `json:"payload_redacted"`
}

type OCSFChain struct {
	Sequence     int64  `json:"sequence"`
	PreviousHash string `json:"previous_hash"`
	EventHash    string `json:"event_hash"`
	HashVerified bool   `json:"hash_verified"`
}

// ocsfActivity is the activity of an audit action: the last word of its last segment, or Other.
func ocsfActivity(action string) int {
	last := action[strings.LastIndexByte(action, '.')+1:]
	if id, ok := verbActivity[last[strings.LastIndexByte(last, '_')+1:]]; ok {
		return id
	}
	return OCSFActivityOther
}

// ocsfStatus maps an audit outcome; an outcome outside the table is Other with the outcome as its status.
func ocsfStatus(outcome string) (int, string) {
	switch outcomeStatus[outcome] {
	case OCSFStatusSuccess:
		return OCSFStatusSuccess, "Success"
	case OCSFStatusFailure:
		return OCSFStatusFailure, "Failure"
	}
	return OCSFStatusOther, outcome
}

// OCSFRecordsFrom maps chain-ordered items of tenantID through export projection. An item whose
// time does not parse is ErrInvalid; nothing else fails.
func OCSFRecordsFrom(tenantID string, items []TrailItem) ([]OCSFRecord, error) {
	if !uuidV7.MatchString(tenantID) {
		return nil, ErrInvalid
	}
	out := make([]OCSFRecord, 0, len(items))
	for _, e := range exportEvents(Trail{TenantID: tenantID, Items: items}) {
		at, err := time.Parse(time.RFC3339Nano, e.OccurredAt)
		if err != nil {
			return nil, ErrInvalid
		}
		activity := ocsfActivity(e.Action)
		statusID, status := ocsfStatus(e.Outcome)
		r := OCSFRecord{ActivityID: activity, ActivityName: activityNames[activity], CategoryUID: ocsfCategoryUID,
			CategoryName: ocsfCategoryName, ClassUID: ocsfClassUID, ClassName: ocsfClassName,
			TypeUID: ocsfClassUID*100 + activity, TypeName: ocsfClassName + ": " + activityNames[activity],
			SeverityID: 1, Severity: "Informational", StatusID: statusID, Status: status, StatusDetail: e.Outcome,
			Time: at.UnixMilli(),
			Metadata: OCSFMetadata{Version: OCSFVersion, Product: OCSFProduct{Name: ocsfProduct, VendorName: ocsfProduct},
				UID: e.ID, LogName: ocsfLogName, TenantUID: tenantID, CorrelationUID: e.TraceID},
			Actor:     OCSFActor{AppName: ocsfProduct},
			API:       OCSFAPI{Operation: e.Action},
			Resources: []OCSFResource{{Type: e.Resource}},
			Unmapped: OCSFUnmapped{Chain: OCSFChain{Sequence: e.Sequence, PreviousHash: e.PreviousHash, EventHash: e.EventHash,
				HashVerified: e.HashVerified}, Payload: e.Payload},
		}
		if e.RequestID != "" {
			r.API.Request = &OCSFRequest{UID: e.RequestID}
		}
		out = append(out, r)
	}
	return out, nil
}

// BuildOCSFBody is the signed stream body {format, dataschema, records} holding the longest prefix of
// records whose body stays within maxBytes, and always the first record. It returns the body and how many
// records it holds.
func BuildOCSFBody(records []OCSFRecord, maxBytes int) ([]byte, int, error) {
	if len(records) == 0 {
		return nil, 0, ErrInvalid
	}
	head, err := json.Marshal(struct {
		Format     string `json:"format"`
		Dataschema string `json:"dataschema"`
	}{OCSFStreamFormat, OCSFRecordSchema})
	if err != nil {
		return nil, 0, ErrInvalid
	}
	body := append(head[:len(head)-1], `,"records":[`...)
	n := 0
	for _, r := range records {
		line, err := json.Marshal(r)
		if err != nil {
			return nil, 0, ErrInvalid
		}
		if n > 0 && len(body)+1+len(line)+2 > maxBytes {
			break
		}
		if n > 0 {
			body = append(body, ',')
		}
		body = append(body, line...)
		n++
	}
	return append(body, "]}"...), n, nil
}

// ChainItemsAfter reads up to limit rows of the bound tenant's audit chain after sequence after, in chain
// order, each with its hash recomputed (HashVerified). tx must be bound to tenantID (tenancy.BindTx).
// Chain order is visibility order only because every writer locks the tenant before drawing the sequence (audit.AppendTx).
func ChainItemsAfter(ctx context.Context, tx *sql.Tx, tenantID string, after int64, limit int) ([]TrailItem, error) {
	evs, err := auditEventsAfter(ctx, tx, tenantID, after, math.MaxInt64, limit)
	if err != nil {
		return nil, err
	}
	items := make([]TrailItem, 0, len(evs))
	for _, se := range evs {
		e, err := se.AuditEvent(tenantID)
		if err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, TrailItem{Sequence: se.Sequence, ID: se.ID, OccurredAt: se.OccurredAt, Action: se.Action,
			Resource: se.Resource, Outcome: se.Outcome, RequestID: se.RequestID, TraceID: se.TraceID, PreviousHash: se.PreviousHash,
			EventHash: se.EventHash, Payload: json.RawMessage(se.Payload), HashVerified: audit.HashEvent(e, se.PreviousHash) == se.EventHash})
	}
	return items, nil
}
