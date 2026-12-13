package kafka

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"google.golang.org/protobuf/encoding/protojson"
)

// Header names of the record contract. Each appears exactly once on every record.
const (
	HeaderContentType    = "content-type"
	HeaderID             = "ce_id"
	HeaderType           = "ce_type"
	HeaderTenant         = "ce_tenantid"
	HeaderEventKey       = "ce_idempotencykey"
	HeaderTraceparent    = "ce_traceparent"
	HeaderIdempotencyKey = "idempotency-key"

	// ContentType marks the value as a structured-mode CloudEvent.
	ContentType = "application/cloudevents+json"
)

var (
	ErrTenantMismatch = errors.New("kafka: event does not belong to the bound tenant")
	ErrInvalidEvent   = errors.New("kafka: invalid outbox event")
	ErrInvalidRecord  = errors.New("kafka: invalid record")
)

var (
	topicPrefixPattern = regexp.MustCompile(`^[a-z]([a-z0-9.-]{0,126}[a-z0-9])?$`)
	tenantPattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Header is one Kafka record header.
type Header struct {
	Key   string
	Value []byte
}

// Record is the Kafka record of one outbox event.
type Record struct {
	Topic   string
	Key     []byte
	Value   []byte
	Headers []Header
}

// ValidTopicPrefix reports whether prefix is a legal topic prefix (lower-case, at most 128
// characters, so that prefix + "." + tenant id is a legal Kafka topic name).
func ValidTopicPrefix(prefix string) bool { return topicPrefixPattern.MatchString(prefix) }

// Topic is the tenant's topic: one topic per tenant, so broker ACLs can isolate tenants.
func Topic(prefix, tenant string) string { return prefix + "." + tenant }

// IdempotencyKey is the consumer-side deduplication key, derived from the outbox event id.
func IdempotencyKey(eventID string) string { return "outbox:" + eventID }

// Canonical renders the event as canonical JSON: object keys sorted, compact, no HTML
// escaping. protojson output is deliberately not byte-stable; this form is, so a redelivery
// is byte-identical.
func Canonical(event *platformv1.PlatformCloudEventV1) ([]byte, error) {
	if event == nil {
		return nil, ErrInvalidEvent
	}
	raw, err := protojson.Marshal(event)
	if err != nil {
		return nil, ErrInvalidEvent
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, ErrInvalidEvent
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, ErrInvalidEvent
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}

// Encode builds the record for an outbox event of the bound tenant. An event of any other
// tenant is refused: it is never encoded for this tenant's topic.
func Encode(prefix, tenant string, event *platformv1.PlatformCloudEventV1) (Record, error) {
	if event == nil {
		return Record{}, ErrInvalidEvent
	}
	if !ValidTopicPrefix(prefix) || !tenantPattern.MatchString(tenant) || event.Tenantid != tenant {
		return Record{}, ErrTenantMismatch
	}
	if _, err := contracts.ParseCloudEventJSON([]byte(protojson.MarshalOptions{EmitUnpopulated: true}.Format(event))); err != nil {
		return Record{}, ErrInvalidEvent
	}
	value, err := Canonical(event)
	if err != nil {
		return Record{}, err
	}
	return Record{
		Topic: Topic(prefix, tenant),
		Key:   []byte(tenant + "/" + event.Subject),
		Value: value,
		Headers: []Header{
			{HeaderContentType, []byte(ContentType)},
			{HeaderID, []byte(event.Id)},
			{HeaderType, []byte(event.Type)},
			{HeaderTenant, []byte(event.Tenantid)},
			{HeaderEventKey, []byte(event.Idempotencykey)},
			{HeaderTraceparent, []byte(event.Traceparent)},
			{HeaderIdempotencyKey, []byte(IdempotencyKey(event.Id))},
		},
	}, nil
}

// Decode is the consumer side of the contract. It fails closed: a record is accepted only if
// it is exactly what Encode produces for the event in its value and for the consumer's own
// tenant (topic, key, value bytes and every header, each exactly once). It returns the
// event and its deduplication key.
func Decode(prefix, tenant string, record Record) (*platformv1.PlatformCloudEventV1, string, error) {
	if !ValidTopicPrefix(prefix) || !tenantPattern.MatchString(tenant) {
		return nil, "", ErrInvalidRecord
	}
	event, err := contracts.ParseCloudEventJSON(record.Value)
	if err != nil {
		return nil, "", ErrInvalidRecord
	}
	want, err := Encode(prefix, tenant, event)
	if err != nil {
		return nil, "", ErrInvalidRecord
	}
	if record.Topic != want.Topic || !bytes.Equal(record.Key, want.Key) || !bytes.Equal(record.Value, want.Value) || !sameHeaders(record.Headers, want.Headers) {
		return nil, "", ErrInvalidRecord
	}
	return event, IdempotencyKey(event.Id), nil
}

// sameHeaders compares header sets: the same names, each exactly once, with equal values.
func sameHeaders(got, want []Header) bool {
	if len(got) != len(want) {
		return false
	}
	values := make(map[string][]byte, len(got))
	for _, h := range got {
		if _, duplicate := values[h.Key]; duplicate {
			return false
		}
		values[h.Key] = h.Value
	}
	for _, h := range want {
		value, ok := values[h.Key]
		if !ok || !bytes.Equal(value, h.Value) {
			return false
		}
	}
	return true
}
