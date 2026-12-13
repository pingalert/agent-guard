package kafka

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"google.golang.org/protobuf/proto"
)

const (
	tenantA = "01999999-0000-7000-8000-000000000001"
	tenantB = "01999999-0000-7000-8000-000000000002"
	prefix  = "platform.events"
)

func parityEvent(t testing.TB) *platformv1.PlatformCloudEventV1 {
	t.Helper()
	raw, err := os.ReadFile("testdata/parity-cloudevent.json")
	if err != nil {
		t.Fatal(err)
	}
	event, err := contracts.ParseCloudEventJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	return event
}

type goldenRecord struct {
	Topic   string      `json:"topic"`
	Key     string      `json:"key"`
	Value   string      `json:"value"`
	Headers [][2]string `json:"headers"`
}

func golden(t testing.TB) goldenRecord {
	t.Helper()
	raw, err := os.ReadFile("testdata/parity-record.json")
	if err != nil {
		t.Fatal(err)
	}
	var g goldenRecord
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&g); err != nil {
		t.Fatal(err)
	}
	return g
}

func parityRecord(t testing.TB) Record {
	t.Helper()
	record, err := Encode(prefix, tenantA, parityEvent(t))
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// F4: topic, key, value and headers of the Kafka record equal the recorded fixture and the
// outbox event (payload parity), and the consumer decodes the same event back.
func TestEncodeRecordParity(t *testing.T) {
	event, want := parityEvent(t), golden(t)
	record := parityRecord(t)
	if record.Topic != want.Topic || string(record.Key) != want.Key || string(record.Value) != want.Value {
		t.Fatalf("record differs from the recorded fixture:\n topic %q\n key   %q\n value %s", record.Topic, record.Key, record.Value)
	}
	if len(record.Headers) != len(want.Headers) {
		t.Fatalf("headers: %v", record.Headers)
	}
	for i, h := range record.Headers {
		if h.Key != want.Headers[i][0] || string(h.Value) != want.Headers[i][1] {
			t.Fatalf("header %d = %s: %s, want %v", i, h.Key, h.Value, want.Headers[i])
		}
	}
	if record.Topic != prefix+"."+event.Tenantid || string(record.Key) != event.Tenantid+"/"+event.Subject {
		t.Fatal("topic and key must carry the tenant")
	}
	headers := map[string]string{}
	for _, h := range record.Headers {
		headers[h.Key] = string(h.Value)
	}
	if headers[HeaderTenant] != event.Tenantid || headers[HeaderID] != event.Id || headers[HeaderEventKey] != event.Idempotencykey ||
		headers[HeaderType] != event.Type || headers[HeaderTraceparent] != event.Traceparent || headers[HeaderIdempotencyKey] != "outbox:"+event.Id {
		t.Fatalf("headers do not mirror the event: %v", headers)
	}
	parsed, err := contracts.ParseCloudEventJSON(record.Value)
	if err != nil || !proto.Equal(parsed, event) {
		t.Fatalf("value is not the outbox event: %v", err)
	}
	decoded, key, err := Decode(prefix, tenantA, record)
	if err != nil || !proto.Equal(decoded, event) || key != IdempotencyKey(event.Id) {
		t.Fatalf("decode: %v %q", err, key)
	}
}

// F4 (idempotent replay): protojson output is not byte-stable, the record is.
func TestEncodeIsDeterministic(t *testing.T) {
	first := parityRecord(t)
	for i := 0; i < 64; i++ {
		next := parityRecord(t)
		if next.Topic != first.Topic || !bytes.Equal(next.Key, first.Key) || !bytes.Equal(next.Value, first.Value) || len(next.Headers) != len(first.Headers) {
			t.Fatalf("encoding %d differs", i)
		}
		for j := range next.Headers {
			if next.Headers[j].Key != first.Headers[j].Key || !bytes.Equal(next.Headers[j].Value, first.Headers[j].Value) {
				t.Fatalf("header %d differs on encoding %d", j, i)
			}
		}
	}
	decoded, _, err := Decode(prefix, tenantA, first)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Canonical(decoded)
	if err != nil || !bytes.Equal(again, first.Value) {
		t.Fatalf("canonical form is not a fixed point: %v", err)
	}
	// The JSON escape of '<' must not appear: HTML escaping is off.
	if bytes.Contains(first.Value, []byte(`\u00`+`3c`)) || !bytes.Contains(first.Value, []byte(`a<b&c`)) || bytes.Contains(first.Value, []byte("\n")) {
		t.Fatalf("value must be compact and unescaped: %s", first.Value)
	}
}

// F5: an event of another tenant is never encoded for this tenant's topic.
func TestEncodeRefusesForeignTenant(t *testing.T) {
	if _, err := Encode(prefix, tenantB, parityEvent(t)); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("foreign tenant encoded: %v", err)
	}
	for _, tenant := range []string{"", "not-a-tenant", "01999999-0000-7000-8000-00000000000A"} {
		if _, err := Encode(prefix, tenant, parityEvent(t)); err == nil {
			t.Fatalf("tenant %q accepted", tenant)
		}
	}
	if _, err := Encode(prefix, tenantA, nil); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("nil event: %v", err)
	}
	broken := parityEvent(t)
	broken.Traceparent = ""
	if _, err := Encode(prefix, tenantA, broken); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("invalid event encoded: %v", err)
	}
}

func TestTopicIsTenantScoped(t *testing.T) {
	if Topic(prefix, tenantA) == Topic(prefix, tenantB) {
		t.Fatal("tenants share a topic")
	}
	for _, bad := range []string{"", "Platform", "9events", "a b", "a_b", "a/b", "a*", strings.Repeat("a", 129), ".events", "events."} {
		if ValidTopicPrefix(bad) {
			t.Fatalf("prefix %q accepted", bad)
		}
		if _, err := Encode(bad, tenantA, parityEvent(t)); err == nil {
			t.Fatalf("encode accepted prefix %q", bad)
		}
	}
	for _, good := range []string{"platform.events", "a", "acme-prod.events.v1"} {
		if !ValidTopicPrefix(good) {
			t.Fatalf("prefix %q rejected", good)
		}
	}
}

func setHeader(r Record, key, value string) Record {
	out := Record{Topic: r.Topic, Key: append([]byte(nil), r.Key...), Value: append([]byte(nil), r.Value...)}
	for _, h := range r.Headers {
		if h.Key == key {
			out.Headers = append(out.Headers, Header{Key: key, Value: []byte(value)})
		} else {
			out.Headers = append(out.Headers, h)
		}
	}
	return out
}

// F6: the consumer accepts a record only when topic, key, every header and the value agree
// with each other and with its own tenant.
func TestDecodeRejectsTamperedRecord(t *testing.T) {
	good := parityRecord(t)
	if _, _, err := Decode(prefix, tenantA, good); err != nil {
		t.Fatal(err)
	}
	dropHeader := func(key string) Record {
		out := Record{Topic: good.Topic, Key: good.Key, Value: good.Value}
		for _, h := range good.Headers {
			if h.Key != key {
				out.Headers = append(out.Headers, h)
			}
		}
		return out
	}
	withValue := func(old, next string) Record {
		out := setHeader(good, "", "")
		out.Value = []byte(strings.Replace(string(good.Value), old, next, 1))
		if bytes.Equal(out.Value, good.Value) {
			t.Fatalf("fixture has no %q", old)
		}
		return out
	}
	cases := map[string]Record{
		"wrong topic":             {Topic: Topic(prefix, tenantB), Key: good.Key, Value: good.Value, Headers: good.Headers},
		"other prefix":            {Topic: Topic("other.events", tenantA), Key: good.Key, Value: good.Value, Headers: good.Headers},
		"wrong key tenant":        {Topic: good.Topic, Key: []byte(tenantB + "/dataset/01999999-0000-7000-8000-0000000000d1"), Value: good.Value, Headers: good.Headers},
		"wrong key subject":       {Topic: good.Topic, Key: []byte(tenantA + "/dataset/other"), Value: good.Value, Headers: good.Headers},
		"empty key":               {Topic: good.Topic, Value: good.Value, Headers: good.Headers},
		"tenant header":           setHeader(good, HeaderTenant, tenantB),
		"id header":               setHeader(good, HeaderID, "01999999-0000-7000-8000-0000000000a2"),
		"type header":             setHeader(good, HeaderType, "platform.event.deleted"),
		"event key header":        setHeader(good, HeaderEventKey, "parity-key-2"),
		"traceparent header":      setHeader(good, HeaderTraceparent, "00-11111111111111111111111111111111-3333333333333333-01"),
		"idempotency key header":  setHeader(good, HeaderIdempotencyKey, "outbox:01999999-0000-7000-8000-0000000000a2"),
		"bare idempotency key":    setHeader(good, HeaderIdempotencyKey, "01999999-0000-7000-8000-0000000000a1"),
		"content type":            setHeader(good, HeaderContentType, "application/json"),
		"missing idempotency key": dropHeader(HeaderIdempotencyKey),
		"missing tenant header":   dropHeader(HeaderTenant),
		"missing content type":    dropHeader(HeaderContentType),
		"duplicate tenant header": {Topic: good.Topic, Key: good.Key, Value: good.Value, Headers: append(append([]Header(nil), good.Headers...), Header{Key: HeaderTenant, Value: []byte(tenantA)})},
		"unknown header":          {Topic: good.Topic, Key: good.Key, Value: good.Value, Headers: append(append([]Header(nil), good.Headers...), Header{Key: "x-extra", Value: []byte("1")})},
		"value tenant":            withValue(`"tenantid":"`+tenantA, `"tenantid":"`+tenantB),
		"value id":                withValue(`"id":"01999999-0000-7000-8000-0000000000a1"`, `"id":"01999999-0000-7000-8000-0000000000a2"`),
		"value not a cloud event": {Topic: good.Topic, Key: good.Key, Value: []byte(`{"id":"x"}`), Headers: good.Headers},
		"value not json":          {Topic: good.Topic, Key: good.Key, Value: []byte("not json"), Headers: good.Headers},
		"value not canonical":     {Topic: good.Topic, Key: good.Key, Value: append([]byte(" "), good.Value...), Headers: good.Headers},
		"empty value":             {Topic: good.Topic, Key: good.Key, Headers: good.Headers},
	}
	for name, record := range cases {
		t.Run(name, func(t *testing.T) {
			if event, key, err := Decode(prefix, tenantA, record); !errors.Is(err, ErrInvalidRecord) || event != nil || key != "" {
				t.Fatalf("tampered record accepted: %v %q %v", event, key, err)
			}
		})
	}
	// A record that is intact for tenant A is still refused by a consumer bound to tenant B.
	if _, _, err := Decode(prefix, tenantB, good); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("foreign-tenant consumer accepted the record: %v", err)
	}
	if _, _, err := Decode(prefix, "", good); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("unbound consumer accepted the record: %v", err)
	}
}
