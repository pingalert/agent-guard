package archive

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	ocsfTenant = "018f7777-7777-7777-8777-777777777778"
	ocsfSchema = "../../../../api/events/schemas/platform.audit.recorded.schema.json"
	ocsfPrev   = "0000000000000000000000000000000000000000000000000000000000000000"
	ocsfHash   = "1111111111111111111111111111111111111111111111111111111111111111"
)

func ocsfItem(seq int64, action, outcome string) TrailItem {
	return TrailItem{Sequence: seq, ID: "018f7777-7777-7777-8777-77777777776c", OccurredAt: "2026-11-30T09:00:00.123456Z",
		Action: action, Resource: "event_subscription", Outcome: outcome, RequestID: "018f7777-7777-7777-8777-777777777701",
		TraceID: "0123456789abcdef0123456789abcdef", PreviousHash: ocsfPrev, EventHash: ocsfHash,
		Payload: json.RawMessage(`{"format":"ocsf"}`), HashVerified: true}
}

func mapOne(t *testing.T, it TrailItem) OCSFRecord {
	t.Helper()
	records, err := OCSFRecordsFrom(ocsfTenant, []TrailItem{it})
	if err != nil || len(records) != 1 {
		t.Fatalf("OCSFRecordsFrom: %d records, %v", len(records), err)
	}
	return records[0]
}

// TestOCSFRecordsFrom (O1): the class, activity, status, time, metadata, api, resource and chain position of
// one row, from export fields only.
func TestOCSFRecordsFrom(t *testing.T) {
	r := mapOne(t, ocsfItem(42, "agp.event_subscription.create", "success"))
	if r.ClassUID != 6003 || r.ClassName != "API Activity" || r.CategoryUID != 6 || r.CategoryName != "Application Activity" {
		t.Fatalf("class %d %q category %d %q", r.ClassUID, r.ClassName, r.CategoryUID, r.CategoryName)
	}
	if r.ActivityID != OCSFActivityCreate || r.ActivityName != "Create" || r.TypeUID != 600301 || r.TypeName != "API Activity: Create" {
		t.Fatalf("activity %d %q type %d %q", r.ActivityID, r.ActivityName, r.TypeUID, r.TypeName)
	}
	if r.StatusID != OCSFStatusSuccess || r.Status != "Success" || r.StatusDetail != "success" || r.SeverityID != 1 || r.Severity != "Informational" {
		t.Fatalf("status %d %q %q severity %d %q", r.StatusID, r.Status, r.StatusDetail, r.SeverityID, r.Severity)
	}
	if r.Time != 1796029200123 {
		t.Fatalf("time %d, want the occurred_at in milliseconds", r.Time)
	}
	m := r.Metadata
	if m.Version != "1.3.0" || m.Product != (OCSFProduct{Name: "agent-guard", VendorName: "agent-guard"}) || m.UID != "018f7777-7777-7777-8777-77777777776c" ||
		m.LogName != "audit_events" || m.TenantUID != ocsfTenant || m.CorrelationUID != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("metadata %+v", m)
	}
	if r.Actor.AppName != "agent-guard" || r.API.Operation != "agp.event_subscription.create" || r.API.Request == nil ||
		r.API.Request.UID != "018f7777-7777-7777-8777-777777777701" || len(r.Resources) != 1 || r.Resources[0].Type != "event_subscription" {
		t.Fatalf("actor %+v api %+v resources %+v", r.Actor, r.API, r.Resources)
	}
	if r.Unmapped.Chain != (OCSFChain{Sequence: 42, PreviousHash: ocsfPrev, EventHash: ocsfHash, HashVerified: true}) {
		t.Fatalf("chain %+v", r.Unmapped.Chain)
	}
	if string(r.Unmapped.Payload) != `{"format":"ocsf"}` {
		t.Fatalf("payload %s", r.Unmapped.Payload)
	}
	bare := ocsfItem(43, "agp.event_subscription.create", "success")
	bare.RequestID, bare.TraceID = "", ""
	if r := mapOne(t, bare); r.API.Request != nil || r.Metadata.CorrelationUID != "" {
		t.Fatalf("an empty request or trace id is still set: %+v %+v", r.API, r.Metadata)
	}
	for action, want := range map[string]int{
		"agp.event_subscription.create": OCSFActivityCreate, "agp.agent.created": OCSFActivityCreate,
		"platform.audit.trail_export": OCSFActivityRead, "platform.audit.privileged_read": OCSFActivityRead,
		"agp.policy.update": OCSFActivityUpdate, "platform.secret.rotate": OCSFActivityUpdate,
		"agp.event_subscription.delete": OCSFActivityDelete, "agp.a2a.peer_call.revoke": OCSFActivityDelete,
		"agp.event_delivery.dead_letter": OCSFActivityOther, "platform.kill.engage": OCSFActivityOther,
		"create": OCSFActivityCreate, "": OCSFActivityOther, "agp.created_by.x": OCSFActivityOther,
	} {
		if got := ocsfActivity(action); got != want {
			t.Errorf("activity of %q = %d, want %d", action, got, want)
		}
	}
	for outcome, want := range map[string][2]any{
		"success": {OCSFStatusSuccess, "Success"}, "delivered": {OCSFStatusSuccess, "Success"},
		"failed": {OCSFStatusFailure, "Failure"}, "denied": {OCSFStatusFailure, "Failure"},
		"retrying": {OCSFStatusOther, "retrying"}, "": {OCSFStatusOther, ""},
	} {
		id, status := ocsfStatus(outcome)
		if id != want[0] || status != want[1] {
			t.Errorf("status of %q = %d %q, want %v", outcome, id, status, want)
		}
	}
	if _, err := OCSFRecordsFrom("tenant-1", []TrailItem{ocsfItem(1, "a.b", "success")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a tenant that is not a UUIDv7: %v", err)
	}
	broken := ocsfItem(1, "a.b", "success")
	broken.OccurredAt = "yesterday"
	if _, err := OCSFRecordsFrom(ocsfTenant, []TrailItem{broken}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an unparsable time: %v", err)
	}
}

func keysOf(t *testing.T, raw []byte) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestOCSFRecordKeySet (O2): the exact keys of a record and of its objects. A key added or renamed fails
// here, and nothing of the audit row beyond export fields (no actor, no policy bundle) is sent.
func TestOCSFRecordKeySet(t *testing.T) {
	raw, err := json.Marshal(mapOne(t, ocsfItem(42, "agp.event_subscription.create", "success")))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"":                 {"activity_id", "activity_name", "actor", "api", "category_name", "category_uid", "class_name", "class_uid", "metadata", "resources", "severity", "severity_id", "status", "status_detail", "status_id", "time", "type_name", "type_uid", "unmapped"},
		"metadata":         {"correlation_uid", "log_name", "product", "tenant_uid", "uid", "version"},
		"actor":            {"app_name"},
		"api":              {"operation", "request"},
		"unmapped":         {"chain", "payload_redacted"},
		"unmapped.chain":   {"event_hash", "hash_verified", "previous_hash", "sequence"},
		"metadata.product": {"name", "vendor_name"},
		"api.request":      {"uid"},
		"resources.0":      {"type"},
	}
	for path, keys := range want {
		node := raw
		for _, step := range strings.Split(path, ".") {
			switch step {
			case "":
				continue
			case "0": // the first element of an array
				var a []json.RawMessage
				if err := json.Unmarshal(node, &a); err != nil || len(a) == 0 {
					t.Fatalf("%q is not a non-empty array: %v", path, err)
				}
				node = a[0]
				continue
			}
			var m map[string]json.RawMessage
			if err := json.Unmarshal(node, &m); err != nil {
				t.Fatal(err)
			}
			node = m[step]
		}
		if got := keysOf(t, node); !slices.Equal(got, keys) {
			t.Errorf("keys of %q = %v, want %v", path, got, keys)
		}
	}
	if strings.Contains(string(raw), "policy_bundle") || strings.Contains(string(raw), "principal:") {
		t.Errorf("record %s carries the policy bundle or the audit actor", raw)
	}
}

// TestOCSFRedaction (O3): the payload passes second redaction; one that still fails the secret
// scan is replaced whole.
func TestOCSFRedaction(t *testing.T) {
	it := ocsfItem(42, "agp.event_subscription.create", "success")
	it.Payload = json.RawMessage(`{"note":"Bearer abcdefghijklmnopqrstuvwxyz0123456789"}`)
	if got := string(mapOne(t, it).Unmapped.Payload); strings.Contains(got, "abcdefghijklmnop") {
		t.Fatalf("payload %s carries the bearer value", got)
	}
	it.Payload = json.RawMessage(`not json`)
	if got := string(mapOne(t, it).Unmapped.Payload); got != `{"payload":"[REDACTED]"}` {
		t.Fatalf("payload %s, want the whole-payload replacement", got)
	}
}

// TestBuildOCSFBody (O4): the envelope's keys and values, the records in order, the byte bound, and at
// least one record whatever its size.
func TestBuildOCSFBody(t *testing.T) {
	var items []TrailItem
	for i := int64(1); i <= 5; i++ {
		items = append(items, ocsfItem(i, "agp.event_subscription.create", "success"))
	}
	records, err := OCSFRecordsFrom(ocsfTenant, items)
	if err != nil {
		t.Fatal(err)
	}
	body, n, err := BuildOCSFBody(records, 1<<20)
	if err != nil || n != 5 {
		t.Fatalf("n %d err %v", n, err)
	}
	if got := keysOf(t, body); !slices.Equal(got, []string{"dataschema", "format", "records"}) {
		t.Fatalf("body keys %v", got)
	}
	var doc struct {
		Format     string       `json:"format"`
		Dataschema string       `json:"dataschema"`
		Records    []OCSFRecord `json:"records"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Format != "ent-harness/ocsf-stream/v1" || doc.Dataschema != "https://schemas.agentguard.pingalert.io/v1/ocsf-audit-record.json" || len(doc.Records) != 5 {
		t.Fatalf("format %q dataschema %q records %d", doc.Format, doc.Dataschema, len(doc.Records))
	}
	for i, r := range doc.Records {
		if r.Unmapped.Chain.Sequence != int64(i+1) {
			t.Fatalf("record %d has sequence %d", i, r.Unmapped.Chain.Sequence)
		}
	}
	one, err := json.Marshal(records[0])
	if err != nil {
		t.Fatal(err)
	}
	head := len(`{"format":"ent-harness/ocsf-stream/v1","dataschema":"https://schemas.agentguard.pingalert.io/v1/ocsf-audit-record.json","records":[`)
	limit := head + 2*len(one) + 1 + 2 // exactly two records fit
	body, n, err = BuildOCSFBody(records, limit)
	if err != nil || n != 2 || len(body) != limit {
		t.Fatalf("bound %d: n %d, %d bytes, %v", limit, n, len(body), err)
	}
	if _, n, _ = BuildOCSFBody(records, limit-1); n != 1 {
		t.Fatalf("bound %d: n %d, want 1", limit-1, n)
	}
	if _, n, _ = BuildOCSFBody(records, 10); n != 1 {
		t.Fatalf("a bound below one record: n %d, want 1", n)
	}
	if _, _, err := BuildOCSFBody(nil, 1<<20); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no records: %v", err)
	}
}

// TestOCSFRecordsMatchCatalogueSchema (O5): every record the mapper builds passes the catalogue schema of
// platform.audit.recorded, which is what subscribers validate against.
func TestOCSFRecordsMatchCatalogueSchema(t *testing.T) {
	f, err := os.Open(ocsfSchema)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	const id = "https://schemas.agentguard.pingalert.io/v1/events/platform.audit.recorded.json"
	if err := c.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	bare := ocsfItem(3, "agp.event_delivery.dead_letter", "failed")
	bare.RequestID, bare.TraceID, bare.HashVerified = "", "", false
	items := []TrailItem{ocsfItem(1, "agp.event_subscription.create", "success"), ocsfItem(2, "platform.audit.trail_export", "retrying"), bare}
	records, err := OCSFRecordsFrom(ocsfTenant, items)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := sch.Validate(v); err != nil {
			t.Errorf("record %s: %v", raw, err)
		}
	}
}
