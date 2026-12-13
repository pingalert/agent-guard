package siemsink

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func keysOf(t *testing.T, raw []byte) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// at walks a dotted path of object keys ("0" is an array's first element) from raw.
func at(t *testing.T, raw []byte, path string) []byte {
	t.Helper()
	for _, step := range strings.Split(path, ".") {
		if step == "" {
			continue
		}
		if step == "0" {
			var a []json.RawMessage
			if err := json.Unmarshal(raw, &a); err != nil || len(a) == 0 {
				t.Fatalf("%q is not a non-empty array: %v", path, err)
			}
			raw = a[0]
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		raw = m[step]
	}
	return raw
}

// TestSentinelRows: each column of a row is the record's field it documents.
func TestSentinelRows(t *testing.T) {
	records := fxRecords(t, 2)
	rows := SentinelRows(records)
	if len(rows) != 2 {
		t.Fatalf("%d rows", len(rows))
	}
	r := rows[0]
	if r.TimeGenerated != "2026-11-30T09:00:00.123Z" || r.EventUID != "018f7777-7777-7777-8777-77777777776c" || r.TenantUID != fxTenant {
		t.Fatalf("time, uid, tenant: %+v", r)
	}
	if r.Operation != "agp.event_subscription.create" || r.ObjectType != "event_subscription" || r.ActivityID != 1 ||
		r.ActivityName != "Create" || r.ClassUID != 6003 || r.TypeUID != 600301 {
		t.Fatalf("operation, object, activity, class: %+v", r)
	}
	if r.StatusID != 1 || r.Status != "Success" || r.StatusDetail != "success" || r.SeverityID != 1 || r.Severity != "Informational" {
		t.Fatalf("status, severity: %+v", r)
	}
	if r.RequestUID != "018f7777-7777-7777-8777-777777777701" || r.CorrelationUID != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("request, correlation: %+v", r)
	}
	if r.ChainSequence != 41 || rows[1].ChainSequence != 42 || r.PreviousHash != fxPrev || r.EventHash != fxHash || !r.HashVerified {
		t.Fatalf("chain: %+v %+v", r, rows[1])
	}
	if string(r.PayloadRedacted) != `{"format":"sentinel"}` || r.OCSFVersion != "1.3.0" || r.Product != "agent-guard" {
		t.Fatalf("payload, version, product: %+v", r)
	}
	if rows[1].StatusID != 2 || rows[1].Status != "Failure" || rows[1].StatusDetail != "denied" {
		t.Fatalf("second row status: %+v", rows[1])
	}
	records[0].API.Request, records[0].Resources = nil, nil
	if bare := SentinelRows(records[:1])[0]; bare.RequestUID != "" || bare.ObjectType != "" {
		t.Fatalf("no request or resource: %+v", bare)
	}
}

// TestSentinelRowKeySet: the exact columns of a row; a column added or renamed fails here.
func TestSentinelRowKeySet(t *testing.T) {
	raw, err := json.Marshal(SentinelRows(fxRecords(t, 1))[0])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ActivityId", "ActivityName", "ChainSequence", "ClassUid", "CorrelationUid", "EventHash", "EventUid",
		"HashVerified", "ObjectType", "OcsfVersion", "Operation", "PayloadRedacted", "PreviousHash", "Product", "RequestUid",
		"Severity", "SeverityId", "Status", "StatusDetail", "StatusId", "TenantUid", "TimeGenerated", "TypeUid"}
	if got := keysOf(t, raw); !slices.Equal(got, want) {
		t.Fatalf("columns = %v, want %v", got, want)
	}
}

// TestUDMEvents (S3): each UDM field is the record's field it documents; the action follows the status.
func TestUDMEvents(t *testing.T) {
	events := UDMEvents(fxRecords(t, 4))
	e := events[0]
	m := e.Metadata
	if m.EventTimestamp != "2026-11-30T09:00:00.123Z" || m.EventType != "GENERIC_EVENT" || m.VendorName != "agent-guard" ||
		m.ProductName != "agent-guard" || m.ProductEventType != "agp.event_subscription.create" ||
		m.ProductLogID != "018f7777-7777-7777-8777-77777777776c" || m.Description != "API Activity: Create" {
		t.Fatalf("metadata %+v", m)
	}
	if e.Principal.Application != "agent-guard" || e.Target.Application != "agent-guard" || e.Target.Resource.ResourceSubtype != "event_subscription" {
		t.Fatalf("principal %+v target %+v", e.Principal, e.Target)
	}
	a := e.Additional
	if a.TenantUID != fxTenant || a.RequestUID != "018f7777-7777-7777-8777-777777777701" || a.CorrelationUID != "0123456789abcdef0123456789abcdef" ||
		a.ChainSequence != "41" || a.PreviousHash != fxPrev || a.EventHash != fxHash || !a.HashVerified || a.OCSFClassUID != 6003 ||
		a.OCSFActivityID != 1 || a.OCSFStatusID != 1 || string(a.Payload) != `{"format":"sentinel"}` {
		t.Fatalf("additional %+v", a)
	}
	summaries := []string{"success", "denied", "failed", "pending"}
	for i, want := range []string{"ALLOW", "BLOCK", "FAIL", "UNKNOWN_ACTION"} {
		if got := events[i].SecurityResult; len(got) != 1 || !slices.Equal(got[0].Action, []string{want}) || got[0].Summary != summaries[i] {
			t.Errorf("event %d security result %+v, want %s", i, got, want)
		}
	}
}

// TestUDMEventKeySet: the exact keys of an event and of its objects.
func TestUDMEventKeySet(t *testing.T) {
	raw, err := json.Marshal(UDMEvents(fxRecords(t, 1))[0])
	if err != nil {
		t.Fatal(err)
	}
	for path, keys := range map[string][]string{
		"":                  {"additional", "metadata", "principal", "security_result", "target"},
		"metadata":          {"description", "event_timestamp", "event_type", "product_event_type", "product_log_id", "product_name", "vendor_name"},
		"principal":         {"application"},
		"target":            {"application", "resource"},
		"target.resource":   {"resource_subtype"},
		"security_result.0": {"action", "summary"},
		"additional": {"chain_sequence", "correlation_uid", "event_hash", "hash_verified", "ocsf_activity_id", "ocsf_class_uid",
			"ocsf_status_id", "payload_redacted", "previous_hash", "request_uid", "tenant_uid"},
	} {
		if got := keysOf(t, at(t, raw, path)); !slices.Equal(got, keys) {
			t.Errorf("keys of %q = %v, want %v", path, got, keys)
		}
	}
}

// TestSinkBodies: the request bodies equal the recorded fixtures, and the byte bound keeps the longest
// prefix that fits and always the first record.
func TestSinkBodies(t *testing.T) {
	records := fxRecords(t, 2)
	c, err := parseSentinel(sentinelDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	s, err := parseSecOps(secopsDoc(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]sink{"testdata/sentinel_request.json": c, "testdata/secops_request.json": s} {
		body, n, err := got.body(records)
		if err != nil || n != 2 {
			t.Fatalf("%s: %d records, %v", name, n, err)
		}
		want, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body, bytes.TrimSpace(want)) {
			t.Errorf("%s:\n got %s\nwant %s", name, body, bytes.TrimSpace(want))
		}
	}
	two, _, _ := batch("[", "]", SentinelRows(records), 1<<20)
	if _, n, err := batch("[", "]", SentinelRows(records), len(two)); err != nil || n != 2 {
		t.Fatalf("a bound equal to the two-row body: %d rows %v", n, err)
	}
	one, _, _ := batch("[", "]", SentinelRows(records[:1]), 1<<20)
	if body, n, err := batch("[", "]", SentinelRows(records), len(one)+1); err != nil || n != 1 || !bytes.Equal(body, one) {
		t.Fatalf("a bound one byte short of two rows: %d rows %v", n, err)
	}
	if _, n, err := batch("[", "]", SentinelRows(records), 10); err != nil || n != 1 {
		t.Fatalf("a bound below one row still holds the first: %d %v", n, err)
	}
	if _, _, err := batch("[", "]", SentinelRows(nil), 1<<20); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an empty batch: %v", err)
	}
	if sentinelMaxBody > 1_000_000 || secopsMaxBody > 1_000_000 {
		t.Fatalf("a sink's bound is above the documented 1 MB request limit")
	}
}

// TestParseCredentials: a document a sink cannot use is ErrCredentials, never a request.
func TestParseCredentials(t *testing.T) {
	good := map[string]string{"tenant_id": fxEntraTenant, "client_id": fxClientID, "client_secret": fxSecret,
		"dcr_immutable_id": fxDCR, "stream_name": fxStream}
	for name, edit := range map[string]func(map[string]string){
		"no tenant":           func(m map[string]string) { delete(m, "tenant_id") },
		"tenant not a guid":   func(m map[string]string) { m["tenant_id"] = "contoso.onmicrosoft.com" },
		"tenant with a path":  func(m map[string]string) { m["tenant_id"] = fxEntraTenant + "/x" },
		"no secret":           func(m map[string]string) { m["client_secret"] = "" },
		"secret with a space": func(m map[string]string) { m["client_secret"] = "a b" },
		"dcr not immutable":   func(m map[string]string) { m["dcr_immutable_id"] = "my-rule" },
		"stream not custom":   func(m map[string]string) { m["stream_name"] = "Microsoft-Syslog" },
		"stream with a path":  func(m map[string]string) { m["stream_name"] = "Custom-A/../b" },
	} {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		edit(m)
		doc, _ := json.Marshal(m)
		if _, err := parseSentinel(doc); !errors.Is(err, ErrCredentials) {
			t.Errorf("sentinel %s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{"empty": "", "not json": "client_secret", "two values": `{} {}`, "an array": `[]`,
		"too long": `{"x":"` + strings.Repeat("a", maxDocument) + `"}`} {
		if _, err := parseSentinel([]byte(doc)); !errors.Is(err, ErrCredentials) {
			t.Errorf("sentinel document %s: %v", name, err)
		}
	}
	if _, err := parseSentinel(sentinelDoc(t)); err != nil {
		t.Fatalf("the fixture document: %v", err)
	}
	var good2 map[string]string
	if err := json.Unmarshal(secopsDoc(t), &good2); err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(map[string]string){
		"no customer":         func(m map[string]string) { delete(m, "customer_id") },
		"customer not a uuid": func(m map[string]string) { m["customer_id"] = "acme" },
		"no email":            func(m map[string]string) { delete(m, "client_email") },
		"key id with a slash": func(m map[string]string) { m["private_key_id"] = "a/b" },
		"key not pem":         func(m map[string]string) { m["private_key"] = "0123456789abcdef" },
		"key of a cert": func(m map[string]string) {
			m["private_key"] = strings.ReplaceAll(m["private_key"], "PRIVATE KEY", "CERTIFICATE")
		},
		"key too small": func(m map[string]string) { m["private_key"] = pkcs8(t, small) },
		"key and more":  func(m map[string]string) { m["private_key"] += "trailing" },
	} {
		m := map[string]string{}
		for k, v := range good2 {
			m[k] = v
		}
		edit(m)
		doc, _ := json.Marshal(m)
		if _, err := parseSecOps(doc); !errors.Is(err, ErrCredentials) {
			t.Errorf("secops %s: %v", name, err)
		}
	}
}

// TestSendSentinel: client credentials at the operator's authority with the Logs Ingestion scope, then
// the rows to the rule's stream with the bearer token; the token is reused until it nears expiry.
func TestSendSentinel(t *testing.T) {
	f := newFake(t, entraAnswer(3599), http.StatusNoContent)
	now := fxNow
	s := f.sender(t, &now)
	n, status, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 3))
	if err != nil || n != 3 || status != http.StatusNoContent {
		t.Fatalf("send: %d %d %v", n, status, err)
	}
	tokens, ingests := f.got()
	if len(tokens) != 1 || len(ingests) != 1 {
		t.Fatalf("%d token and %d ingestion requests", len(tokens), len(ingests))
	}
	tr := tokens[0]
	if tr.host != "login.example.com" || tr.path != "/"+fxEntraTenant+"/oauth2/v2.0/token" || tr.contentType != "application/x-www-form-urlencoded" ||
		tr.form.Get("grant_type") != "client_credentials" || tr.form.Get("client_id") != fxClientID ||
		tr.form.Get("client_secret") != fxSecret || tr.form.Get("scope") != "https://monitor.azure.com//.default" || len(tr.form) != 4 {
		t.Fatalf("token request %+v", tr)
	}
	in := ingests[0]
	if in.host != "ingest.example.com" || in.path != "/dataCollectionRules/"+fxDCR+"/streams/"+fxStream || in.query != "api-version=2023-01-01" ||
		in.auth != "Bearer "+fxEntraToken || in.contentType != "application/json" {
		t.Fatalf("ingestion request %+v", in)
	}
	var rows []SentinelRow
	if err := json.Unmarshal(in.body, &rows); err != nil || len(rows) != 3 || rows[2].ChainSequence != 43 {
		t.Fatalf("rows %s: %v", in.body, err)
	}
	now = fxNow.Add(3599*time.Second - refreshBefore - time.Second)
	if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1)); err != nil {
		t.Fatal(err)
	}
	if tokens, _ := f.got(); len(tokens) != 1 {
		t.Fatalf("a fresh token was not reused: %d token requests", len(tokens))
	}
	now = fxNow.Add(3599*time.Second - refreshBefore)
	if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1)); err != nil {
		t.Fatal(err)
	}
	if tokens, _ := f.got(); len(tokens) != 2 {
		t.Fatalf("a token near expiry was reused: %d token requests", len(tokens))
	}
}

// TestSendSecOps: a JWT bearer assertion signed with the service key for the ingestion scope at the
// operator's token endpoint (never the key file's token_uri), then the UDM events with the customer id.
func TestSendSecOps(t *testing.T) {
	f := newFake(t, googleAnswer(3599), http.StatusOK)
	now := fxNow
	s := f.sender(t, &now)
	n, status, err := s.Send(context.Background(), KindSecOps, fxSecOpsEndpoint, secopsDoc(t), fxRecords(t, 2))
	if err != nil || n != 2 || status != http.StatusOK {
		t.Fatalf("send: %d %d %v", n, status, err)
	}
	tokens, ingests := f.got()
	if len(tokens) != 1 || len(ingests) != 1 {
		t.Fatalf("%d token and %d ingestion requests", len(tokens), len(ingests))
	}
	tr := tokens[0]
	if tr.host != "oauth2.example.com" || tr.path != "/token" || tr.form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || len(tr.form) != 2 {
		t.Fatalf("token request %+v", tr)
	}
	header, claims := verifyAssertion(t, tr.form.Get("assertion"))
	if header["alg"] != "RS256" || header["typ"] != "JWT" || header["kid"] != fxKeyID || len(header) != 3 {
		t.Fatalf("jwt header %v", header)
	}
	if claims["iss"] != fxEmail || claims["scope"] != "https://www.googleapis.com/auth/malachite-ingestion" || claims["aud"] != fxGoogleOAuth2URL ||
		claims["iat"] != float64(fxNow.Unix()) || claims["exp"] != float64(fxNow.Add(time.Hour).Unix()) || len(claims) != 5 {
		t.Fatalf("jwt claims %v", claims)
	}
	in := ingests[0]
	if in.host != "secops.example.com" || in.path != "/v2/udmevents:batchCreate" || in.query != "" || in.auth != "Bearer "+fxGoogleToken ||
		in.contentType != "application/json" {
		t.Fatalf("ingestion request %+v", in)
	}
	var body struct {
		CustomerID string     `json:"customer_id"`
		Events     []UDMEvent `json:"events"`
	}
	dec := json.NewDecoder(bytes.NewReader(in.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.CustomerID != fxCustomer || len(body.Events) != 2 || body.Events[1].Additional.ChainSequence != "42" {
		t.Fatalf("body %s: %v", in.body, err)
	}
}

// TestSendTokenFailures: every token failure is returned before any ingestion request, with the token
// endpoint's status; a token host off the allow-list, a Sender without a Client and an endpoint that is not
// an origin are refused before any request.
func TestSendTokenFailures(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"invalid client", http.StatusUnauthorized, `{"error":"invalid_client"}`, ErrTokenStatus},
		{"bad request", http.StatusBadRequest, `{"error":"invalid_grant"}`, ErrTokenStatus},
		{"throttled", http.StatusTooManyRequests, ``, ErrTokenStatus},
		{"unavailable", http.StatusServiceUnavailable, ``, ErrTokenStatus},
		{"redirect", http.StatusFound, ``, ErrTokenStatus},
		{"no token", http.StatusOK, `{"token_type":"Bearer","expires_in":3599}`, ErrTokenUnavailable},
		{"not bearer", http.StatusOK, `{"token_type":"mac","expires_in":3599,"access_token":"x"}`, ErrTokenUnavailable},
		{"not json", http.StatusOK, `token`, ErrTokenUnavailable},
	} {
		f := newFake(t, "", http.StatusNoContent)
		f.setToken(c.status, c.body)
		now := fxNow
		n, status, err := f.sender(t, &now).Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1))
		tokens, ingests := f.got()
		if !errors.Is(err, c.want) || n != 0 || status != c.status || len(tokens) != 1 || len(ingests) != 0 {
			t.Errorf("%s: %d %d %v; %d token, %d ingestion requests", c.name, n, status, err, len(tokens), len(ingests))
		}
	}
	f := newFake(t, entraAnswer(3599), http.StatusNoContent)
	now := fxNow
	s := f.sender(t, &now)
	s.Permit = permit(t, "oauth2.example.com:443")
	if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1)); !errors.Is(err, ErrRefused) {
		t.Errorf("a token host off the allow-list: %v", err)
	}
	s.Permit = nil
	if _, _, err := s.Send(context.Background(), KindSecOps, fxSecOpsEndpoint, secopsDoc(t), fxRecords(t, 1)); !errors.Is(err, ErrRefused) {
		t.Errorf("no allow-list: %v", err)
	}
	s = f.sender(t, &now)
	s.Client = nil
	if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1)); !errors.Is(err, ErrRefused) {
		t.Errorf("no client: %v", err)
	}
	s = f.sender(t, &now)
	for _, endpoint := range []string{"https://ingest.example.com/", "https://ingest.example.com/x", "http://ingest.example.com",
		"https://ingest.example.com?a=b", "https://user@ingest.example.com", "ingest.example.com"} {
		if _, _, err := s.Send(context.Background(), KindSentinel, endpoint, sentinelDoc(t), fxRecords(t, 1)); !errors.Is(err, ErrRefused) {
			t.Errorf("endpoint %q: %v", endpoint, err)
		}
	}
	if _, _, err := s.Send(context.Background(), "splunk", fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1)); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown sink: %v", err)
	}
	if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, []byte(`{}`), fxRecords(t, 1)); !errors.Is(err, ErrCredentials) {
		t.Errorf("an empty document: %v", err)
	}
	if tokens, ingests := f.got(); len(tokens) != 0 || len(ingests) != 0 {
		t.Fatalf("a refused send made %d token and %d ingestion requests", len(tokens), len(ingests))
	}
	s.Client = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errDial }}}
	if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1)); !errors.Is(err, ErrTokenUnavailable) || !errors.Is(err, errDial) {
		t.Errorf("a token transport failure: %v", err)
	}
}

// TestSendIngestStatuses: an ingestion status is returned as is after one request: no retry inside
// Send (the stream's budget retries), and a refused cached token is replaced once, never in a loop.
func TestSendIngestStatuses(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusRequestEntityTooLarge, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusBadRequest, http.StatusUnauthorized, http.StatusFound} {
		f := newFake(t, entraAnswer(3599), status)
		now := fxNow
		n, got, err := f.sender(t, &now).Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 2))
		tokens, ingests := f.got()
		if err != nil || got != status || n != 2 || len(tokens) != 1 || len(ingests) != 1 {
			t.Errorf("status %d: %d %d %v; %d token, %d ingestion requests", status, n, got, err, len(tokens), len(ingests))
		}
	}
	// A cached token refused with 401: one new token, one resend.
	f := newFake(t, googleAnswer(3599), http.StatusOK, http.StatusUnauthorized, http.StatusOK)
	now := fxNow
	s := f.sender(t, &now)
	for i, want := range []int{http.StatusOK, http.StatusOK} {
		if _, got, err := s.Send(context.Background(), KindSecOps, fxSecOpsEndpoint, secopsDoc(t), fxRecords(t, 1)); err != nil || got != want {
			t.Fatalf("send %d: %d %v", i, got, err)
		}
	}
	if tokens, ingests := f.got(); len(tokens) != 2 || len(ingests) != 3 {
		t.Fatalf("a refused cached token: %d token and %d ingestion requests, want 2 and 3", len(tokens), len(ingests))
	}
	// A cached token refused with 403 is not replaced: 403 is a missing role, not a stale token.
	f = newFake(t, googleAnswer(3599), http.StatusOK, http.StatusForbidden)
	s = f.sender(t, &now)
	for _, want := range []int{http.StatusOK, http.StatusForbidden} {
		if _, got, err := s.Send(context.Background(), KindSecOps, fxSecOpsEndpoint, secopsDoc(t), fxRecords(t, 1)); err != nil || got != want {
			t.Fatalf("send: %d %v, want %d", got, err, want)
		}
	}
	if tokens, ingests := f.got(); len(tokens) != 1 || len(ingests) != 2 {
		t.Fatalf("a 403 to a cached token: %d token and %d ingestion requests, want 1 and 2", len(tokens), len(ingests))
	}
	// A rotated document gets its own token.
	f = newFake(t, entraAnswer(3599), http.StatusNoContent)
	s = f.sender(t, &now)
	rotated := bytes.Replace(sentinelDoc(t), []byte(fxSecret), []byte("placeholder-rotated-secret"), 1)
	for _, doc := range [][]byte{sentinelDoc(t), rotated, sentinelDoc(t)} {
		if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, doc, fxRecords(t, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if tokens, _ := f.got(); len(tokens) != 2 {
		t.Fatalf("two documents took %d tokens, want 2", len(tokens))
	}
}

// TestTokens: a token is kept until refreshBefore ahead of its expiry, never when it expires sooner,
// and a day at most; a nil cache keeps nothing; a full cache stays bounded.
func TestTokens(t *testing.T) {
	var none *Tokens
	none.put([32]byte{1}, "x", fxNow.Add(time.Hour), fxNow)
	if _, ok := none.get([32]byte{1}, fxNow); ok {
		t.Fatal("a nil cache kept a token")
	}
	none.drop([32]byte{1})
	c := NewTokens()
	c.put([32]byte{1}, "x", fxNow.Add(time.Minute), fxNow)
	if v, ok := c.get([32]byte{1}, fxNow.Add(time.Minute-time.Nanosecond)); !ok || v != "x" {
		t.Fatal("a fresh token was not kept")
	}
	if _, ok := c.get([32]byte{1}, fxNow.Add(time.Minute)); ok {
		t.Fatal("a token was kept at its refresh time")
	}
	c.put([32]byte{2}, "y", fxNow, fxNow)
	if _, ok := c.get([32]byte{2}, fxNow.Add(-time.Second)); ok {
		t.Fatal("a token that was never fresh was kept")
	}
	for i := 0; i < 3*maxTokens; i++ {
		c.put([32]byte{byte(i), 9}, "z", fxNow.Add(time.Hour), fxNow)
	}
	if len(c.entries) > maxTokens {
		t.Fatalf("cache holds %d tokens, bound %d", len(c.entries), maxTokens)
	}
	f := newFake(t, entraAnswer(int(refreshBefore/time.Second)), http.StatusNoContent)
	now := fxNow
	s := f.sender(t, &now)
	for i := 0; i < 2; i++ {
		if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if tokens, _ := f.got(); len(tokens) != 2 {
		t.Fatalf("a token expiring within refreshBefore was cached: %d token requests", len(tokens))
	}
	f = newFake(t, entraAnswer(10*365*24*60*60), http.StatusNoContent)
	s = f.sender(t, &now)
	for _, at := range []time.Duration{0, time.Hour, 24 * time.Hour} {
		now = fxNow.Add(at)
		if _, _, err := s.Send(context.Background(), KindSentinel, fxSentinelEndpoint, sentinelDoc(t), fxRecords(t, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if tokens, _ := f.got(); len(tokens) != 2 {
		t.Fatalf("a ten-year expires_in: %d token requests over a day, want 2 (a token is kept a day at most)", len(tokens))
	}
}
