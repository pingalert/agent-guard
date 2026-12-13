package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

var testSecret = []byte("unit-test-hmac-key-generated-per-run-not-a-real-secret")

const testHECToken = "unit-test-hec-value"

// receiver is an in-process HTTPS SIEM endpoint that verifies X-Ent-* signatures and
// deduplicates by Idempotency-Key, like scripts/e2e/siem_webhook_stub.sh.
type receiver struct {
	server     *httptest.Server
	secret     []byte
	mu         sync.Mutex
	bodies     [][]byte
	headers    []http.Header
	seenKeys   map[string]bool
	seenNonces map[string]bool
	fail       int // respond 503 to the next N valid requests
	redirect   bool
	nReceived  int
	nAccepted  int
	nRejected  int
}

func newReceiver(t *testing.T, secret []byte) *receiver {
	t.Helper()
	rx := &receiver{secret: secret, seenKeys: map[string]bool{}, seenNonces: map[string]bool{}}
	rx.server = httptest.NewTLSServer(http.HandlerFunc(rx.serve))
	t.Cleanup(rx.server.Close)
	return rx
}

func (rx *receiver) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	rx.mu.Lock()
	defer rx.mu.Unlock()
	rx.nReceived++
	if rx.redirect {
		http.Redirect(w, r, "https://example.invalid/elsewhere", http.StatusTemporaryRedirect)
		return
	}
	if r.URL.Path == "/services/collector/event" && r.Header.Get("Authorization") != "Splunk "+testHECToken {
		rx.nRejected++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	seen := func(nonce string) bool { return rx.seenNonces[nonce] }
	if err := VerifySignature(rx.secret, r.Header, body, time.Now(), 5*time.Minute, seen); err != nil {
		rx.nRejected++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	rx.seenNonces[r.Header.Get(HeaderNonce)] = true
	if rx.fail > 0 {
		rx.fail--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !rx.seenKeys[key] {
		rx.seenKeys[key] = true
		rx.nAccepted++
		rx.bodies = append(rx.bodies, body)
		rx.headers = append(rx.headers, r.Header.Clone())
	}
	w.WriteHeader(http.StatusAccepted)
}

func (rx *receiver) accepted() int { rx.mu.Lock(); defer rx.mu.Unlock(); return rx.nAccepted }
func (rx *receiver) received() int { rx.mu.Lock(); defer rx.mu.Unlock(); return rx.nReceived }
func (rx *receiver) rejected() int { rx.mu.Lock(); defer rx.mu.Unlock(); return rx.nRejected }

func (rx *receiver) sink(kind SinkKind) TrailExportSink {
	s := TrailExportSink{Kind: kind, Endpoint: rx.server.URL + "/webhook", SecretRef: "siem/hmac", ObserveOnly: true}
	if kind == SinkSplunkHEC {
		s.Endpoint = rx.server.URL + "/services/collector/event"
		s.HECTokenRef = "siem/hec"
		s.Index = "ent_audit"
	}
	return s
}

func (rx *receiver) exporter(t *testing.T, ledger ExportLedger) *SIEMExporter {
	t.Helper()
	u, err := url.Parse(rx.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &SIEMExporter{
		Ledger:       ledger,
		Secrets:      secrets.NewLocalStub(map[string][]byte{"siem/hmac": testSecret, "siem/hec": []byte(testHECToken)}),
		Client:       rx.server.Client(),
		AllowedHosts: []string{u.Hostname()},
		MaxAttempts:  3,
		Backoff:      func(int) time.Duration { return time.Millisecond },
	}
}

func fixtureTrail(t *testing.T, f trailFixture) Trail {
	t.Helper()
	chain := f.chain(t)
	trail := Trail{TenantID: f.TenantID, AgentID: f.AgentID, From: f.windowStart(), To: f.WindowEnd, RetentionClass: string(ClassAgentTrail)}
	for _, e := range chain {
		trail.Items = append(trail.Items, TrailItem{Sequence: e.Sequence, ID: e.ID, OccurredAt: e.OccurredAt, Action: e.Action,
			Resource: e.Resource, Outcome: e.Outcome, RequestID: e.RequestID, TraceID: e.TraceID,
			PreviousHash: e.PreviousHash, EventHash: e.EventHash, Payload: json.RawMessage(e.Payload), HashVerified: true})
	}
	return trail
}

func TestSignedHTTPS(t *testing.T) {
	f := loadTrail(t)
	ctx := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)
	rx := newReceiver(t, testSecret)
	ledger := newMemoryLedger()
	x := rx.exporter(t, ledger)
	trail := fixtureTrail(t, f)
	// Defense in depth: a credential-shaped value that slipped into a payload is re-redacted.
	trail.Items[0].Payload = json.RawMessage(`{"note":"token=abc123leak"}`)
	result, err := x.Export(ctx, ExportRequest{IdempotencyKey: "export-2026-09-28-https", Sink: rx.sink(SinkHTTPS), Trail: trail})
	if err != nil || result.Result != ResultDelivered || result.Attempts != 1 || result.Replayed || result.StatusCode != http.StatusAccepted {
		t.Fatalf("result = %+v: %v", result, err)
	}
	if rx.accepted() != 1 {
		t.Fatalf("accepted = %d", rx.accepted())
	}
	h, body := rx.headers[0], rx.bodies[0]
	if !regexp.MustCompile(`^v1=[0-9a-f]{64}$`).MatchString(h.Get(HeaderSignature)) || h.Get(HeaderTimestamp) == "" || len(h.Get(HeaderNonce)) != 32 ||
		h.Get("Idempotency-Key") != "export-2026-09-28-https" || h.Get("Content-Type") != "application/json" || h.Get("X-Ent-Export-Id") != result.ExportID {
		t.Fatalf("headers = %v", h)
	}
	if sha256Hex(body) != result.BodySHA256 {
		t.Fatal("result digest does not cover the exact delivered body")
	}
	if bytes.Contains(body, []byte("abc123leak")) || !bytes.Contains(body, []byte("[REDACTED]")) {
		t.Fatal("export body not redacted")
	}
	var doc struct {
		Format, ExportID, IdempotencyKey, AgentID, From, To string
		Events                                              []map[string]any
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&struct {
		Format         *string           `json:"format"`
		ExportID       *string           `json:"export_id"`
		IdempotencyKey *string           `json:"idempotency_key"`
		AgentID        *string           `json:"agent_id"`
		From           *string           `json:"from"`
		To             *string           `json:"to"`
		Events         *[]map[string]any `json:"events"`
	}{&doc.Format, &doc.ExportID, &doc.IdempotencyKey, &doc.AgentID, &doc.From, &doc.To, &doc.Events}); err != nil {
		t.Fatal(err)
	}
	if doc.Format != HTTPSExportFormat || doc.ExportID != result.ExportID || doc.AgentID != f.AgentID || len(doc.Events) != 60 || doc.Events[0]["event_hash"] == "" {
		t.Fatalf("body = %+v", doc)
	}

	// Golden shape for a deterministic two-event batch.
	small := fixtureTrail(t, f)
	small.Items = small.Items[:2]
	golden, err := BuildHTTPSBody(ExportIDFor(f.TenantID, "golden-key"), "golden-key", small)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", "siem-https-batch.json")
	if os.Getenv("ARCHIVE_UPDATE_GOLDEN") == "1" {
		var pretty bytes.Buffer
		_ = json.Indent(&pretty, golden, "", "  ")
		_ = os.WriteFile(path, append(pretty.Bytes(), '\n'), 0o644)
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, want); err != nil || !bytes.Equal(compact.Bytes(), golden) {
		t.Fatalf("golden mismatch:\n%s\n%s", compact.Bytes(), golden)
	}

	// Sink validation (SSRF and scope): each is rejected before any delivery.
	before := rx.received()
	for name, mutate := range map[string]func(*TrailExportSink){
		"plain http":        func(s *TrailExportSink) { s.Endpoint = strings.Replace(s.Endpoint, "https://", "http://", 1) },
		"host not allowed":  func(s *TrailExportSink) { s.Endpoint = "https://siem.example.com/webhook" },
		"userinfo":          func(s *TrailExportSink) { s.Endpoint = strings.Replace(s.Endpoint, "https://", "https://user:pw@", 1) },
		"query":             func(s *TrailExportSink) { s.Endpoint += "?sig=1" },
		"not observe only":  func(s *TrailExportSink) { s.ObserveOnly = false },
		"unknown kind":      func(s *TrailExportSink) { s.Kind = "syslog" },
		"missing secret":    func(s *TrailExportSink) { s.SecretRef = "" },
		"unresolved secret": func(s *TrailExportSink) { s.SecretRef = "siem/absent" },
	} {
		sink := rx.sink(SinkHTTPS)
		mutate(&sink)
		_, err := x.Export(ctx, ExportRequest{IdempotencyKey: "export-invalid-" + strings.ReplaceAll(name, " ", "-"), Sink: sink, Trail: trail})
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if rx.received() != before {
		t.Fatal("invalid sink reached the network")
	}
	// Redirects are never followed (no SSRF pivot); the attempt is rejected.
	rx.redirect = true
	result, err = x.Export(ctx, ExportRequest{IdempotencyKey: "export-redirect", Sink: rx.sink(SinkHTTPS), Trail: trail})
	if !errors.Is(err, ErrDeliveryRejected) || result.Result != ResultRejected || result.Attempts != 1 {
		t.Fatalf("redirect: %+v %v", result, err)
	}
}

func TestSplunkHECMapping(t *testing.T) {
	f := loadTrail(t)
	ctx := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)
	rx := newReceiver(t, testSecret)
	x := rx.exporter(t, newMemoryLedger())
	trail := fixtureTrail(t, f)
	result, err := x.Export(ctx, ExportRequest{IdempotencyKey: "export-hec-1", Sink: rx.sink(SinkSplunkHEC), Trail: trail})
	if err != nil || result.Result != ResultDelivered || result.DestinationKind != "splunk_hec" {
		t.Fatalf("hec result = %+v: %v", result, err)
	}
	if rx.accepted() != 1 || rx.headers[0].Get("Authorization") != "Splunk "+testHECToken {
		t.Fatalf("hec accepted=%d", rx.accepted())
	}
	dec := json.NewDecoder(bytes.NewReader(rx.bodies[0]))
	dec.UseNumber()
	n := 0
	for {
		var ev map[string]any
		if err := dec.Decode(&ev); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if ev["sourcetype"] != HECSourceType || ev["index"] != "ent_audit" || ev["source"] != "agent-guard:audit" || ev["host"] != "agent-guard" {
			t.Fatalf("hec envelope = %v", ev)
		}
		inner, ok := ev["event"].(map[string]any)
		if !ok || inner["export_id"] != result.ExportID || inner["event_hash"] != trail.Items[n].EventHash || inner["agent_id"] != f.AgentID {
			t.Fatalf("hec event = %v", ev["event"])
		}
		occurred, _ := time.Parse(time.RFC3339Nano, trail.Items[n].OccurredAt)
		sec, err := ev["time"].(json.Number).Float64()
		if err != nil || int64(sec) != occurred.Unix() {
			t.Fatalf("hec time = %v, want %d", ev["time"], occurred.Unix())
		}
		n++
	}
	if HECSourceType != "agent_guard:agent_trail" || n != 60 {
		t.Fatalf("hec events = %d sourcetype=%s", n, HECSourceType)
	}
	for name, mutate := range map[string]func(*TrailExportSink){
		"missing index": func(s *TrailExportSink) { s.Index = "" },
		"wrong path": func(s *TrailExportSink) {
			s.Endpoint = strings.Replace(s.Endpoint, "/services/collector/event", "/raw", 1)
		},
		"missing hec token": func(s *TrailExportSink) { s.HECTokenRef = "" },
	} {
		sink := rx.sink(SinkSplunkHEC)
		mutate(&sink)
		if _, err := x.Export(ctx, ExportRequest{IdempotencyKey: "export-hec-" + strings.ReplaceAll(name, " ", "-"), Sink: sink, Trail: trail}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestBadSignatureRejected(t *testing.T) {
	body := []byte(`{"events":[]}`)
	now := time.Now().UTC()
	ts, nonce := HeaderValueTime(now), "0123456789abcdef0123456789abcdef"
	valid := http.Header{}
	valid.Set(HeaderTimestamp, ts)
	valid.Set(HeaderNonce, nonce)
	valid.Set(HeaderSignature, Sign(testSecret, ts, nonce, body))
	never := func(string) bool { return false }
	if err := VerifySignature(testSecret, valid, body, now, 5*time.Minute, never); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	clone := func(mutate func(http.Header)) http.Header { h := valid.Clone(); mutate(h); return h }
	for name, tc := range map[string]struct {
		secret  []byte
		headers http.Header
		body    []byte
		now     time.Time
		seen    func(string) bool
	}{
		"tampered body":     {testSecret, valid, []byte(`{"events":[1]}`), now, never},
		"wrong key":         {[]byte("another-key"), valid, body, now, never},
		"stale timestamp":   {testSecret, valid, body, now.Add(6 * time.Minute), never},
		"future timestamp":  {testSecret, valid, body, now.Add(-6 * time.Minute), never},
		"replayed nonce":    {testSecret, valid, body, now, func(string) bool { return true }},
		"missing signature": {testSecret, clone(func(h http.Header) { h.Del(HeaderSignature) }), body, now, never},
		"missing nonce":     {testSecret, clone(func(h http.Header) { h.Del(HeaderNonce) }), body, now, never},
		"malformed sig":     {testSecret, clone(func(h http.Header) { h.Set(HeaderSignature, "sha1=00") }), body, now, never},
		"swapped nonce":     {testSecret, clone(func(h http.Header) { h.Set(HeaderNonce, "ffffffffffffffffffffffffffffffff") }), body, now, never},
		"empty secret":      {nil, valid, body, now, never},
	} {
		if err := VerifySignature(tc.secret, tc.headers, tc.body, tc.now, 5*time.Minute, tc.seen); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("%s: err=%v", name, err)
		}
	}

	// A receiver holding a different key rejects the delivery; the exporter does not retry
	// a 401, records the rejection, and nothing is accepted.
	f := loadTrail(t)
	ctx := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)
	rx := newReceiver(t, []byte("receiver-has-a-different-key"))
	ledger := newMemoryLedger()
	x := rx.exporter(t, ledger)
	result, err := x.Export(ctx, ExportRequest{IdempotencyKey: "export-bad-signature", Sink: rx.sink(SinkHTTPS), Trail: fixtureTrail(t, f)})
	if !errors.Is(err, ErrDeliveryRejected) || result.Result != ResultRejected || result.Attempts != 1 || result.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad signature result = %+v: %v", result, err)
	}
	if rx.accepted() != 0 || rx.rejected() != 1 {
		t.Fatalf("accepted=%d rejected=%d", rx.accepted(), rx.rejected())
	}
	if got := ledger.results(); len(got) != 1 || got[0] != ResultRejected {
		t.Fatalf("audited attempts = %v", got)
	}
}

func TestIdempotentReplay(t *testing.T) {
	f := loadTrail(t)
	ctx := tenantCtx(t, f.TenantID, "auditor", f.PrincipalID)
	trail := fixtureTrail(t, f)

	id1, id2, id3 := ExportIDFor(f.TenantID, "k1"), ExportIDFor(f.TenantID, "k1"), ExportIDFor(f.ForeignTenantID, "k1")
	if id1 != id2 || id1 == id3 || !regexp.MustCompile(`^trx-[0-9a-f]{32}$`).MatchString(id1) {
		t.Fatalf("export ids %s %s %s", id1, id2, id3)
	}

	for _, kind := range []SinkKind{SinkHTTPS, SinkSplunkHEC} {
		t.Run(string(kind), func(t *testing.T) {
			rx := newReceiver(t, testSecret)
			ledger := newMemoryLedger()
			x := rx.exporter(t, ledger)
			req := ExportRequest{IdempotencyKey: "export-replay-" + string(kind), Sink: rx.sink(kind), Trail: trail}
			first, err := x.Export(ctx, req)
			if err != nil || first.Result != ResultDelivered || first.Replayed {
				t.Fatalf("first = %+v: %v", first, err)
			}
			for i := 0; i < 2; i++ {
				again, err := x.Export(ctx, req)
				if err != nil || !again.Replayed || again.ExportID != first.ExportID || again.BodySHA256 != first.BodySHA256 || again.Result != ResultDelivered {
					t.Fatalf("replay %d = %+v: %v", i, again, err)
				}
			}
			if rx.received() != 1 || rx.accepted() != 1 {
				t.Fatalf("replay redelivered: received=%d accepted=%d", rx.received(), rx.accepted())
			}
			if got := ledger.results(); strings.Join(got, ",") != "delivered,replayed,replayed" {
				t.Fatalf("audited attempts = %v", got)
			}
			// Same key, different content: conflict, audited, not delivered.
			changed := trail
			changed.Items = trail.Items[:10]
			if _, err := x.Export(ctx, ExportRequest{IdempotencyKey: req.IdempotencyKey, Sink: req.Sink, Trail: changed}); !errors.Is(err, ErrConflict) {
				t.Fatalf("changed body under same key: %v", err)
			}
			if rx.received() != 1 || ledger.results()[3] != ResultConflict {
				t.Fatalf("conflict delivered or unaudited: %d %v", rx.received(), ledger.results())
			}
		})
	}

	t.Run("bounded retries reuse the key and body", func(t *testing.T) {
		rx := newReceiver(t, testSecret)
		rx.fail = 1
		ledger := newMemoryLedger()
		x := rx.exporter(t, ledger)
		result, err := x.Export(ctx, ExportRequest{IdempotencyKey: "export-retry", Sink: rx.sink(SinkHTTPS), Trail: trail})
		if err != nil || result.Result != ResultDelivered || result.Attempts != 2 {
			t.Fatalf("retry result = %+v: %v", result, err)
		}
		if got := ledger.attempts(); len(got) != 2 || got[0].RetryCount != 0 || got[1].RetryCount != 1 || got[0].BodySHA256 != got[1].BodySHA256 || got[0].Result != ResultRetrying {
			t.Fatalf("retry attempts = %+v", got)
		}

		rx2 := newReceiver(t, testSecret)
		rx2.fail = 100
		ledger2 := newMemoryLedger()
		x2 := rx2.exporter(t, ledger2)
		result, err = x2.Export(ctx, ExportRequest{IdempotencyKey: "export-exhausted", Sink: rx2.sink(SinkHTTPS), Trail: trail})
		if !errors.Is(err, ErrUnavailable) || result.Result != ResultFailed || result.Attempts != 3 || rx2.received() != 3 {
			t.Fatalf("exhausted = %+v: %v received=%d", result, err, rx2.received())
		}
		if got := ledger2.results(); strings.Join(got, ",") != "retrying,retrying,failed" {
			t.Fatalf("exhausted audit = %v", got)
		}
		// A failed export may be retried later with the same key; delivery then succeeds once.
		rx2.mu.Lock()
		rx2.fail = 0
		rx2.mu.Unlock()
		result, err = x2.Export(ctx, ExportRequest{IdempotencyKey: "export-exhausted", Sink: rx2.sink(SinkHTTPS), Trail: trail})
		if err != nil || result.Result != ResultDelivered || rx2.accepted() != 1 {
			t.Fatalf("retry after failure = %+v: %v", result, err)
		}
	})

	t.Run("export requires an authorized identity", func(t *testing.T) {
		rx := newReceiver(t, testSecret)
		x := rx.exporter(t, newMemoryLedger())
		req := ExportRequest{IdempotencyKey: "export-authz", Sink: rx.sink(SinkHTTPS), Trail: trail}
		if _, err := x.Export(tenantCtx(t, f.TenantID, "", ""), req); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("unauthenticated: %v", err)
		}
		if _, err := x.Export(tenantCtx(t, f.TenantID, "operator", f.PrincipalID), req); !errors.Is(err, ErrForbidden) {
			t.Fatalf("operator: %v", err)
		}
		if _, err := x.Export(context.Background(), req); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("no tenant: %v", err)
		}
		if rx.received() != 0 {
			t.Fatal("unauthorized export delivered")
		}
	})
}
