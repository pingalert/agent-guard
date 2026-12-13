//go:build integration

package eventsub

// the vendor sinks of the audit stream as tenancy_app against Postgres 18.6, with a local
// TLS fake of each vendor (token endpoint and ingestion API) standing in for Azure and Google: the
// client dials the fake for every host, so nothing leaves the machine.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/siemsink"
)

const (
	sinkSentinelEndpoint = "https://ingest.example.com"
	sinkSecOpsEndpoint   = "https://secops.example.com"
	sinkDocName          = "siem-app"
	sinkCustomer         = "00000000-0000-4000-8000-000000000003"
	sinkAccess           = "placeholder-access-token"
)

// vendor is a local fake of a vendor API: token requests (a path ending in /token) answer tokenStatus, every
// other request is an ingestion request and answers ingestStatus.
type vendor struct {
	mu           sync.Mutex
	tokenStatus  int
	ingestStatus int
	tokens       int
	ingests      []vendorRequest
	server       *httptest.Server
}

type vendorRequest struct {
	path, query, auth string
	body              []byte
}

func newVendor(t *testing.T, ingestStatus int) *vendor {
	t.Helper()
	v := &vendor{tokenStatus: http.StatusOK, ingestStatus: ingestStatus}
	v.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		v.mu.Lock()
		defer v.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/token") {
			v.tokens++
			w.WriteHeader(v.tokenStatus)
			_, _ = io.WriteString(w, `{"token_type":"Bearer","expires_in":3599,"access_token":"`+sinkAccess+`"}`)
			return
		}
		v.ingests = append(v.ingests, vendorRequest{path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization"), body: body})
		w.WriteHeader(v.ingestStatus)
	}))
	t.Cleanup(v.server.Close)
	return v
}

func (v *vendor) set(tokenStatus, ingestStatus int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.tokenStatus, v.ingestStatus = tokenStatus, ingestStatus
}

func (v *vendor) got() (int, []vendorRequest) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.tokens, append([]vendorRequest(nil), v.ingests...)
}

// sinkEgress admits both fake ingestion hosts and both fake token hosts (or the hosts given).
func sinkEgress(t *testing.T, hosts ...string) []string {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{"ingest.example.com:443", "secops.example.com:443", "login.example.com:443", "oauth2.example.com:443"}
	}
	return hosts
}

// sinkDeliverer sends through the fake with tenant's credential document doc, a token cache and the fake
// authorities, under an allow-list of hosts (sinkEgress when none).
func sinkDeliverer(t *testing.T, tenant string, v *vendor, doc string, hosts ...string) Deliverer {
	t.Helper()
	ref, _ := SecretRef(tenant, sinkDocName)
	transport := v.server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, v.server.Listener.Addr().String())
	}
	return Deliverer{DB: mustFixture(t).app, Client: &http.Client{Transport: transport, Timeout: 5 * time.Second},
		Secrets: mapSecrets{ref: doc}, Egress: allowList(t, false, sinkEgress(t, hosts...)...),
		Sinks: siemsink.Options{Tokens: siemsink.NewTokens(), EntraAuthority: "https://login.example.com",
			GoogleOAuth2URL: "https://oauth2.example.com/token"}}
}

func sentinelDocument() string {
	return `{"tenant_id":"00000000-0000-4000-8000-000000000001","client_id":"00000000-0000-4000-8000-000000000002",` +
		`"client_secret":"placeholder-client-secret","dcr_immutable_id":"dcr-0123456789abcdef0123456789abcdef",` +
		`"stream_name":"Custom-AgentGuardAudit_CL"}`
}

func secopsDocument(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := json.Marshal(map[string]string{"customer_id": sinkCustomer, "client_email": "audit-stream@example-project.iam.gserviceaccount.com",
		"private_key_id": "0123456789abcdef", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	return string(doc)
}

// sinkTenant is a fresh active tenant with a service whose create allow-list admits the fake hosts.
func sinkTenant(t *testing.T) (string, *env) {
	t.Helper()
	tenant := freshTenants(t, 1)[0]
	seedTenant(t, tenant)
	e := &env{}
	e.svc = NewService(mustFixture(t).app, WithPack(func(context.Context) bool { return true }),
		WithEgress(allowList(t, false, sinkEgress(t)...)), WithClock(e.tick))
	e.handler = NewHandler(e.svc)
	return tenant, e
}

// sinkSub creates a subscription of format to endpoint through the service and returns its id.
func sinkSub(t *testing.T, e *env, tenant, format, endpoint, key string) string {
	t.Helper()
	types := []string{streamType}
	sub, err := e.svc.Create(actorCtx(t, tenant, adminID, "admin", key), CreateInput{EventTypes: &types,
		Endpoint: strp(endpoint), SecretRef: strp(sinkDocName), Format: strp(format)})
	if err != nil {
		t.Fatalf("create %s subscription: %v", format, err)
	}
	return sub.ID
}

// TestSinkStreamsSentinel (I-S1): a sentinel subscription streams the tenant's audit chain from its creation
// on as Logs Ingestion rows, in batches of at most 100 in chain order, with one token for both batches; the
// stream route reads it.
func TestSinkStreamsSentinel(t *testing.T) {
	tenant, e := sinkTenant(t)
	sub := sinkSub(t, e, tenant, FormatSentinel, sinkSentinelEndpoint, "s1-create")
	start := cursorOf(t, tenant, sub).start
	appendRows(t, tenant, 150)
	v := newVendor(t, http.StatusNoContent)
	if n := streamCycle(t, sinkDeliverer(t, tenant, v, sentinelDocument()), tenant); n != 2 {
		t.Fatalf("took up %d batches, want 2", n)
	}
	tokens, ingests := v.got()
	if tokens != 1 || len(ingests) != 2 {
		t.Fatalf("%d token and %d ingestion requests, want 1 and 2", tokens, len(ingests))
	}
	var rows []siemsink.SentinelRow
	for _, in := range ingests {
		if in.path != "/dataCollectionRules/dcr-0123456789abcdef0123456789abcdef/streams/Custom-AgentGuardAudit_CL" ||
			in.query != "api-version=2023-01-01" || in.auth != "Bearer "+sinkAccess {
			t.Fatalf("ingestion request %s %s %s", in.path, in.query, in.auth)
		}
		var batch []siemsink.SentinelRow
		dec := json.NewDecoder(strings.NewReader(string(in.body)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&batch); err != nil {
			t.Fatalf("body is not Sentinel rows: %v", err)
		}
		rows = append(rows, batch...)
	}
	var uids []string
	for i, r := range rows {
		uids = append(uids, r.EventUID)
		if r.TenantUID != tenant || !r.HashVerified || r.ClassUID != 6003 || (i > 0 && r.PreviousHash != rows[i-1].EventHash) {
			t.Fatalf("row %d %+v", i, r)
		}
	}
	if want := rowsAfter(t, tenant, start); !slices.Equal(uids, want) || rows[0].Operation != actionCreate {
		t.Fatalf("streamed %d rows out of order or with a gap; want %d from the creation on", len(uids), len(want))
	}
	c := cursorOf(t, tenant, sub)
	if c.cursor != rows[len(rows)-1].ChainSequence || c.batches != 2 || c.events != 151 || c.status != http.StatusNoContent {
		t.Fatalf("cursor %+v", c)
	}
	status, err := e.svc.Stream(actorCtx(t, tenant, auditorID, "auditor", ""), sub)
	if err != nil || status.CursorSequence != c.cursor || status.EventsDelivered != 151 || status.NextAttemptAt == nil {
		t.Fatalf("status %+v %v", status, err)
	}
}

// TestSinkStreamsSecOps (I-S2): a secops subscription streams UDM events with the customer id.
func TestSinkStreamsSecOps(t *testing.T) {
	tenant, e := sinkTenant(t)
	sub := sinkSub(t, e, tenant, FormatSecOps, sinkSecOpsEndpoint, "s2-create")
	start := cursorOf(t, tenant, sub).start
	appendRows(t, tenant, 2)
	v := newVendor(t, http.StatusOK)
	if n := streamCycle(t, sinkDeliverer(t, tenant, v, secopsDocument(t)), tenant); n != 1 {
		t.Fatalf("took up %d batches, want 1", n)
	}
	tokens, ingests := v.got()
	if tokens != 1 || len(ingests) != 1 || ingests[0].path != "/v2/udmevents:batchCreate" || ingests[0].auth != "Bearer "+sinkAccess {
		t.Fatalf("%d token requests, ingestion %+v", tokens, ingests)
	}
	var body struct {
		CustomerID string              `json:"customer_id"`
		Events     []siemsink.UDMEvent `json:"events"`
	}
	dec := json.NewDecoder(strings.NewReader(string(ingests[0].body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.CustomerID != sinkCustomer {
		t.Fatalf("body is not UDM events: %v", err)
	}
	var uids []string
	for _, ev := range body.Events {
		uids = append(uids, ev.Metadata.ProductLogID)
		if ev.Additional.TenantUID != tenant || ev.Metadata.EventType != "GENERIC_EVENT" {
			t.Fatalf("event %+v", ev)
		}
	}
	if want := rowsAfter(t, tenant, start); !slices.Equal(uids, want) {
		t.Fatalf("streamed %v, want %v", uids, want)
	}
	if c := cursorOf(t, tenant, sub); c.events != 3 || c.status != http.StatusOK {
		t.Fatalf("cursor %+v", c)
	}
}

// TestSinkOutcomes (I-S3): what each vendor answer does to the stream. A refused credential, a 401, 403 or
// 413 and a token host off the allow-list halt it at its cursor with one dead letter; 429 and 5xx (ingestion
// or token) keep the cursor for the stream's retry budget, and once the cause is fixed the same batch goes
// out whole at the next attempt; an unusable document waits without a request until it is replaced in place;
// a halted sink stream resumes like an ocsf one.
func TestSinkOutcomes(t *testing.T) {
	for _, c := range []struct {
		name                 string
		token, ingest        int
		doc                  string
		hosts                []string
		state, reason        string
		status, tokens, sent int
	}{
		{"token refused", 401, 204, "", nil, StreamHalted, ReasonReceiverRejected, 401, 1, 0},
		{"token redirect", 302, 204, "", nil, StreamHalted, ReasonRedirectRefused, 302, 1, 0},
		{"token unavailable", 503, 204, "", nil, StreamActive, ReasonReceiverUnavailable, 503, 1, 0},
		{"ingest 401", 200, 401, "", nil, StreamHalted, ReasonReceiverRejected, 401, 1, 1},
		{"ingest 403", 200, 403, "", nil, StreamHalted, ReasonReceiverRejected, 403, 1, 1},
		{"ingest 413", 200, 413, "", nil, StreamHalted, ReasonReceiverRejected, 413, 1, 1},
		{"ingest 429", 200, 429, "", nil, StreamActive, ReasonReceiverUnavailable, 429, 1, 1},
		{"ingest 503", 200, 503, "", nil, StreamActive, ReasonReceiverUnavailable, 503, 1, 1},
		{"token host refused", 200, 204, "", []string{"ingest.example.com:443"}, StreamHalted, ReasonEndpointRefused, 0, 0, 0},
		{"document unusable", 200, 204, `{"tenant_id":"x"}`, nil, StreamActive, ReasonSecretUnavailable, 0, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant, e := sinkTenant(t)
			sub := sinkSub(t, e, tenant, FormatSentinel, sinkSentinelEndpoint, "s3-create")
			appendRows(t, tenant, 2)
			v := newVendor(t, c.ingest)
			v.set(c.token, c.ingest)
			doc := c.doc
			if doc == "" {
				doc = sentinelDocument()
			}
			d := sinkDeliverer(t, tenant, v, doc, c.hosts...)
			streamCycle(t, d, tenant)
			got := cursorOf(t, tenant, sub)
			tokens, ingests := v.got()
			if got.state != c.state || got.reason != c.reason || got.status != c.status || got.cursor != got.start ||
				tokens != c.tokens || len(ingests) != c.sent {
				t.Fatalf("cursor %+v after %d token and %d ingestion requests", got, tokens, len(ingests))
			}
			wantDead := 0
			if c.state == StreamHalted {
				wantDead = 1
			} else if got.due || !got.held {
				t.Fatalf("a retried sink batch is due inside its backoff: %+v", got)
			}
			if dead := deadLetters(t, tenant); len(dead) != wantDead {
				t.Fatalf("dead letters %v, want %d", dead, wantDead)
			}
			if c.state != StreamHalted {
				// The cause fixed (the vendor back, the document replaced in place), the same batch goes out
				// whole at the next attempt, with the token cached by a failed ingestion when there is one.
				v.set(200, 204)
				d.Secrets = mapSecrets{mustRef(t, tenant): sentinelDocument()}
				if _, err := mustFixture(t).admin.Exec(`UPDATE audit_stream_cursors SET available_at = now() WHERE subscription_id = $1`, sub); err != nil {
					t.Fatal(err)
				}
				streamCycle(t, d, tenant)
				after := cursorOf(t, tenant, sub)
				tokensAfter, ingestsAfter := v.got()
				wantTokens := c.tokens
				if c.sent == 0 {
					wantTokens++ // no token was cached
				}
				if after.state != StreamActive || after.cursor <= got.cursor || after.status != 204 || after.events != 3 ||
					tokensAfter != wantTokens || len(ingestsAfter) != c.sent+1 || (c.sent == 1 && string(ingestsAfter[1].body) != string(ingestsAfter[0].body)) {
					t.Fatalf("after the fix %+v: %d token and %d ingestion requests", after, tokensAfter, len(ingestsAfter))
				}
				if dead := deadLetters(t, tenant); len(dead) != 0 {
					t.Fatalf("dead letters after the fix %v", dead)
				}
				return
			}
			v.set(200, 204)
			d.Egress = allowList(t, false, sinkEgress(t)...)
			d.Secrets = mapSecrets{mustRef(t, tenant): sentinelDocument()}
			if _, err := e.svc.ResumeStream(actorCtx(t, tenant, adminID, "admin", "s3-resume"), sub, ""); err != nil {
				t.Fatalf("resume: %v", err)
			}
			streamCycle(t, d, tenant)
			if after := cursorOf(t, tenant, sub); after.state != StreamActive || after.cursor <= got.cursor || after.status != 204 {
				t.Fatalf("after the resume %+v", after)
			}
		})
	}
}

func mustRef(t *testing.T, tenant string) string {
	t.Helper()
	ref, ok := SecretRef(tenant, sinkDocName)
	if !ok {
		t.Fatal("secret ref")
	}
	return ref
}
