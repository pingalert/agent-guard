package siemsink

// The local fakes of the two vendor APIs (fixtures only). One TLS server per test answers both the
// token endpoint and the ingestion endpoint; the client dials it for every host, so nothing leaves the
// machine whatever host a URL names. Every credential below is an obvious placeholder, and the service
// account key is generated per run (never committed).

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

const (
	fxTenant      = "018f7777-7777-7777-8777-777777777778"
	fxEntraTenant = "00000000-0000-4000-8000-000000000001"
	fxClientID    = "00000000-0000-4000-8000-000000000002"
	fxCustomer    = "00000000-0000-4000-8000-000000000003"
	fxSecret      = "placeholder-client-secret"
	fxDCR         = "dcr-0123456789abcdef0123456789abcdef"
	fxStream      = "Custom-AgentGuardAudit_CL"
	fxEmail       = "audit-stream@example-project.iam.gserviceaccount.com"
	fxKeyID       = "0123456789abcdef0123456789abcdef01234567"
	fxEntraToken  = "placeholder-entra-access-token"
	fxGoogleToken = "placeholder-google-access-token"

	fxSentinelEndpoint = "https://ingest.example.com"
	fxSecOpsEndpoint   = "https://secops.example.com"
	fxAuthority        = "https://login.example.com"
	fxGoogleOAuth2URL  = "https://oauth2.example.com/token"
	fxPrev             = "0000000000000000000000000000000000000000000000000000000000000000"
	fxHash             = "1111111111111111111111111111111111111111111111111111111111111111"
)

// fxItems is n audit rows of fxTenant in chain order from sequence 41 on, alternating outcomes.
func fxItems(n int) []archive.TrailItem {
	out := make([]archive.TrailItem, 0, n)
	outcomes := []string{"success", "denied", "failed", "pending"}
	for i := 0; i < n; i++ {
		out = append(out, archive.TrailItem{Sequence: int64(41 + i), ID: "018f7777-7777-7777-8777-77777777776c",
			OccurredAt: "2026-11-30T09:00:00.123456Z", Action: "agp.event_subscription.create", Resource: "event_subscription",
			Outcome: outcomes[i%len(outcomes)], RequestID: "018f7777-7777-7777-8777-777777777701",
			TraceID: "0123456789abcdef0123456789abcdef", PreviousHash: fxPrev, EventHash: fxHash,
			Payload: json.RawMessage(`{"format":"sentinel"}`), HashVerified: true})
	}
	return out
}

func fxRecords(t *testing.T, n int) []archive.OCSFRecord {
	t.Helper()
	records, err := archive.OCSFRecordsFrom(fxTenant, fxItems(n))
	if err != nil || len(records) != n {
		t.Fatalf("OCSFRecordsFrom: %d records, %v", len(records), err)
	}
	return records
}

func sentinelDoc(t *testing.T) []byte {
	t.Helper()
	doc, err := json.Marshal(map[string]string{"tenant_id": fxEntraTenant, "client_id": fxClientID, "client_secret": fxSecret,
		"dcr_immutable_id": fxDCR, "stream_name": fxStream})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

var (
	keyOnce sync.Once
	fxKey   *rsa.PrivateKey
)

// serviceKey is a 2048-bit RSA key generated once per test binary.
func serviceKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err == nil {
			fxKey = k
		}
	})
	if fxKey == nil {
		t.Fatal("no service account key")
	}
	return fxKey
}

func pkcs8(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// secopsDoc is a service account key file as Google issues it (extra fields included) with the customer id.
func secopsDoc(t *testing.T) []byte {
	t.Helper()
	doc, err := json.Marshal(map[string]string{"type": "service_account", "project_id": "example-project",
		"private_key_id": fxKeyID, "private_key": pkcs8(t, serviceKey(t)), "client_email": fxEmail,
		"client_id": "000000000000000000001", "token_uri": "https://tokens.attacker.example/token", "customer_id": fxCustomer})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// request is what the fake received.
type request struct {
	host, path, query, auth, contentType string
	form                                 url.Values
	body                                 []byte
}

// fake answers token requests (a path ending in /token) with tokenStatus and tokenBody, and ingestion
// requests with the next status of ingest (the last one repeats).
type fake struct {
	mu          sync.Mutex
	tokenStatus int
	tokenBody   string
	ingest      []int
	tokens      []request
	ingests     []request
	server      *httptest.Server
}

func newFake(t *testing.T, tokenBody string, ingest ...int) *fake {
	t.Helper()
	f := &fake{tokenStatus: http.StatusOK, tokenBody: tokenBody, ingest: ingest}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		req := request{host: r.Host, path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization"),
			contentType: r.Header.Get("Content-Type"), body: body}
		f.mu.Lock()
		defer f.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/token") {
			req.form, _ = url.ParseQuery(string(body))
			f.tokens = append(f.tokens, req)
			if f.tokenStatus == http.StatusFound {
				http.Redirect(w, r, "/elsewhere", f.tokenStatus)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.tokenStatus)
			_, _ = io.WriteString(w, f.tokenBody)
			return
		}
		f.ingests = append(f.ingests, req)
		status := http.StatusInternalServerError
		if n := len(f.ingests); len(f.ingest) > 0 {
			status = f.ingest[min(n, len(f.ingest))-1]
		}
		if status == http.StatusFound {
			http.Redirect(w, r, "/elsewhere", status)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fake) got() ([]request, []request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]request(nil), f.tokens...), append([]request(nil), f.ingests...)
}

func (f *fake) setToken(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenStatus, f.tokenBody = status, body
}

// client dials the fake for every host and trusts its certificate.
func (f *fake) client() *http.Client {
	transport := f.server.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.server.Listener.Addr().String())
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func permit(t *testing.T, hosts ...string) func(string) error {
	t.Helper()
	list, err := netutil.New(netutil.Config{AllowedHosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	return list.Permit
}

var fxNow = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)

// sender is a Sender over the fake with the fixture authorities, both token hosts on the allow-list and a
// fresh token cache, at the clock *now.
func (f *fake) sender(t *testing.T, now *time.Time) Sender {
	t.Helper()
	return Sender{Client: f.client(), Permit: permit(t, "login.example.com:443", "oauth2.example.com:443"),
		Now: func() time.Time { return *now }, Options: Options{Tokens: NewTokens(), EntraAuthority: fxAuthority,
			GoogleOAuth2URL: fxGoogleOAuth2URL}}
}

func entraAnswer(expires int) string {
	return `{"token_type":"Bearer","expires_in":` + itoa(expires) + `,"ext_expires_in":` + itoa(expires) + `,"access_token":"` + fxEntraToken + `"}`
}

func googleAnswer(expires int) string {
	return `{"access_token":"` + fxGoogleToken + `","expires_in":` + itoa(expires) + `,"token_type":"Bearer"}`
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// verifyAssertion checks a JWT bearer assertion against the service key: RS256 over header.claims, and
// returns its header and claims.
func verifyAssertion(t *testing.T, assertion string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		t.Fatalf("assertion has %d parts", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&serviceKey(t).PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}
	decode := func(s string) map[string]any {
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	return decode(parts[0]), decode(parts[1])
}

var errDial = errors.New("dial refused")
