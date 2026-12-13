package hybrid

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- test PKI (standard library only): a private CA plus server/client leaves it issues,
// used to run real mTLS handshakes against an httptest TLS server that requires client
// certificates (tls.RequireAndVerifyClientCert), instead of trusting NewMTLSClient's own
// bookkeeping. This is what the mTLS gate requires: real handshake proof, not construction
// checks alone. ----

type testCA struct {
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
}

func newTestCA(t testing.TB, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: key}
}

func (ca *testCA) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

type leafOpts struct {
	cn         string
	ips        []net.IP
	notBefore  time.Time
	notAfter   time.Time
	serverAuth bool // else client auth
}

// issueLeaf signs a leaf certificate with ca. A zero notBefore/notAfter defaults to a
// 2-hour window centered on now (valid); callers that need an expired or not-yet-valid
// certificate set both explicitly.
func (ca *testCA) issueLeaf(t testing.TB, opts leafOpts) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eku := x509.ExtKeyUsageClientAuth
	if opts.serverAuth {
		eku = x509.ExtKeyUsageServerAuth
	}
	notBefore, notAfter := opts.notBefore, opts.notAfter
	if notBefore.IsZero() && notAfter.IsZero() {
		notBefore, notAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: opts.cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		IPAddresses:  opts.ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// startMTLSServer runs an httptest TLS server that requires and verifies a client
// certificate from clientCAs, presenting serverCert. maxVersion of 0 leaves Go's default
// (currently TLS 1.3) in place.
func startMTLSServer(t testing.TB, handler http.Handler, serverCertPEM, serverKeyPEM []byte, clientCAs *x509.CertPool, minVersion, maxVersion uint16) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	cert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   minVersion,
	}
	if maxVersion != 0 {
		cfg.MaxVersion = maxVersion
	}
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// mtlsHarness is the "everything correct" baseline: one private CA, a server cert valid for
// 127.0.0.1 (where httptest listens), and a client cert/key the CA also issued, wired
// together through the real NewMTLSClient. Every negative scenario in
// TestMTLSHandshakeEnforcement mutates exactly one thing away from this baseline.
type mtlsHarness struct {
	server *httptest.Server
	client *http.Client
	ca     *testCA
}

func newMTLSHarness(t testing.TB, handler http.Handler) *mtlsHarness {
	t.Helper()
	ca := newTestCA(t, "hybrid-test-ca")
	serverCertPEM, serverKeyPEM := ca.issueLeaf(t, leafOpts{cn: "control-api", ips: []net.IP{net.ParseIP("127.0.0.1")}, serverAuth: true})
	clientCertPEM, clientKeyPEM := ca.issueLeaf(t, leafOpts{cn: "dataplane-test"})
	srv := startMTLSServer(t, handler, serverCertPEM, serverKeyPEM, ca.pool(), tls.VersionTLS13, 0)
	client, err := NewMTLSClient(ClientCertificate{Cert: clientCertPEM, Key: clientKeyPEM, CACert: ca.certPEM}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return &mtlsHarness{server: srv, client: client, ca: ca}
}

func okPullHandler() (http.Handler, *atomic.Int64) {
	var hits atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"items":[],"next_cursor":""}`))
	}), &hits
}

func pull(t testing.TB, client *http.Client, endpoint string) error {
	t.Helper()
	puller := &HTTPWorkPuller{Client: client, Endpoint: endpoint, TenantID: "tenant", DataplaneID: "dp"}
	_, err := puller.Pull(context.Background())
	return err
}

// TestMTLSHandshakeEnforcement (C1, required fix (d)): real handshakes, not construction
// checks, against a tls.RequireAndVerifyClientCert server. Every negative subtest must fail
// with ErrMTLSRequired and, where a request could plausibly have gone out, zero requests
// must have reached the handler. These scenarios kill the InsecureSkipVerify/MinVersion/
// Certificates/RootCAs mutants (M1-M4): each mutated field is exactly what the good path
// (which must succeed) and the "wrong CA"/"TLS 1.2 capped" scenarios (which must fail)
// depend on.
func TestMTLSHandshakeEnforcement(t *testing.T) {
	t.Run("good path", func(t *testing.T) {
		handler, hits := okPullHandler()
		h := newMTLSHarness(t, handler)
		if err := pull(t, h.client, h.server.URL); err != nil {
			t.Fatalf("good path: %v", err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits = %d, want 1", hits.Load())
		}
	})

	t.Run("client trusts the wrong CA", func(t *testing.T) {
		handler, hits := okPullHandler()
		serverCA := newTestCA(t, "server-ca")
		wrongCA := newTestCA(t, "wrong-ca") // the client will trust this instead of serverCA
		serverCertPEM, serverKeyPEM := serverCA.issueLeaf(t, leafOpts{cn: "control-api", ips: []net.IP{net.ParseIP("127.0.0.1")}, serverAuth: true})
		clientCertPEM, clientKeyPEM := serverCA.issueLeaf(t, leafOpts{cn: "dp"})
		srv := startMTLSServer(t, handler, serverCertPEM, serverKeyPEM, serverCA.pool(), tls.VersionTLS13, 0)
		client, err := NewMTLSClient(ClientCertificate{Cert: clientCertPEM, Key: clientKeyPEM, CACert: wrongCA.certPEM}, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err = pull(t, client, srv.URL); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("handler was reached: hits=%d", hits.Load())
		}
	})

	t.Run("client cert from a foreign CA is rejected by the server", func(t *testing.T) {
		handler, hits := okPullHandler()
		serverCA := newTestCA(t, "server-ca-2")
		foreignCA := newTestCA(t, "foreign-ca")
		serverCertPEM, serverKeyPEM := serverCA.issueLeaf(t, leafOpts{cn: "control-api", ips: []net.IP{net.ParseIP("127.0.0.1")}, serverAuth: true})
		clientCertPEM, clientKeyPEM := foreignCA.issueLeaf(t, leafOpts{cn: "dp"}) // NOT signed by serverCA
		srv := startMTLSServer(t, handler, serverCertPEM, serverKeyPEM, serverCA.pool() /* only trusts serverCA-issued client certs */, tls.VersionTLS13, 0)
		client, err := NewMTLSClient(ClientCertificate{Cert: clientCertPEM, Key: clientKeyPEM, CACert: serverCA.certPEM}, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err = pull(t, client, srv.URL); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("handler was reached despite a server-side reject: hits=%d", hits.Load())
		}
	})

	t.Run("no client cert never reaches the network", func(t *testing.T) {
		handler, hits := okPullHandler()
		h := newMTLSHarness(t, handler)
		bare := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: h.ca.pool(), MinVersion: tls.VersionTLS13, // no Certificates: structurally rejected before any dial
		}}}
		if err := pull(t, bare, h.server.URL); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("handler was reached with no client certificate presented: hits=%d", hits.Load())
		}
	})

	t.Run("expired server cert is rejected", func(t *testing.T) {
		handler, hits := okPullHandler()
		ca := newTestCA(t, "expired-ca")
		serverCertPEM, serverKeyPEM := ca.issueLeaf(t, leafOpts{cn: "control-api", ips: []net.IP{net.ParseIP("127.0.0.1")}, serverAuth: true, notBefore: time.Now().Add(-48 * time.Hour), notAfter: time.Now().Add(-time.Hour)})
		clientCertPEM, clientKeyPEM := ca.issueLeaf(t, leafOpts{cn: "dp"})
		srv := startMTLSServer(t, handler, serverCertPEM, serverKeyPEM, ca.pool(), tls.VersionTLS13, 0)
		client, err := NewMTLSClient(ClientCertificate{Cert: clientCertPEM, Key: clientKeyPEM, CACert: ca.certPEM}, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err = pull(t, client, srv.URL); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("handler was reached with an expired server certificate: hits=%d", hits.Load())
		}
	})

	t.Run("server cert with wrong SAN is rejected", func(t *testing.T) {
		handler, hits := okPullHandler()
		ca := newTestCA(t, "wrongsan-ca")
		serverCertPEM, serverKeyPEM := ca.issueLeaf(t, leafOpts{cn: "control-api", ips: []net.IP{net.ParseIP("10.0.0.9")}, serverAuth: true}) // not 127.0.0.1
		clientCertPEM, clientKeyPEM := ca.issueLeaf(t, leafOpts{cn: "dp"})
		srv := startMTLSServer(t, handler, serverCertPEM, serverKeyPEM, ca.pool(), tls.VersionTLS13, 0)
		client, err := NewMTLSClient(ClientCertificate{Cert: clientCertPEM, Key: clientKeyPEM, CACert: ca.certPEM}, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err = pull(t, client, srv.URL); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("handler was reached with a wrong-SAN server certificate: hits=%d", hits.Load())
		}
	})

	t.Run("server capped at TLS 1.2 is rejected", func(t *testing.T) {
		handler, hits := okPullHandler()
		ca := newTestCA(t, "tls12-ca")
		serverCertPEM, serverKeyPEM := ca.issueLeaf(t, leafOpts{cn: "control-api", ips: []net.IP{net.ParseIP("127.0.0.1")}, serverAuth: true})
		clientCertPEM, clientKeyPEM := ca.issueLeaf(t, leafOpts{cn: "dp"})
		srv := startMTLSServer(t, handler, serverCertPEM, serverKeyPEM, ca.pool(), tls.VersionTLS12, tls.VersionTLS12)
		client, err := NewMTLSClient(ClientCertificate{Cert: clientCertPEM, Key: clientKeyPEM, CACert: ca.certPEM}, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err = pull(t, client, srv.URL); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("handler was reached despite a TLS-1.3-vs-1.2 version mismatch: hits=%d", hits.Load())
		}
	})

	t.Run("http endpoint is rejected before any request", func(t *testing.T) {
		handler, hits := okPullHandler()
		h := newMTLSHarness(t, handler)
		if err := pull(t, h.client, "http://127.0.0.1:1"); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("the real server was reached even though a different (http) endpoint was requested: hits=%d", hits.Load())
		}
	})
}

// TestWorkPullIdempotent (unit test required by plan command 6): a pull that fails after
// control would have committed a cursor advance is safe to retry with the same idempotency
// key -- the retry (and any true replay of that key, control's responsibility) gets back
// the exact same items and next cursor, never a duplicate delivery; each *new* cursor
// produces a disjoint batch, so nothing is dropped either. Runs over a real mTLS handshake
// -- every request in this test crosses a tls.RequireAndVerifyClientCert
// server.
func TestWorkPullIdempotent(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]workPullResponse{}
	failOnce := map[string]bool{"dp-1:": true} // fail the very first attempt for the initial cursor
	calls := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req workPullRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			t.Fatal("Idempotency-Key header missing")
		}
		mu.Lock()
		calls++
		if failOnce[key] {
			failOnce[key] = false
			mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if resp, ok := seen[key]; ok {
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		var resp workPullResponse
		switch req.Cursor {
		case "":
			resp = workPullResponse{Items: []WorkItem{{ID: "w1", Capability: "dataset.read"}}, NextCursor: "c1"}
		case "c1":
			resp = workPullResponse{Items: []WorkItem{{ID: "w2", Capability: "dataset.read"}}, NextCursor: "c2"}
		default:
			resp = workPullResponse{Items: []WorkItem{}, NextCursor: req.Cursor}
		}
		seen[key] = resp
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	})
	h := newMTLSHarness(t, handler)

	puller := &HTTPWorkPuller{Client: h.client, Endpoint: h.server.URL, TenantID: "tenant", DataplaneID: "dp-1", MaxRetries: 2, RetryBackoff: time.Millisecond}
	items, err := puller.Pull(context.Background())
	if err != nil {
		t.Fatalf("pull with retry: %v", err)
	}
	if len(items) != 1 || items[0].ID != "w1" {
		t.Fatalf("unexpected items after retry: %v", items)
	}

	// A true replay of the same logical pull (a fresh puller at the same starting cursor)
	// must return the identical batch, not a new or duplicated one.
	replay := &HTTPWorkPuller{Client: h.client, Endpoint: h.server.URL, TenantID: "tenant", DataplaneID: "dp-1"}
	replayItems, err := replay.Pull(context.Background())
	if err != nil {
		t.Fatalf("replay pull: %v", err)
	}
	if !reflect.DeepEqual(replayItems, items) {
		t.Fatalf("replay = %v, want %v", replayItems, items)
	}

	// The next pull (new cursor) is a disjoint batch, not a repeat of w1.
	second, err := puller.Pull(context.Background())
	if err != nil {
		t.Fatalf("second pull: %v", err)
	}
	if len(second) != 1 || second[0].ID != "w2" {
		t.Fatalf("second pull = %v", second)
	}
	mu.Lock()
	total := calls
	mu.Unlock()
	if total < 4 {
		t.Fatalf("expected at least 4 requests (1 failed + 1 retry + 1 replay + 1 next), got %d", total)
	}
}

// TestWorkPullMalformedResponseFailsClosed: a 200 response missing
// next_cursor (or items) is never silently treated as an empty batch or a reset cursor.
func TestWorkPullMalformedResponseFailsClosed(t *testing.T) {
	cases := map[string]string{
		"missing next_cursor": `{"items":[]}`,
		"missing items":       `{"next_cursor":"c1"}`,
		"empty object":        `{}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			})
			h := newMTLSHarness(t, handler)
			puller := &HTTPWorkPuller{Client: h.client, Endpoint: h.server.URL, TenantID: "tenant", DataplaneID: "dp"}
			if _, err := puller.Pull(context.Background()); !errors.Is(err, ErrWorkPullMalformedResponse) {
				t.Fatalf("err = %v, want ErrWorkPullMalformedResponse", err)
			}
		})
	}
}

// TestWorkItemStrictDecode: pulled items carry the optional descriptor,
// expires_at and payload_ref; the decode stays strict, so an unknown, duplicate, case-variant
// or null key, or a missing required field, fails the pull and never advances the cursor.
func TestWorkItemStrictDecode(t *testing.T) {
	const good = `{"id":"01920000-0000-8000-8000-000000000001","capability":"crm.contacts.lookup","environment":"hybrid-dp",` +
		`"issued_at":"2026-10-03T12:00:00Z","expires_at":"2026-10-04T12:00:00Z","payload_ref":"tenants/t/x.json",` +
		`"descriptor":{"source_id":"r","kind":"sample"}}`
	items, err := decodeWorkItems([]byte(`[` + good + `,{"id":"i2","capability":"a.b","environment":"ci","issued_at":"2026-10-03T12:00:00Z"}]`))
	if err != nil || len(items) != 2 {
		t.Fatalf("decode = %v %v", items, err)
	}
	if items[0].ExpiresAt == nil || !items[0].ExpiresAt.Equal(time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)) ||
		items[0].PayloadRef != "tenants/t/x.json" || string(items[0].Descriptor) != `{"source_id":"r","kind":"sample"}` {
		t.Fatalf("item 0 %+v", items[0])
	}
	if items[1].Descriptor != nil || items[1].ExpiresAt != nil || items[1].PayloadRef != "" {
		t.Fatalf("legacy item %+v", items[1])
	}
	for name, item := range map[string]string{
		"unknown key":      strings.Replace(good, `"payload_ref"`, `"tenant_id":"t","payload_ref"`, 1),
		"duplicate key":    strings.Replace(good, `"capability":"crm.contacts.lookup"`, `"capability":"crm.contacts.lookup","capability":"x.y"`, 1),
		"case variant":     strings.Replace(good, `"expires_at"`, `"Expires_At"`, 1),
		"null descriptor":  strings.Replace(good, `"descriptor":{"source_id":"r","kind":"sample"}`, `"descriptor":null`, 1),
		"array descriptor": strings.Replace(good, `"descriptor":{"source_id":"r","kind":"sample"}`, `"descriptor":[]`, 1),
		"null expires_at":  strings.Replace(good, `"expires_at":"2026-10-04T12:00:00Z"`, `"expires_at":null`, 1),
		"missing id":       strings.Replace(good, `"id":"01920000-0000-8000-8000-000000000001",`, ``, 1),
		"bad expires_at":   strings.Replace(good, `"2026-10-04T12:00:00Z"`, `"tomorrow"`, 1),
		"not an object":    `"item"`,
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"items":[` + item + `],"next_cursor":"c1"}`
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(body))
			})
			h := newMTLSHarness(t, handler)
			puller := &HTTPWorkPuller{Client: h.client, Endpoint: h.server.URL, TenantID: "tenant", DataplaneID: "dp"}
			if items, err := puller.Pull(context.Background()); err == nil || items != nil {
				t.Fatalf("accepted %s: %+v", item, items)
			}
			if puller.cursor != "" {
				t.Fatalf("cursor advanced to %q on a malformed item", puller.cursor)
			}
		})
	}
}

// TestWorkPullNotConfiguredFailsClosed: a puller missing a required field never reaches the
// network.
func TestWorkPullNotConfiguredFailsClosed(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer server.Close()
	cases := []*HTTPWorkPuller{
		{Endpoint: server.URL, TenantID: "t", DataplaneID: "dp"},
		{Client: server.Client(), TenantID: "t", DataplaneID: "dp"},
		{Client: server.Client(), Endpoint: server.URL, DataplaneID: "dp"},
		{Client: server.Client(), Endpoint: server.URL, TenantID: "t"},
	}
	for i, p := range cases {
		if _, err := p.Pull(context.Background()); !errors.Is(err, ErrWorkPullNotConfigured) {
			t.Fatalf("case %d: err = %v, want ErrWorkPullNotConfigured", i, err)
		}
	}
	if hits != 0 {
		t.Fatalf("unconfigured puller reached the network: %d hits", hits)
	}
}

// TestNewMTLSClientFailsClosedOnMissingOrInvalidCerts (security requirement: mTLS required
// for data-plane<->control-plane, fail closed on missing/invalid certs, no plaintext
// fallback): every combination of a missing or unparsable cert/key/CA refuses to build a
// client rather than falling back to plaintext.
func TestNewMTLSClientFailsClosedOnMissingOrInvalidCerts(t *testing.T) {
	ca := newTestCA(t, "ca-for-construction-tests")
	certPEM, keyPEM := ca.issueLeaf(t, leafOpts{cn: "dp"})
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKeyDER, err := x509.MarshalECPrivateKey(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	otherKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: otherKeyDER})

	cases := map[string]ClientCertificate{
		"nothing set":        {},
		"missing cert":       {Key: keyPEM, CACert: ca.certPEM},
		"missing key":        {Cert: certPEM, CACert: ca.certPEM},
		"missing ca":         {Cert: certPEM, Key: keyPEM},
		"garbage cert":       {Cert: []byte("not a cert"), Key: keyPEM, CACert: ca.certPEM},
		"garbage key":        {Cert: certPEM, Key: []byte("not a key"), CACert: ca.certPEM},
		"garbage ca":         {Cert: certPEM, Key: keyPEM, CACert: []byte("not a ca")},
		"mismatched keypair": {Cert: certPEM, Key: otherKeyPEM, CACert: ca.certPEM},
	}
	for name, cert := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewMTLSClient(cert, time.Second); !errors.Is(err, ErrMTLSRequired) {
				t.Fatalf("%s: err = %v, want ErrMTLSRequired", name, err)
			}
		})
	}
	// A fully valid triple builds successfully (positive control: the failures above are
	// about the missing/invalid parts, not about NewMTLSClient refusing everything).
	client, err := NewMTLSClient(ClientCertificate{Cert: certPEM, Key: keyPEM, CACert: ca.certPEM}, time.Second)
	if err != nil || client == nil {
		t.Fatalf("valid certificate: client=%v err=%v", client, err)
	}
}

// TestRequireMTLSClientRejectsNonMTLSClients: requireMTLSClient (reached by Pull/Push/Sync
// before any request) refuses any *http.Client whose transport is not exactly what
// NewMTLSClient builds, even one that was never constructed by NewMTLSClient at all.
func TestRequireMTLSClientRejectsNonMTLSClients(t *testing.T) {
	ca := newTestCA(t, "require-mtls-ca")
	certPEM, keyPEM := ca.issueLeaf(t, leafOpts{cn: "dp"})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	good := &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: ca.pool(), MinVersion: tls.VersionTLS13}
	// mutate builds a client wrapped in the real mtlsTransport marker,
	// so these field-level cases test requireMTLSClient's defense-in-depth checks on a
	// client that already passed the marker check -- not the marker check itself, which
	// TestRequireMTLSClientRejectsHandBuiltTransports covers with genuinely hand-built
	// (unwrapped) transports a caller outside this package could actually construct.
	mutate := func(fn func(*tls.Config)) *http.Client {
		cfg := good.Clone()
		fn(cfg)
		return &http.Client{Transport: &mtlsTransport{Transport: &http.Transport{TLSClientConfig: cfg}}, CheckRedirect: refuseRedirect}
	}
	cases := map[string]*http.Client{
		"nil client":                                nil,
		"default transport":                         {},
		"non-mtlsTransport roundtripper":            {Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil }), CheckRedirect: refuseRedirect},
		"unwrapped http.Transport (not the marker)": {Transport: &http.Transport{TLSClientConfig: good}, CheckRedirect: refuseRedirect},
		"missing CheckRedirect":                     {Transport: &mtlsTransport{Transport: &http.Transport{TLSClientConfig: good}}},
		"InsecureSkipVerify=true":                   mutate(func(c *tls.Config) { c.InsecureSkipVerify = true }),
		"MinVersion=TLS10":                          mutate(func(c *tls.Config) { c.MinVersion = tls.VersionTLS10 }),
		"no client certificate":                     mutate(func(c *tls.Config) { c.Certificates = nil }),
		"no pinned CA (nil pool)":                   mutate(func(c *tls.Config) { c.RootCAs = nil }),
	}
	for name, client := range cases {
		t.Run(name, func(t *testing.T) {
			if err := requireMTLSClient(client, "https://control.example.invalid"); !errors.Is(err, ErrMTLSRequired) {
				t.Fatalf("%s: err = %v, want ErrMTLSRequired", name, err)
			}
		})
	}
	// The positive control: the same config, wrapped and with a redirect policy, passes.
	goodClient := &http.Client{Transport: &mtlsTransport{Transport: &http.Transport{TLSClientConfig: good}}, CheckRedirect: refuseRedirect}
	if err := requireMTLSClient(goodClient, "https://control.example.invalid"); err != nil {
		t.Fatalf("unmutated config rejected: %v", err)
	}
	// Non-https endpoints are rejected regardless of the client.
	for _, endpoint := range []string{"http://control.example.invalid", "ftp://control.example.invalid", "not a url", ""} {
		if err := requireMTLSClient(goodClient, endpoint); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("endpoint %q: err = %v, want ErrMTLSRequired", endpoint, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestClassifyTransportErrorRetriesPlainNetworkFailures (negative control):
// classifyTransportError must not become so eager that it marks every transport failure
// terminal -- an ordinary connection-refused (no server listening at all, nothing to do
// with certificates) stays retryable, so a transient network blip is still retried up to
// the bounded limit instead of failing on the first attempt.
func TestClassifyTransportErrorRetriesPlainNetworkFailures(t *testing.T) {
	h := newMTLSHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	h.server.Close() // nothing is listening at this address any more
	puller := &HTTPWorkPuller{Client: h.client, Endpoint: h.server.URL, TenantID: "tenant", DataplaneID: "dp", MaxRetries: 2, RetryBackoff: time.Millisecond}
	_, err := puller.Pull(context.Background())
	if !errors.Is(err, ErrWorkPullFailed) {
		t.Fatalf("err = %v, want ErrWorkPullFailed (connection-refused must be retried, not classified as ErrMTLSRequired)", err)
	}
	if errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("err = %v: a plain connection failure was misclassified as an mTLS/certificate failure", err)
	}
}

// TestMTLSClientRefusesRedirects: a 307 from the real
// control endpoint must never be followed to a plaintext http:// target. The plaintext
// target receives zero requests, and Pull fails with ErrMTLSRequired.
func TestMTLSClientRefusesRedirects(t *testing.T) {
	var plaintextHits atomic.Int64
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plaintextHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"items":[],"next_cursor":""}`))
	}))
	defer plaintext.Close()

	redirecting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plaintext.URL, http.StatusTemporaryRedirect)
	})
	h := newMTLSHarness(t, redirecting)
	if err := pull(t, h.client, h.server.URL); !errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("err = %v, want ErrMTLSRequired (a redirect to a plaintext target must be refused)", err)
	}
	if plaintextHits.Load() != 0 {
		t.Fatalf("plaintext redirect target received %d requests, want 0", plaintextHits.Load())
	}
}

// TestRequireMTLSClientRejectsHandBuiltTransports: the gate accepts
// only a *http.Client whose Transport is the unexported marker type NewMTLSClient builds --
// a hand-built *http.Transport is rejected outright, whatever its fields claim, closing two
// bypasses QA's probes found: (A) a custom DialTLSContext that ignores TLSClientConfig
// entirely and dials plaintext, and (B) RootCAs pointed at the system pool.
func TestRequireMTLSClientRejectsHandBuiltTransports(t *testing.T) {
	ca := newTestCA(t, "r2-ca")
	certPEM, keyPEM := ca.issueLeaf(t, leafOpts{cn: "dp"})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	// Probe A: a custom DialTLSContext that dials a plaintext server instead of ever
	// consulting TLSClientConfig, even though TLSClientConfig itself looks perfectly valid.
	var plaintextHits atomic.Int64
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plaintextHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"items":[],"next_cursor":""}`))
	}))
	defer plaintext.Close()
	probeA := &http.Client{
		CheckRedirect: refuseRedirect,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: ca.pool(), MinVersion: tls.VersionTLS13},
			DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, plaintext.Listener.Addr().String())
			},
		},
	}
	if err = requireMTLSClient(probeA, "https://looks-fine.invalid"); !errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("probe A (custom DialTLSContext): err = %v, want ErrMTLSRequired", err)
	}
	// Also prove it end to end through Pull, not just the gate function in isolation: the
	// custom dialer must never be allowed to reach the plaintext server via a real call.
	if err = pull(t, probeA, "https://looks-fine.invalid"); !errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("probe A via Pull: err = %v, want ErrMTLSRequired", err)
	}

	// Probe B: RootCAs pointed at the system pool instead of a pinned CA.
	sysPool, sysErr := x509.SystemCertPool()
	if sysErr != nil {
		t.Skipf("system cert pool unavailable: %v", sysErr)
	}
	probeB := &http.Client{
		CheckRedirect: refuseRedirect,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: sysPool, MinVersion: tls.VersionTLS13},
		},
	}
	if err = requireMTLSClient(probeB, "https://looks-fine.invalid"); !errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("probe B (system root pool): err = %v, want ErrMTLSRequired", err)
	}

	if plaintextHits.Load() != 0 {
		t.Fatalf("probe A's plaintext target received %d requests, want 0 (the gate must refuse before any request)", plaintextHits.Load())
	}
}

// TestWorkPullGateAppliesAtCallSite: a mutant that deletes the
// requireMTLSClient call from Pull would let a bare, default *http.Client complete a plain
// HTTP round trip to an http:// endpoint (a default client happily speaks plaintext HTTP).
// This proves the gate is actually invoked at this call site, not just that the gate
// function itself works in isolation.
func TestWorkPullGateAppliesAtCallSite(t *testing.T) {
	var hits atomic.Int64
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"items":[],"next_cursor":""}`))
	}))
	defer plaintext.Close()
	puller := &HTTPWorkPuller{Client: &http.Client{}, Endpoint: plaintext.URL, TenantID: "t", DataplaneID: "dp"}
	if _, err := puller.Pull(context.Background()); !errors.Is(err, ErrMTLSRequired) {
		t.Fatalf("err = %v, want ErrMTLSRequired", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("plaintext server received %d requests, want 0 (the mTLS gate must run before any request)", hits.Load())
	}
}

// TestMTLSTransportRejectsNonHTTPS (F23): the mTLS transport itself
// refuses any request whose URL is not https, so an in-process caller that copies a genuine
// client and swaps in a permissive CheckRedirect still cannot have a 307 followed to a
// plaintext http:// target. Both the pull and the heartbeat must fail with ErrMTLSRequired and
// the plaintext target must receive zero requests.
func TestMTLSTransportRejectsNonHTTPS(t *testing.T) {
	var plaintextHits atomic.Int64
	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plaintextHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"items":[],"next_cursor":""}`))
	}))
	defer plaintext.Close()
	redirecting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plaintext.URL+r.URL.Path, http.StatusTemporaryRedirect)
	})
	h := newMTLSHarness(t, redirecting)

	// What an external package can do: copy the genuine client and weaken CheckRedirect. The
	// gate only sees a non-nil CheckRedirect and the genuine transport, so it passes.
	weakened := *h.client
	weakened.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	if err := requireMTLSClient(&weakened, h.server.URL); err != nil {
		t.Fatalf("precondition: the swapped client must still pass the gate, got %v", err)
	}

	t.Run("pull", func(t *testing.T) {
		if err := pull(t, &weakened, h.server.URL); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired (a followed redirect to http:// must be refused by the transport)", err)
		}
	})
	t.Run("heartbeat", func(t *testing.T) {
		pusher := &HTTPHeartbeatPusher{Client: &weakened, Endpoint: h.server.URL, MaxRetries: 2, RetryBackoff: time.Millisecond, MinInterval: time.Hour}
		hb := Heartbeat{DataplaneID: "dp-1", SentAt: time.Now(), BundleDigest: "sha256:aaa", KillSnapshotDigest: "sha256:bbb"}
		if err := pusher.Push(context.Background(), hb); !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("err = %v, want ErrMTLSRequired", err)
		}
	})
	t.Run("direct round trip", func(t *testing.T) {
		for _, target := range []string{plaintext.URL + "/v1/hybrid/work-pull", "HTTP://" + plaintext.Listener.Addr().String() + "/x", "ws://" + plaintext.Listener.Addr().String() + "/x"} {
			req, err := http.NewRequest(http.MethodGet, target, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.client.Transport.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if !errors.Is(err, ErrMTLSRequired) {
				t.Fatalf("RoundTrip(%s) err = %v, want ErrMTLSRequired", target, err)
			}
		}
		resp, err := h.client.Transport.RoundTrip(&http.Request{Method: http.MethodGet})
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrMTLSRequired) {
			t.Fatalf("RoundTrip(no URL) err = %v, want ErrMTLSRequired", err)
		}
	})
	if n := plaintextHits.Load(); n != 0 {
		t.Fatalf("plaintext target received %d requests, want 0", n)
	}
}
