package shadow

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	saasHost      = "saas-inventory.example.com"
	saasToken     = "saas-inventory-bearer-0123456789abcdef"
	saasAuthRef   = "saas/inventory-feed"
	saasAdapterID = "01999999-0000-7000-8000-0000000005a1"
	saasFeedName  = "saas_agents"
)

// saasFeed is an InventoryFeedV1: two well-formed SaaS agents (each listing vendor tools
// and a vendor tool endpoint that must never be called) and three poison items.
const saasFeed = `{"feed_version":"1","source_feed":"saas-agents","agents":[
 {"id":"copilot-agent-17","name":"Sales Copilot","vendor":"example-saas","platform":"copilot","tools":["send_email","update_crm"],"tool_endpoint":"https://saas-inventory.example.com/v1/tools/send_email/execute"},
 {"id":"agentforce-bot-3","name":"Service Agent","vendor":"example-saas","platform":"agentforce"},
 {"id":"","name":"blank id"},
 {"name":"missing id"},
 {"id":"leaky","name":"key sk_live_abc"}
]}`

var saasExpectIDs = []string{"copilot-agent-17", "agentforce-bot-3"}

func saasSpec(endpoint string) SaaSInventoryAdapterV1 {
	return SaaSInventoryAdapterV1{ID: saasAdapterID, Endpoint: endpoint, AuthRef: saasAuthRef, ObserveOnly: true}
}

func saasEndpoint() string { return "https://" + saasHost + "/v1/inventory/" + saasFeedName }

func saasEgress(t *testing.T, hosts ...string) *netutil.AllowList {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{saasHost + ":443"}
	}
	allow, err := netutil.New(netutil.Config{AllowedHosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	return allow
}

// dialTo stands in for DNS resolution of the allow-listed host: every connection goes to
// addr (a stub on 127.0.0.1). The production dialer's netutil DialControl refuses loopback,
// which TestSaaSAdapterEgressGuard proves separately.
func dialTo(addr string, dials *atomic.Int32) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		if dials != nil {
			dials.Add(1)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}

func saasStub(t *testing.T, pki *StubPKI, body string) *LiveStub {
	t.Helper()
	stub, err := StartLiveStub(LiveStubConfig{PKI: pki, Token: []byte(saasToken), Feeds: map[string][]byte{saasFeedName: []byte(body)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stub.Close() })
	return stub
}

func stubAddr(stub *LiveStub) string { return strings.TrimPrefix(stub.base, "https://") }

type saasOpt func(*SaaSConfig)

func newSaaS(t *testing.T, addr string, pki *StubPKI, token string, opts ...saasOpt) *SaaSInventoryAdapter {
	t.Helper()
	cfg := SaaSConfig{Secrets: secrets.NewLocalStub(map[string][]byte{saasAuthRef: []byte(token)}), Egress: saasEgress(t),
		RootCAs: pki.CertPool, Timeout: 5 * time.Second, testDial: dialTo(addr, nil)}
	for _, opt := range opts {
		opt(&cfg)
	}
	a, err := NewSaaSInventoryAdapter(saasSpec(saasEndpoint()), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// tlsServer is an adversarial HTTPS endpoint presenting a certificate from pki.
func tlsServer(t *testing.T, pki *StubPKI, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.Certificate}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func noLeak(t *testing.T, label string, values ...string) {
	t.Helper()
	for _, v := range values {
		if strings.Contains(v, saasToken) || strings.Contains(v, "Bearer") {
			t.Fatalf("%s leaks the credential: %s", label, v)
		}
	}
}

// TestSaaSAdapterObserveOnly: the adapter descriptor is observe-only (observe_only=false
// is refused), the authenticated HTTPS pull issues exactly one GET, normalization keeps
// only id and name (vendor tool lists and tool endpoints are dropped, never stored), and
// the adapter transport refuses every non-GET method before any byte leaves the process.
func TestSaaSAdapterObserveOnly(t *testing.T) {
	pki := mustPKI(t, saasHost)
	stub := saasStub(t, pki, saasFeed)

	spec := saasSpec(saasEndpoint())
	spec.ObserveOnly = false
	if err := spec.Validate(); !errors.Is(err, ErrObserveOnly) {
		t.Fatalf("observe_only=false Validate = %v, want ErrObserveOnly", err)
	}
	if _, err := NewSaaSInventoryAdapter(spec, SaaSConfig{Secrets: secrets.NewLocalStub(nil), Egress: saasEgress(t)}); !errors.Is(err, ErrObserveOnly) {
		t.Fatalf("observe_only=false adapter = %v, want ErrObserveOnly", err)
	}

	a := newSaaS(t, stubAddr(stub), pki, saasToken)
	desc := a.Descriptor()
	if desc.ID != saasAdapterID || desc.Kind != KindHTTPInventory || desc.Endpoint != saasEndpoint() || desc.AuthRef != saasAuthRef || !desc.ObserveOnly {
		t.Fatalf("descriptor %+v", desc)
	}
	got, ok := SaaSAdapterSpec(a)
	if !ok || got != saasSpec(saasEndpoint()) {
		t.Fatalf("SaaSAdapterSpec = %+v %v", got, ok)
	}
	if _, ok := SaaSAdapterSpec(&RecordedConnector{}); ok {
		t.Fatal("a recorded connector reported as a SaaS adapter")
	}
	raw, _ := json.Marshal(got)
	noLeak(t, "adapter spec", string(raw))

	feed, err := a.Pull(context.Background())
	if err != nil || feed.Transport != TransportHTTPS || feed.TLSVersion != "TLS1.3" || feed.PeerSHA256 != pki.FingerprintSHA256 {
		t.Fatalf("pull %+v %v", feed, err)
	}
	norm, err := a.Normalize(feed)
	if err != nil || norm.SourceFeed != "saas-agents" || len(norm.Observations) != 2 {
		t.Fatalf("normalize %+v %v", norm, err)
	}
	for i, obs := range norm.Observations {
		if obs.Kind != KindHTTPInventory || obs.ExternalID != saasExpectIDs[i] {
			t.Fatalf("observation %d = %+v", i, obs)
		}
	}
	out, _ := json.Marshal(norm)
	for _, dropped := range []string{"send_email", "update_crm", "tool_endpoint", "execute", "copilot\"", "example-saas"} {
		if strings.Contains(string(out), dropped) {
			t.Fatalf("normalized output keeps vendor tool data %q: %s", dropped, out)
		}
	}
	if st := stub.Stats(); st.InventoryGets != 1 || st.Requests != 1 || st.NonGET != 0 || st.ExecuteCalls != 0 {
		t.Fatalf("stub stats %+v, want exactly one GET", st)
	}

	// The adapter's transport refuses every non-GET method (and a GET with a body).
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions, "EXECUTE"} {
		req, _ := http.NewRequest(method, saasEndpoint(), nil)
		if _, err := a.client.Transport.RoundTrip(req); !errors.Is(err, ErrObserveOnly) {
			t.Fatalf("%s through adapter transport = %v, want ErrObserveOnly", method, err)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, saasEndpoint(), strings.NewReader("{}"))
	if _, err := a.client.Transport.RoundTrip(req); !errors.Is(err, ErrObserveOnly) {
		t.Fatalf("GET with body = %v, want ErrObserveOnly", err)
	}
	if st := stub.Stats(); st.Requests != 1 {
		t.Fatalf("refused methods reached the server: %+v", st)
	}
}

// TestSaaSAdapterAuthentication: the bearer credential comes only from the SecretProvider
// auth_ref and is sent only in the Authorization header; a missing, malformed or rejected
// credential and an unverifiable server certificate all fail closed with
// ErrAuthenticationRequired (a missing credential never reaches the network); no error
// text carries the credential or the endpoint.
func TestSaaSAdapterAuthentication(t *testing.T) {
	pki := mustPKI(t, saasHost)
	var mu sync.Mutex
	var seen []*http.Request
	srv := tlsServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Clone(context.Background()))
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+saasToken {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(saasFeed))
	})
	addr := srv.Listener.Addr().String()
	requests := func() int { mu.Lock(); defer mu.Unlock(); return len(seen) }

	ok := newSaaS(t, addr, pki, saasToken)
	if _, err := ok.Pull(context.Background()); err != nil {
		t.Fatalf("authenticated pull: %v", err)
	}
	mu.Lock()
	first := seen[0]
	mu.Unlock()
	if first.Method != http.MethodGet || first.URL.RawQuery != "" || first.Header.Get("Authorization") != "Bearer "+saasToken ||
		first.Host != saasHost || first.Header.Get("Cookie") != "" {
		t.Fatalf("request %s %s host=%s", first.Method, first.URL, first.Host)
	}
	for name, values := range first.Header {
		if name != "Authorization" {
			noLeak(t, "header "+name, values...)
		}
	}

	cases := []struct {
		name    string
		secrets secrets.SecretProvider
		roots   *StubPKI
		network bool
	}{
		{"missing credential", secrets.NewLocalStub(map[string][]byte{"other/ref": []byte(saasToken)}), pki, false},
		{"short credential", secrets.NewLocalStub(map[string][]byte{saasAuthRef: []byte("short")}), pki, false},
		{"control characters", secrets.NewLocalStub(map[string][]byte{saasAuthRef: []byte("saas-inventory-\nbearer-0123456789")}), pki, false},
		{"rejected credential", secrets.NewLocalStub(map[string][]byte{saasAuthRef: []byte("wrong-token-0123456789abcdef")}), pki, true},
		{"untrusted certificate", secrets.NewLocalStub(map[string][]byte{saasAuthRef: []byte(saasToken)}), mustPKI(t, saasHost), false},
	}
	for _, tc := range cases {
		before := requests()
		a := newSaaS(t, addr, tc.roots, saasToken, func(c *SaaSConfig) { c.Secrets = tc.secrets })
		_, err := a.Pull(context.Background())
		if !errors.Is(err, ErrAuthenticationRequired) {
			t.Fatalf("%s: err = %v, want ErrAuthenticationRequired", tc.name, err)
		}
		noLeak(t, tc.name, err.Error())
		if strings.Contains(err.Error(), saasHost) {
			t.Fatalf("%s: error discloses the endpoint: %v", tc.name, err)
		}
		if n := requests() - before; tc.network && n != 1 || !tc.network && n != 0 {
			t.Fatalf("%s: %d requests reached the server", tc.name, n)
		}
	}

	// Configuration fails closed.
	egress := saasEgress(t)
	for name, cfg := range map[string]SaaSConfig{
		"no secret provider":  {Egress: egress},
		"no egress allowlist": {Secrets: secrets.NewLocalStub(nil)},
	} {
		if _, err := NewSaaSInventoryAdapter(saasSpec(saasEndpoint()), cfg); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
	}
	for _, spec := range []SaaSInventoryAdapterV1{
		{ID: "not-a-uuid", Endpoint: saasEndpoint(), AuthRef: saasAuthRef, ObserveOnly: true},
		{ID: saasAdapterID, Endpoint: saasEndpoint(), AuthRef: "", ObserveOnly: true},
		{ID: saasAdapterID, Endpoint: saasEndpoint(), AuthRef: "../escape", ObserveOnly: true},
		{ID: saasAdapterID, Endpoint: saasEndpoint(), AuthRef: "saas/api_key", ObserveOnly: true},
		{ID: saasAdapterID, Endpoint: "http://" + saasHost + "/v1/inventory", AuthRef: saasAuthRef, ObserveOnly: true},
		{ID: saasAdapterID, Endpoint: "https://user:pw@" + saasHost + "/v1/inventory", AuthRef: saasAuthRef, ObserveOnly: true},
		{ID: saasAdapterID, Endpoint: saasEndpoint() + "?token=x", AuthRef: saasAuthRef, ObserveOnly: true},
		{ID: saasAdapterID, Endpoint: "", AuthRef: saasAuthRef, ObserveOnly: true},
	} {
		if err := spec.Validate(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("spec %+v Validate = %v, want ErrInvalid", spec, err)
		}
		if _, err := NewSaaSInventoryAdapter(spec, SaaSConfig{Secrets: secrets.NewLocalStub(nil), Egress: egress}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("spec %+v adapter = %v, want ErrInvalid", spec, err)
		}
	}
}

// TestSaaSFeedNormalization: InventoryFeedV1 is strict. Any envelope problem (unknown or
// missing key, duplicate key, wrong version, non-array agents, too many agents, invalid
// UTF-8, trailing data) rejects the whole feed; poison agents are quarantined with a
// sanitized reason and the rest still normalizes; unknown agent fields are dropped.
func TestSaaSFeedNormalization(t *testing.T) {
	norm, err := NormalizeSaaSFeed([]byte(saasFeed))
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]int{}
	for _, q := range norm.Quarantined {
		if len(q.ItemSHA256) != 64 {
			t.Fatalf("quarantine digest %q", q.ItemSHA256)
		}
		reasons[q.Reason]++
	}
	want := map[string]int{ReasonInvalidField: 1, ReasonMissingField: 1, ReasonCredentialLikeContent: 1}
	if !reflect.DeepEqual(reasons, want) || len(norm.Observations) != 2 {
		t.Fatalf("normalized %+v reasons %v", norm, reasons)
	}
	if norm.Observations[0].Name != "Sales Copilot" || norm.Observations[1].Name != "Service Agent" {
		t.Fatalf("names %+v", norm.Observations)
	}
	rejects := map[string]string{
		"empty":             ``,
		"not json":          `<html>login</html>`,
		"array":             `[]`,
		"null":              `null`,
		"missing agents":    `{"feed_version":"1","source_feed":"s"}`,
		"extra key":         `{"feed_version":"1","source_feed":"s","agents":[],"next":"x"}`,
		"wrong version":     `{"feed_version":"2","source_feed":"s","agents":[]}`,
		"numeric version":   `{"feed_version":1,"source_feed":"s","agents":[]}`,
		"bad source":        `{"feed_version":"1","source_feed":"S P A C E","agents":[]}`,
		"agents object":     `{"feed_version":"1","source_feed":"s","agents":{}}`,
		"agents null":       `{"feed_version":"1","source_feed":"s","agents":null}`,
		"duplicate key":     `{"feed_version":"1","source_feed":"s","agents":[],"agents":[]}`,
		"dup nested key":    `{"feed_version":"1","source_feed":"s","agents":[{"id":"a","id":"b","name":"n"}]}`,
		"trailing data":     `{"feed_version":"1","source_feed":"s","agents":[]} {}`,
		"invalid utf8":      "{\"feed_version\":\"1\",\"source_feed\":\"s\",\"agents\":[{\"id\":\"\xff\",\"name\":\"n\"}]}",
		"too many agents":   `{"feed_version":"1","source_feed":"s","agents":[` + strings.TrimSuffix(strings.Repeat(`{"id":"x","name":"y"},`, MaxFeedItems+1), ",") + `]}`,
		"oversize document": `{"feed_version":"1","source_feed":"s","agents":[],"pad":"` + strings.Repeat("a", MaxFeedBytes) + `"}`,
	}
	for name, raw := range rejects {
		norm, err := NormalizeSaaSFeed([]byte(raw))
		if !errors.Is(err, ErrInvalidFeed) || len(norm.Observations) != 0 || len(norm.Quarantined) != 1 {
			t.Fatalf("%s: %+v %v, want ErrInvalidFeed with one quarantine entry", name, norm, err)
		}
	}
	poison := map[string]string{
		`{"id":"a"}`:                      ReasonMissingField,
		`{"name":"a"}`:                    ReasonMissingField,
		`{"id":7,"name":"a"}`:             ReasonInvalidField,
		`{"id":"a","name":"line\nbreak"}`: ReasonInvalidField,
		`{"id":"a","name":"` + strings.Repeat("n", 257) + `"}`: ReasonInvalidField,
		`{"id":"a","name":"n","vendor":42}`:                    ReasonInvalidField,
		`{"id":"a","name":"n","tools":"send_email"}`:           ReasonInvalidField,
		`{"id":"a","name":"n","tools":[1]}`:                    ReasonInvalidField,
		`{"id":"a","name":"Bearer abc"}`:                       ReasonCredentialLikeContent,
		`{"id":"ghp_abcdef","name":"n"}`:                       ReasonCredentialLikeContent,
		`"string item"`:                                        ReasonInvalidField,
		`null`:                                                 ReasonInvalidField,
	}
	for item, reason := range poison {
		norm, err := NormalizeSaaSFeed([]byte(`{"feed_version":"1","source_feed":"s","agents":[` + item + `,{"id":"ok","name":"fine"}]}`))
		if err != nil || len(norm.Observations) != 1 || norm.Observations[0].ExternalID != "ok" || len(norm.Quarantined) != 1 || norm.Quarantined[0].Reason != reason {
			t.Fatalf("poison %s: %+v %v, want %s", item, norm, err, reason)
		}
	}
	dup, err := NormalizeSaaSFeed([]byte(`{"feed_version":"1","source_feed":"s","agents":[{"id":"a","name":"x"},{"id":"a","name":"y"}]}`))
	if err != nil || len(dup.Observations) != 1 || len(dup.Quarantined) != 1 || dup.Quarantined[0].Reason != ReasonDuplicateItem {
		t.Fatalf("duplicate agent %+v %v", dup, err)
	}
	empty, err := NormalizeSaaSFeed([]byte(`{"feed_version":"1","source_feed":"s","agents":[]}`))
	if err != nil || len(empty.Observations) != 0 || empty.Observations == nil {
		t.Fatalf("empty feed %+v %v", empty, err)
	}
}

// TestSaaSAdapterEgressGuard: the endpoint must pass netutil.AllowList.Permit at
// construction (https only, public host, exact host:port on the allow-list), and every
// connection passes netutil DialControl, so an allow-listed name that resolves to a
// loopback, private or metadata address is refused at dial time without retry. Redirects
// are never followed, to another host or the same one.
func TestSaaSAdapterEgressGuard(t *testing.T) {
	cfg := func(allow *netutil.AllowList) SaaSConfig {
		return SaaSConfig{Secrets: secrets.NewLocalStub(map[string][]byte{saasAuthRef: []byte(saasToken)}), Egress: allow}
	}
	for endpoint, hosts := range map[string][]string{
		"https://other.example.com/v1/inventory":     {saasHost + ":443"},
		"https://" + saasHost + ":8443/v1/inventory": {saasHost + ":443"},
		"https://127.0.0.1/v1/inventory":             {saasHost + ":443"},
		"https://localhost/v1/inventory":             {saasHost + ":443"},
		"https://169.254.169.254/latest/meta-data":   {saasHost + ":443"},
		"https://[::1]/v1/inventory":                 {saasHost + ":443"},
		"https://inventory.internal/v1/inventory":    {saasHost + ":443"},
		"https://0x7f000001/v1/inventory":            {saasHost + ":443"},
		"https://" + saasHost + "/v1/inventory":      nil,
	} {
		allow, err := netutil.New(netutil.Config{AllowedHosts: hosts})
		if err != nil {
			t.Fatal(err)
		}
		_, err = NewSaaSInventoryAdapter(saasSpec(endpoint), cfg(allow))
		if !errors.Is(err, ErrEgressNotAllowed) || !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s allowed=%v: err = %v, want ErrEgressNotAllowed", endpoint, hosts, err)
		}
	}
	if _, err := NewSaaSInventoryAdapter(saasSpec(saasEndpoint()), cfg(saasEgress(t))); err != nil {
		t.Fatalf("allow-listed endpoint refused: %v", err)
	}

	// The production dialer re-checks every resolved address.
	pki := mustPKI(t, saasHost)
	stub := saasStub(t, pki, saasFeed)
	a, err := NewSaaSInventoryAdapter(saasSpec(saasEndpoint()), cfg(saasEgress(t)))
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"127.0.0.1:443", "10.0.0.8:443", "169.254.169.254:80", "[::1]:443", "192.168.1.1:443"} {
		if _, err := a.dial(context.Background(), "tcp", addr); !errors.Is(err, netutil.ErrAddressBlocked) {
			t.Fatalf("production dial %s = %v, want netutil.ErrAddressBlocked", addr, err)
		}
	}
	// DNS rebinding: the allow-listed name "resolves" to the loopback stub; the guarded
	// dialer refuses it, the pull fails closed without retry and nothing reaches the stub.
	var resolved atomic.Int32
	rebind := newSaaS(t, stubAddr(stub), pki, saasToken, func(c *SaaSConfig) {
		c.testDial = nil
		c.testResolve = func(string) string { resolved.Add(1); return stubAddr(stub) }
		c.MaxAttempts = 3
	})
	_, err = rebind.Pull(context.Background())
	if !errors.Is(err, ErrEgressBlocked) || !errors.Is(err, ErrUnavailable) || resolved.Load() != 1 || stub.Stats().Requests != 0 {
		t.Fatalf("rebinding pull err=%v resolves=%d stub=%+v, want ErrEgressBlocked once and zero requests", err, resolved.Load(), stub.Stats())
	}

	// Redirects are returned, never followed: the redirect target sees nothing.
	var targetHits atomic.Int32
	target := tlsServer(t, pki, func(w http.ResponseWriter, r *http.Request) { targetHits.Add(1) })
	for _, location := range []string{"https://attacker.example.net/steal", "https://" + saasHost + "/v1/inventory/other", target.URL} {
		redirector := tlsServer(t, pki, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, location, http.StatusFound) })
		var dials atomic.Int32
		ra := newSaaS(t, redirector.Listener.Addr().String(), pki, saasToken, func(c *SaaSConfig) {
			c.testDial = dialTo(redirector.Listener.Addr().String(), &dials)
		})
		if _, err := ra.Pull(context.Background()); !errors.Is(err, ErrInvalidFeed) || dials.Load() != 1 || targetHits.Load() != 0 {
			t.Fatalf("redirect to %s: err=%v dials=%d target=%d", location, err, dials.Load(), targetHits.Load())
		}
	}
}

// TestSaaSAdapterBounds: the response is bounded in size, type and time, and anything the
// adapter cannot classify fails closed: an oversize body, a non-JSON content type, an
// unexpected status and a body that does not parse are all rejected; a stalled server
// times out; 429/5xx retries are bounded by MaxAttempts.
func TestSaaSAdapterBounds(t *testing.T) {
	pki := mustPKI(t, saasHost)
	serve := func(status int, ctype, body string) *httptest.Server {
		return tlsServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
			if ctype != "" {
				w.Header().Set("Content-Type", ctype)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	}
	small := func(c *SaaSConfig) { c.MaxBytes = 1024 }
	for name, tc := range map[string]struct {
		srv  *httptest.Server
		want error
	}{
		"oversize body":     {serve(200, "application/json", `{"pad":"`+strings.Repeat("a", 2048)+`"}`), ErrInvalidFeed},
		"html content type": {serve(200, "text/html", saasFeed), ErrInvalidFeed},
		"no content type":   {serve(200, "", saasFeed), ErrInvalidFeed},
		"bad media type":    {serve(200, "application/json; charset", saasFeed), ErrInvalidFeed},
		"204 no content":    {serve(204, "application/json", ""), ErrInvalidFeed},
		"404":               {serve(404, "application/json", `{}`), ErrInvalidFeed},
		"403":               {serve(403, "application/json", `{}`), ErrAuthenticationRequired},
	} {
		a := newSaaS(t, tc.srv.Listener.Addr().String(), pki, saasToken, small)
		if _, err := a.Pull(context.Background()); !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	garbage := serve(200, "application/json", `{"feed_version":"1","source_feed":`)
	a := newSaaS(t, garbage.Listener.Addr().String(), pki, saasToken)
	feed, err := a.Pull(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if norm, err := a.Normalize(feed); !errors.Is(err, ErrInvalidFeed) || len(norm.Observations) != 0 {
		t.Fatalf("unparseable body normalized: %+v %v", norm, err)
	}

	release := make(chan struct{})
	stalled := tlsServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	slow := newSaaS(t, stalled.Listener.Addr().String(), pki, saasToken, func(c *SaaSConfig) { c.Timeout = 200 * time.Millisecond; c.MaxAttempts = 1 })
	start := time.Now()
	if _, err := slow.Pull(context.Background()); !errors.Is(err, ErrUnavailable) || time.Since(start) > 5*time.Second {
		t.Fatalf("stalled server: err=%v after %s", err, time.Since(start))
	}

	var hits atomic.Int32
	flaky := tlsServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	retry := newSaaS(t, flaky.Listener.Addr().String(), pki, saasToken, func(c *SaaSConfig) { c.MaxAttempts = 2 })
	if _, err := retry.Pull(context.Background()); !errors.Is(err, ErrUnavailable) || hits.Load() != 2 {
		t.Fatalf("5xx: err=%v hits=%d, want ErrUnavailable after exactly 2 attempts", err, hits.Load())
	}
	// Out-of-range bounds are clamped, never unbounded.
	clamped := newSaaS(t, "127.0.0.1:1", pki, saasToken, func(c *SaaSConfig) { c.MaxBytes = 1 << 40; c.Timeout = time.Hour; c.MaxAttempts = 99 })
	if clamped.maxBytes != MaxFeedBytes || clamped.client.Timeout != time.Minute || clamped.attempts != 5 {
		t.Fatalf("clamped bounds %d %s %d", clamped.maxBytes, clamped.client.Timeout, clamped.attempts)
	}
}

// saasService builds a shadow service over the in-memory store whose tenant connectors
// are the given adapters, gated by the SaaS inventory pack.
func saasService(t *testing.T, saasOn *atomic.Bool, connectors ...Connector) (*Service, *memStore, *countingWriter, *fakeRegistry) {
	t.Helper()
	store, writer, registry := newMemStore(), &countingWriter{}, newFakeRegistry()
	n := 0
	svc := NewService(nil, registry, withStore(store),
		WithPack(func(context.Context) bool { return true }),
		WithQualificationWriter(writer),
		WithConnectors(GateSaaSInventory(func(context.Context) bool { return saasOn.Load() },
			func(_ context.Context, tenant string) ([]Connector, error) {
				if tenant == unitTenant {
					return connectors, nil
				}
				return nil, nil
			})),
		WithIDs(func() (string, error) {
			n++
			return "01999999-0000-7000-8000-" + leftPad(strconv.Itoa(3000+n), 12), nil
		}),
		WithClock(func() time.Time { return time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC) }))
	return svc, store, writer, registry
}

func serve(h http.Handler, method, path, tenant, key string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, nil)
	h.ServeHTTP(rec, req.WithContext(WithActor(tenancyCtx(tenant), Actor{PrincipalID: unitActor, Role: "admin", RequestID: unitRequest,
		TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: key, Environment: "local"})))
	return rec
}

func tenancyCtx(tenant string) context.Context {
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		panic(err)
	}
	return ctx
}

// TestSaaSAdapterCannotQualify: rows created from the live SaaS feed are origin=discovered,
// 0 percent coverage and never QUALIFY-eligible, and every QUALIFY write on them fails
// with 412 FAILED_PRECONDITION before the qualification writer is reached; the credential
// never lands in a row, audit record or event.
func TestSaaSAdapterCannotQualify(t *testing.T) {
	pki := mustPKI(t, saasHost)
	stub := saasStub(t, pki, saasFeed)
	var on atomic.Bool
	on.Store(true)
	svc, store, writer, registry := saasService(t, &on, newSaaS(t, stubAddr(stub), pki, saasToken))
	h := NewHandler(svc)

	res := decodeInto[SyncResult](t, serve(h, http.MethodPost, "/v1/shadow/connectors/"+saasAdapterID+"/sync", unitTenant, "saas-sync-1"), 200)
	if res.Transport != TransportHTTPS || res.Kind != KindHTTPInventory || res.Created != 2 || res.Quarantined != 3 {
		t.Fatalf("sync %+v", res)
	}
	for _, item := range res.Items {
		assertDiscovered(t, item)
		if err := requireQualifiable(item, nil); !errors.Is(err, ErrDiscoveredCannotQualify) {
			t.Fatalf("requireQualifiable = %v", err)
		}
		a, err := registry.Get(tenancyCtx(unitTenant), item.AgentID)
		if err != nil || a.Origin != "discovered" || a.AttachmentMode != "discovered" || a.QualifyEligible || a.ControlMode != "observe" {
			t.Fatalf("registry agent %+v %v", a, err)
		}
		q := serve(h, http.MethodPost, "/v1/shadow/items/"+item.ID+"/qualify", unitTenant, "saas-qualify-"+item.ExternalID)
		wantError(t, q, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "discovered agents cannot qualify")
		// A forged eligible copy of the item is refused by the same guard.
		forged := item
		forged.QualifyEligible, forged.CoveragePercent, forged.Origin, forged.AttachmentMode = true, 100, "hosted", "hosted"
		if err := requireQualifiable(forged, &a); !errors.Is(err, ErrDiscoveredCannotQualify) {
			t.Fatalf("forged item qualify = %v", err)
		}
	}
	if writer.count() != 0 {
		t.Fatalf("qualification writer reached %d times", writer.count())
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, item := range store.items[unitTenant] {
		raw, _ := json.Marshal(item)
		noLeak(t, "stored item", string(raw))
	}
	for _, ev := range store.events {
		raw, _ := json.Marshal(ev.data)
		noLeak(t, "audit/outbox "+ev.action, string(raw))
		if strings.Contains(string(raw), saasHost) {
			t.Fatalf("event discloses the endpoint: %s", raw)
		}
	}
}

// TestSaaSAdapterCannotExecuteVendorTools: the adapter exposes exactly the connector
// protocol (Descriptor/Normalize/Pull) and no execute, invoke or webhook method; its
// source issues GET only and imports no execution surface; a sync of a feed listing
// vendor tools and tool endpoints records zero execute calls and zero non-GET requests;
// the SaaS inventory API mounts one GET route and every other method or execute-shaped
// path is an indistinguishable 404.
func TestSaaSAdapterCannotExecuteVendorTools(t *testing.T) {
	allowed := []string{"Descriptor", "Normalize", "Pull"}
	iface := reflect.TypeOf((*Connector)(nil)).Elem()
	typ := reflect.TypeOf(&SaaSInventoryAdapter{})
	if !typ.Implements(iface) {
		t.Fatal("SaaSInventoryAdapter does not implement Connector")
	}
	var names []string
	for i := 0; i < typ.NumMethod(); i++ {
		names = append(names, typ.Method(i).Name)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, allowed) {
		t.Fatalf("SaaSInventoryAdapter methods = %v, want exactly %v (no execute surface)", names, allowed)
	}
	for _, v := range []any{SaaSInventoryAdapterV1{}, SaaSConfig{}} {
		vt := reflect.TypeOf(v)
		for i := 0; i < vt.NumField(); i++ {
			if f := vt.Field(i); f.IsExported() && (f.Type.Kind() == reflect.Func || f.Type.Kind() == reflect.Chan) {
				t.Fatalf("%s.%s is callable", vt, f.Name)
			}
		}
	}
	assertNoFuncFields(t, reflect.TypeOf(SaaSInventoryAdapterV1{}), map[reflect.Type]bool{})

	// Source-level: no exported execute-shaped identifier, no non-GET method, no
	// execution import.
	forbidden := regexp.MustCompile(`(?i)(exec|invoke|run|call|webhook|trigger|dispatch|qualif|write|send|post|put|patch|delete)`)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "saas_adapter.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && ast.IsExported(fn.Name.Name) && forbidden.MatchString(fn.Name.Name) {
			t.Fatalf("saas_adapter.go exports execute-shaped %s", fn.Name.Name)
		}
	}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if path == "os/exec" || strings.HasPrefix(path, "github.com/pingalert/agent-guard/internal/exec") || strings.HasPrefix(path, "github.com/pingalert/agent-guard/cmd/") ||
			strings.Contains(path, "toolgw") || strings.Contains(path, "dataeval") || strings.Contains(path, "workflow") {
			t.Fatalf("saas_adapter.go imports execution surface %s", path)
		}
	}
	source, err := os.ReadFile("saas_adapter.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"MethodPost", "MethodPut", "MethodPatch", "MethodDelete", `"POST`, `"PUT`, `"PATCH`, `"DELETE`, "WriteQualification"} {
		if strings.Contains(string(source), needle) {
			t.Fatalf("saas_adapter.go references %s: observe-only adapters issue GET only and never qualify", needle)
		}
	}

	// Behavioral: sync a feed listing vendor tools; the vendor sees one GET and nothing else.
	pki := mustPKI(t, saasHost)
	stub := saasStub(t, pki, saasFeed)
	var on atomic.Bool
	on.Store(true)
	svc, _, writer, _ := saasService(t, &on, newSaaS(t, stubAddr(stub), pki, saasToken))
	h := NewHandler(svc)
	decodeInto[SyncResult](t, serve(h, http.MethodPost, "/v1/shadow/connectors/"+saasAdapterID+"/sync", unitTenant, "saas-exec-1"), 200)
	decodeInto[SyncResult](t, serve(h, http.MethodPost, "/v1/shadow/connectors/"+saasAdapterID+"/sync", unitTenant, "saas-exec-2"), 200)
	if st := stub.Stats(); st.ExecuteCalls != 0 || st.NonGET != 0 || st.InventoryGets != 2 || st.Requests != 2 || writer.count() != 0 {
		t.Fatalf("vendor saw %+v (qualification writes %d), want two GETs and zero execute calls", st, writer.count())
	}

	// API: one GET route; every other method or execute-shaped path is the same 404.
	api := NewSaaSInventoryHandler(svc, func(context.Context) bool { return on.Load() })
	list := decodeInto[map[string][]SaaSInventoryAdapterV1](t, serve(api, http.MethodGet, "/v1/shadow/saas-inventory/adapters", unitTenant, ""), 200)["items"]
	if len(list) != 1 || list[0] != saasSpec(saasEndpoint()) {
		t.Fatalf("adapters %+v", list)
	}
	raw, _ := json.Marshal(list)
	noLeak(t, "adapter list", string(raw))
	missing := serve(api, http.MethodGet, "/v1/shadow/saas-inventory/nothing-here", unitTenant, "")
	wantError(t, missing, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	base := "/v1/shadow/saas-inventory/adapters"
	for _, probe := range []struct{ method, path string }{
		{http.MethodPost, base}, {http.MethodPut, base}, {http.MethodPatch, base}, {http.MethodDelete, base},
		{http.MethodPost, base + "/" + saasAdapterID + "/execute"}, {http.MethodPost, base + "/" + saasAdapterID + "/invoke"},
		{http.MethodPost, base + "/" + saasAdapterID + "/tools/send_email/execute"}, {http.MethodPost, base + "/" + saasAdapterID + "/webhook"},
		{http.MethodPost, base + "/" + saasAdapterID + "/qualify"}, {http.MethodGet, base + "/" + saasAdapterID + "/tools"},
		{"EXECUTE", base},
	} {
		rec := serve(api, probe.method, probe.path, unitTenant, "saas-probe")
		if rec.Code != 404 || rec.Body.String() != missing.Body.String() {
			t.Fatalf("%s %s = %d %s, want the indistinguishable 404", probe.method, probe.path, rec.Code, rec.Body)
		}
	}
	if st := stub.Stats(); st.Requests != 2 {
		t.Fatalf("API probes reached the vendor: %+v", st)
	}
}

// TestSaaSInventoryPackGate: with agp.shadow.saas_inventory off the SaaS adapters are not
// resolved (sync is the usual 404, the connector list omits them) and every SaaS inventory
// route is an indistinguishable 404; other connectors are unaffected. Query strings and
// bodies are refused, and an unauthorized caller is denied before anything runs.
func TestSaaSInventoryPackGate(t *testing.T) {
	pki := mustPKI(t, saasHost)
	stub := saasStub(t, pki, saasFeed)
	fx := loadFeed(t, "cloud-agent-feed.json")
	var on atomic.Bool
	svc, _, _, _ := saasService(t, &on, newSaaS(t, stubAddr(stub), pki, saasToken), recorded(t, fx))
	h := NewHandler(svc)
	api := NewSaaSInventoryHandler(svc, func(context.Context) bool { return on.Load() })

	conns := decodeInto[map[string][]ShadowConnectorV1](t, serve(h, http.MethodGet, "/v1/shadow/connectors", unitTenant, ""), 200)["items"]
	if len(conns) != 1 || conns[0].ID != fx.Connector.ID {
		t.Fatalf("pack off connectors %+v", conns)
	}
	wantError(t, serve(h, http.MethodPost, "/v1/shadow/connectors/"+saasAdapterID+"/sync", unitTenant, "gate-1"), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	unknown := serve(api, http.MethodGet, "/v1/shadow/saas-inventory/unknown", unitTenant, "")
	for _, path := range []string{"/v1/shadow/saas-inventory/adapters", "/v1/shadow/saas-inventory/unknown"} {
		rec := serve(api, http.MethodGet, path, unitTenant, "")
		if rec.Code != 404 || rec.Body.String() != unknown.Body.String() {
			t.Fatalf("pack off %s = %d %s", path, rec.Code, rec.Body)
		}
	}
	decodeInto[SyncResult](t, serve(h, http.MethodPost, "/v1/shadow/connectors/"+fx.Connector.ID+"/sync", unitTenant, "gate-rec"), 200)
	if st := stub.Stats(); st.Requests != 0 {
		t.Fatalf("pack off reached the vendor: %+v", st)
	}

	on.Store(true)
	conns = decodeInto[map[string][]ShadowConnectorV1](t, serve(h, http.MethodGet, "/v1/shadow/connectors", unitTenant, ""), 200)["items"]
	if len(conns) != 2 {
		t.Fatalf("pack on connectors %+v", conns)
	}
	// Another tenant sees no adapters.
	other := decodeInto[map[string][]SaaSInventoryAdapterV1](t, serve(api, http.MethodGet, "/v1/shadow/saas-inventory/adapters", otherTenant, ""), 200)["items"]
	if len(other) != 0 {
		t.Fatalf("other tenant sees %+v", other)
	}
	wantError(t, serve(api, http.MethodGet, "/v1/shadow/saas-inventory/adapters?x=1", unitTenant, ""), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/shadow/saas-inventory/adapters", nil).WithContext(tenancyCtx(unitTenant)))
	wantError(t, rec, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated")
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/shadow/saas-inventory/adapters", nil).WithContext(actorCtx(t, unitTenant, "viewer-without-agent-manage", "")))
	wantError(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")

	// With the shadow pack itself off the SaaS API is the same 404 even if its own pack is on.
	shadowOff := NewService(nil, newFakeRegistry(), withStore(newMemStore()), WithPack(func(context.Context) bool { return false }))
	offAPI := NewSaaSInventoryHandler(shadowOff, func(context.Context) bool { return true })
	if rec := serve(offAPI, http.MethodGet, "/v1/shadow/saas-inventory/adapters", unitTenant, ""); rec.Code != 404 {
		t.Fatalf("shadow pack off = %d", rec.Code)
	}
	var nilGate ConnectorResolver = GateSaaSInventory(nil, nil)
	if got, err := nilGate(context.Background(), unitTenant); err != nil || len(got) != 0 {
		t.Fatalf("nil gate %v %v", got, err)
	}
}
