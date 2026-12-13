package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/svidauth"
	"github.com/pingalert/agent-guard/internal/shared/svidauth/testsvid"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

type x509svidSVID = x509svid.SVID

const (
	svcTD          = "platform.agent-guard.invalid"
	controlAPIID   = "spiffe://platform.agent-guard.invalid/ns/platform/sa/control-api"
	toolGwID       = "spiffe://platform.agent-guard.invalid/ns/platform/sa/tool-gw"
	routingOf      = "/v1/tools"
	goldViewOf     = "/v1/agents/01900000-0000-7000-8000-0000000000c1"
	routeRoutingGt = "GET /v1/tools"
)

// svcAllowlistJSON is a v2 allowlist with the worker in review-read and, for route-group tests
// only, a second caller in a second group (production allowlists only current callers).
func svcAllowlistJSON(extra bool) string {
	groups := `"review-read": ["` + svcRouteList + `", "` + svcRouteItem + `"]`
	callers := `"` + workerID + `": {"role": "injection-classifier", "groups": ["review-read"]}`
	if extra {
		groups += `, "routing-read": ["` + routeRoutingGt + `"]`
		callers += `, "` + toolGwID + `": {"role": "injection-classifier", "groups": ["routing-read"]}`
	}
	return `{"schema": "control-api-service-allowlist.v2", "trust_domain": "` + svcTD + `", "groups": {` + groups + `}, "callers": {` + callers + `}}`
}

func mustAllowlist(t *testing.T, raw string) *serviceAllowlist {
	t.Helper()
	a, err := parseServiceAllowlist([]byte(raw), "staging")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// svcFixture is a running service listener over the unit-test composition (fake entitlement
// DB: the audit write fails, so an admitted call is 503 after the route-group check).
type svcFixture struct {
	ca, other  *testsvid.CA
	comp       *composition
	d          *deps
	ents       *entDriver
	allow      *serviceAllowlist
	src        *svidauth.LazySource
	url        string
	serverCert *testsvid.Minted
}

type svcOptions struct {
	extraCaller bool
	notReady    bool               // the Workload API has not answered
	mutate      func(*composition) // replace mounted handlers before the listener composes
	db          func(*deps)        // replace the database (integration)
	now         func() time.Time   // the listener's clock
	serverID    string             // control-api's own SPIFFE ID (default controlAPIID)
	compose     func() (*composition, *deps, *entDriver)
	tlsTweak    func(*tls.Config) // mutates the listener's TLS config (mutant probes only)
	allowlist   string            // a raw v2 allowlist; "" is svcAllowlistJSON(extraCaller)
}

func newSvcFixture(t *testing.T, o svcOptions) *svcFixture {
	t.Helper()
	ca, err := testsvid.NewCA(svcTD)
	if err != nil {
		t.Fatal(err)
	}
	other, err := testsvid.NewCA("other.agent-guard.invalid")
	if err != nil {
		t.Fatal(err)
	}
	raw := o.allowlist
	if raw == "" {
		raw = svcAllowlistJSON(o.extraCaller)
	}
	allow := mustAllowlist(t, raw)
	var comp *composition
	var d *deps
	var ents *entDriver
	if o.compose != nil {
		comp, d, ents = o.compose()
	} else {
		comp, d, ents = testComposition(t, func(d *deps) { d.cfg.services = allow })
	}
	if o.mutate != nil {
		o.mutate(comp)
	}
	h, err := d.serviceHandler(comp, allow, o.now)
	if err != nil {
		t.Fatal(err)
	}
	serverID := o.serverID
	if serverID == "" {
		serverID = controlAPIID
	}
	sm, err := ca.Mint(testsvid.Leaf{ID: serverID})
	if err != nil {
		t.Fatal(err)
	}
	svid, err := sm.SVID()
	if err != nil {
		t.Fatal(err)
	}
	src := &svidauth.LazySource{}
	if !o.notReady {
		s := testsvid.NewSource(svid, ca)
		src.Set(s, s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := newServiceTLSConfig(src, allow.policy)
	if o.tlsTweak != nil {
		o.tlsTweak(serverTLS)
	}
	srv := newServiceServer(ln.Addr().String(), h, serverTLS, d.metrics.serviceHandshakes)
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return &svcFixture{ca: ca, other: other, comp: comp, d: d, ents: ents, allow: allow, src: src, url: "https://" + ln.Addr().String(), serverCert: sm}
}

// client is an mTLS client presenting leaf (nil: no client certificate) and authorizing
// control-api's SPIFFE ID.
func (f *svcFixture) client(t *testing.T, leaf *testsvid.Minted, tweak func(*tls.Config)) *http.Client {
	t.Helper()
	bundle := testsvid.NewSource(nil, f.ca, f.other)
	var cfg *tls.Config
	if leaf == nil {
		cfg = tlsconfig.TLSClientConfig(bundle, tlsconfig.AuthorizeID(spiffeid.RequireFromString(controlAPIID)))
	} else {
		cfg = tlsconfig.MTLSClientConfig(staticCert{leaf}, bundle, tlsconfig.AuthorizeID(spiffeid.RequireFromString(controlAPIID)))
	}
	cfg.MinVersion = tls.VersionTLS13
	if tweak != nil {
		tweak(cfg)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
}

// staticCert presents an arbitrary (possibly malformed or expired) leaf as the client SVID.
type staticCert struct{ m *testsvid.Minted }

func (s staticCert) GetX509SVID() (*x509svidSVID, error) {
	return &x509svidSVID{Certificates: []*x509.Certificate{s.m.Cert}, PrivateKey: s.m.Key}, nil
}

func (f *svcFixture) leaf(t *testing.T, ca *testsvid.CA, l testsvid.Leaf) *testsvid.Minted {
	t.Helper()
	m, err := ca.Mint(l)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

type svcResponse struct {
	code int
	body string
}

func (f *svcFixture) call(t *testing.T, c *http.Client, method, path string, header http.Header) (svcResponse, error) {
	t.Helper()
	req, err := http.NewRequest(method, f.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		return svcResponse{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return svcResponse{code: resp.StatusCode, body: string(raw)}, nil
}

func tenantHeader(tenants ...string) http.Header {
	h := http.Header{}
	for _, t := range tenants {
		h.Add(serviceTenantHeader, t)
	}
	return h
}

// waitRefusal waits (bounded) for the server goroutine to count a refused handshake.
func waitRefusal(t *testing.T, d *deps, reason string, want float64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for metricValue(t, d.metrics, "control_api_service_handshake_refusals_total", "reason", reason) < want {
		if time.Now().After(deadline) {
			t.Fatalf("handshake refusal %q not counted (have %v)", reason, metricValue(t, d.metrics, "control_api_service_handshake_refusals_total", "reason", reason))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func bodyWithoutRequestID(t *testing.T, body string) map[string]string {
	t.Helper()
	var m map[string]string
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("not ErrorV1: %s", body)
	}
	if !uuidV7.MatchString(m["request_id"]) {
		t.Fatalf("request_id %q", m["request_id"])
	}
	delete(m, "request_id")
	return m
}

// TestServiceListenerConfig: CONTROL_API_SERVICE_ADDR needs the Workload API socket and a v2
// allowlist; without the address no listener is configured.
func TestServiceListenerConfig(t *testing.T) {
	dir := t.TempDir()
	v2 := writeFile(t, dir, "v2.json", svcAllowlistJSON(false))
	v1 := writeFile(t, dir, "v1.json", `{"`+workerID+`":"injection-classifier"}`)
	base := func(extra map[string]string) map[string]string {
		m := map[string]string{"CONTROL_API_ENVIRONMENT": "staging"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	refused := map[string]map[string]string{
		"address without socket":    base(map[string]string{"CONTROL_API_SERVICE_ADDR": "0.0.0.0:8444", "CONTROL_API_SERVICE_ALLOWLIST_FILE": v2}),
		"address without allowlist": base(map[string]string{"CONTROL_API_SERVICE_ADDR": "0.0.0.0:8444", "CONTROL_API_SPIFFE_SOCKET": "/run/spire/agent-sockets/spire-agent.sock"}),
		"address with v1 allowlist": {"CONTROL_API_ENVIRONMENT": "ci", "CONTROL_API_SERVICE_ADDR": "0.0.0.0:8444", "CONTROL_API_SPIFFE_SOCKET": "/s",
			"CONTROL_API_SPIFFE_JWT_ISSUER": "https://issuer", "CONTROL_API_SERVICE_ALLOWLIST_FILE": v1},
		"invalid address": base(map[string]string{"CONTROL_API_SERVICE_ADDR": "0.0.0.0:99999", "CONTROL_API_SPIFFE_SOCKET": "/s", "CONTROL_API_SERVICE_ALLOWLIST_FILE": v2}),
		"address no port": base(map[string]string{"CONTROL_API_SERVICE_ADDR": "control-api", "CONTROL_API_SPIFFE_SOCKET": "/s", "CONTROL_API_SERVICE_ALLOWLIST_FILE": v2}),
	}
	for name, env := range refused {
		if _, err := loadConfig(envMap(env)); err == nil {
			t.Errorf("%s: boot accepted", name)
		}
	}
	c, err := loadConfig(envMap(base(map[string]string{"CONTROL_API_SERVICE_ADDR": "0.0.0.0:8444", "CONTROL_API_SPIFFE_SOCKET": "/s",
		"CONTROL_API_SERVICE_ALLOWLIST_FILE": v2})))
	if err != nil {
		t.Fatal(err)
	}
	if c.serviceAddr != "0.0.0.0:8444" || c.services == nil || c.services.policy.TrustDomain.String() != svcTD {
		t.Fatalf("config %+v", c)
	}
	// Outside local/ci the issuer is not needed: there is no bearer path to verify.
	if c.plaintextBearer {
		t.Fatal("staging enabled the plaintext bearer path")
	}
	c, err = loadConfig(envMap(base(map[string]string{"CONTROL_API_SPIFFE_SOCKET": "/s", "CONTROL_API_SERVICE_ALLOWLIST_FILE": v2})))
	if err != nil || c.serviceAddr != "" {
		t.Fatalf("no address: %v %q", err, c.serviceAddr)
	}
	// The boot path wires the readiness dependency and refuses the listener without SPIRE.
	b, err := newBoot(context.Background(), envMap(base(map[string]string{"CONTROL_API_SERVICE_ADDR": "127.0.0.1:18443", "CONTROL_API_SPIFFE_SOCKET": filepathJoin(dir, "absent.sock"),
		"CONTROL_API_SERVICE_ALLOWLIST_FILE": v2})))
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	found := false
	for _, dep := range b.deps.readiness {
		if dep.Name == "service_svid" && dep.Required {
			found = true
			if dep.Check(context.Background()) == nil {
				t.Fatal("service_svid ready without a Workload API")
			}
		}
	}
	if !found || b.deps.serviceSource == nil {
		t.Fatal("service_svid readiness dependency not wired")
	}
}

func filepathJoin(dir, name string) string { return dir + "/" + name }

// TestServiceListenerRequiresClientCert: the TLS configuration requires and verifies a client
// certificate, and a client without one is refused at the handshake.
func TestServiceListenerRequiresClientCert(t *testing.T) {
	f := newSvcFixture(t, svcOptions{})
	cfg := newServiceTLSConfig(f.src, f.allow.policy)
	per, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*tls.Config{"base": cfg, "per-handshake": per} {
		if c.ClientAuth != tls.RequireAndVerifyClientCert || c.MinVersion != tls.VersionTLS13 || !c.SessionTicketsDisabled {
			t.Fatalf("%s: ClientAuth %v MinVersion %x tickets disabled %v", name, c.ClientAuth, c.MinVersion, c.SessionTicketsDisabled)
		}
	}
	if per.ClientCAs == nil {
		t.Fatal("per-handshake config has no client CA pool")
	}
	f.ents.set(tenantA, "agp.core", "enabled")
	if _, err := f.call(t, f.client(t, nil, nil), http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err == nil {
		t.Fatal("request without a client certificate succeeded")
	}
	waitRefusal(t, f.d, "no_cert", 1)
}

// resumptionProbe makes two connections with one client session cache and reports whether the
// second handshake resumed the first session (the client sees a ticket only if the server sent one).
func resumptionProbe(t *testing.T, f *svcFixture) (resumed bool) {
	t.Helper()
	worker := f.leaf(t, f.ca, testsvid.Leaf{ID: workerID})
	cache := tls.NewLRUClientSessionCache(4)
	var resumes []bool
	c := f.client(t, worker, func(c *tls.Config) {
		c.ClientSessionCache = cache
		prior := c.VerifyConnection
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			resumes = append(resumes, cs.DidResume)
			if prior != nil {
				return prior(cs)
			}
			return nil
		}
	})
	f.ents.set(tenantA, "agp.core", "enabled")
	for i := 0; i < 2; i++ {
		if _, err := f.call(t, c, http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		c.CloseIdleConnections()
	}
	if len(resumes) != 2 {
		t.Fatalf("expected two handshakes, saw %d", len(resumes))
	}
	if resumes[0] {
		t.Fatal("first handshake cannot be a resumption")
	}
	return resumes[1]
}

// TestServiceListenerRefusesSessionResumption: a second connection from a client holding the first
// session never resumes it, so every connection re-verifies its certificate.
func TestServiceListenerRefusesSessionResumption(t *testing.T) {
	if resumptionProbe(t, newSvcFixture(t, svcOptions{})) {
		t.Fatal("the service listener resumed a TLS session")
	}
}

// TestSessionResumptionProbeDetectsTicketsEnabled is the mutant: with session tickets enabled the
// same probe observes a resumption, so the refusal test above is not vacuous.
func TestSessionResumptionProbeDetectsTicketsEnabled(t *testing.T) {
	f := newSvcFixture(t, svcOptions{tlsTweak: func(c *tls.Config) { c.SessionTicketsDisabled = false }})
	if !resumptionProbe(t, f) {
		t.Fatal("probe did not observe a resumption with tickets enabled; it cannot detect the regression")
	}
}

// TestServiceListenerTLS13Only: a client limited to TLS 1.2 is refused.
func TestServiceListenerTLS13Only(t *testing.T) {
	f := newSvcFixture(t, svcOptions{})
	worker := f.leaf(t, f.ca, testsvid.Leaf{ID: workerID})
	c := f.client(t, worker, func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 })
	if _, err := f.call(t, c, http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err == nil {
		t.Fatal("TLS 1.2 client was served")
	}
	waitRefusal(t, f.d, "tls_version", 1)
	// Control: the same leaf over TLS 1.3 completes the handshake.
	if _, err := f.call(t, f.client(t, worker, nil), http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err != nil {
		t.Fatalf("TLS 1.3 client refused: %v", err)
	}
}

// TestServiceListenerRefusesBearer: on the service listener the peer certificate is the only
// credential; any Authorization header is 401 even from an allowlisted SVID.
func TestServiceListenerRefusesBearer(t *testing.T) {
	f := newSvcFixture(t, svcOptions{})
	f.ents.set(tenantA, "agp.core", "enabled")
	c := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil)
	for _, auth := range []string{"Bearer eyJhbGciOiJFUzI1NiJ9.e30.sig", "Basic dTpw", ""} {
		h := tenantHeader(tenantA)
		h["Authorization"] = []string{auth}
		got, err := f.call(t, c, http.MethodGet, goldPolicyOf, h)
		if err != nil || got.code != http.StatusUnauthorized {
			t.Fatalf("Authorization %q = %+v %v", auth, got, err)
		}
	}
	// Control: without the header the call passes authentication (fake DB: audit 503).
	if got, err := f.call(t, c, http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err != nil || got.code != http.StatusServiceUnavailable {
		t.Fatalf("control = %+v %v", got, err)
	}
}

// TestServiceTenantHeader: the tenant header must be exactly one canonical UUIDv7.
func TestServiceTenantHeader(t *testing.T) {
	f := newSvcFixture(t, svcOptions{})
	f.ents.set(tenantA, "agp.core", "enabled")
	f.ents.set(tenantB, "agp.core", "enabled")
	c := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil)
	for name, h := range map[string]http.Header{
		"missing":    {},
		"duplicated": tenantHeader(tenantA, tenantB),
		"same twice": tenantHeader(tenantA, tenantA),
		"not uuid":   tenantHeader("tenant-a"),
		"uuidv4":     tenantHeader("01900000-0000-4000-8000-00000000000a"),
		"upper case": tenantHeader(strings.ToUpper(tenantA)),
		"empty":      tenantHeader(""),
	} {
		got, err := f.call(t, c, http.MethodGet, goldPolicyOf, h)
		if err != nil || got.code != http.StatusUnauthorized {
			t.Fatalf("%s = %+v %v", name, got, err)
		}
	}
	if got, err := f.call(t, c, http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err != nil || got.code != http.StatusServiceUnavailable {
		t.Fatalf("valid tenant = %+v %v", got, err)
	}
}

// TestServiceRouteGroups: a caller reaches only its own groups' routes (403 elsewhere, after
// Pack); a path the listener does not serve is the human listener's 404; a disabled pack is the
// same 404; an admitted call reaches the audit step (fake DB: 503) and is counted by group.
func TestServiceRouteGroups(t *testing.T) {
	f := newSvcFixture(t, svcOptions{extraCaller: true})
	worker := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil)
	human404 := do(f.comp.handler, sessionRequest(http.MethodGet, "/v1/no-such-route", "", ""))
	if human404.Code != http.StatusNotFound {
		t.Fatalf("human unmounted = %d", human404.Code)
	}
	want404 := errorBody(t, human404)
	t.Run("pack_off", func(t *testing.T) {
		got, err := f.call(t, worker, http.MethodGet, goldPolicyOf, tenantHeader(tenantA))
		if err != nil || got.code != http.StatusNotFound || !mapsEqual(bodyWithoutRequestID(t, got.body), want404) {
			t.Fatalf("pack off = %+v %v", got, err)
		}
	})
	f.ents.set(tenantA, "agp.core", "enabled")
	f.ents.set(tenantA, "agp.tools", "enabled")
	t.Run("outside_group", func(t *testing.T) {
		got, err := f.call(t, worker, http.MethodGet, routingOf, tenantHeader(tenantA))
		if err != nil || got.code != http.StatusForbidden {
			t.Fatalf("worker on routing-read = %+v %v", got, err)
		}
		tool := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: toolGwID}), nil)
		if got, err := f.call(t, tool, http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err != nil || got.code != http.StatusForbidden {
			t.Fatalf("tool-gw on review-read = %+v %v", got, err)
		}
		if got, err := f.call(t, tool, http.MethodGet, routingOf, tenantHeader(tenantA)); err != nil || got.code != http.StatusServiceUnavailable {
			t.Fatalf("tool-gw on its own group = %+v %v", got, err)
		}
	})
	t.Run("unknown_path", func(t *testing.T) {
		for _, tc := range []struct{ method, path string }{
			{http.MethodGet, "/v1/no-such-route"},
			{http.MethodGet, "/v1/delegations"},
			{http.MethodGet, "/v1/agent-runs"},
			{http.MethodPut, goldPolicyOf},
			{http.MethodPost, goldPolicyOf},
			{http.MethodGet, "/healthz"},
			{http.MethodGet, "/metrics"},
			{http.MethodGet, "/auth/session"},
			{http.MethodGet, "/readyz"},
		} {
			got, err := f.call(t, worker, tc.method, tc.path, tenantHeader(tenantA))
			if err != nil || got.code != http.StatusNotFound || !mapsEqual(bodyWithoutRequestID(t, got.body), want404) {
				t.Fatalf("%s %s = %+v %v", tc.method, tc.path, got, err)
			}
		}
	})
	t.Run("happy", func(t *testing.T) {
		before := serviceRequests(t, f.d, "review-read", "5xx")
		for _, p := range []string{goldPolicyOf, goldViewOf} {
			got, err := f.call(t, worker, http.MethodGet, p, tenantHeader(tenantA))
			// Past authentication, Pack and the route-group guard; the fake DB refuses the audit.
			if err != nil || got.code != http.StatusServiceUnavailable {
				t.Fatalf("%s = %+v %v", p, got, err)
			}
		}
		if serviceRequests(t, f.d, "review-read", "5xx") != before+2 {
			t.Fatal("admitted calls not counted under review-read")
		}
	})
}

// serviceRequests reads control_api_service_requests_total{group,result}.
func serviceRequests(t *testing.T, d *deps, group, result string) float64 {
	t.Helper()
	families, err := d.metrics.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "control_api_service_requests_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["group"] == group && labels["result"] == result {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestServiceAuditFailClosed: an admitted call whose audit write fails is 503 and the module
// handler is never called.
func TestServiceAuditFailClosed(t *testing.T) {
	var calls atomic.Int64
	f := newSvcFixture(t, svcOptions{mutate: func(c *composition) {
		c.mounted["modules/governance/agent.NewHandler"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		})
	}})
	f.ents.set(tenantA, "agp.core", "enabled")
	c := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil)
	got, err := f.call(t, c, http.MethodGet, goldPolicyOf, tenantHeader(tenantA))
	if err != nil || got.code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure = %+v %v", got, err)
	}
	if calls.Load() != 0 {
		t.Fatal("module called although the audit write failed")
	}
	// With no database at all the guard also refuses.
	g := serviceGuard{}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, goldPolicyOf, nil)
	r.Pattern = svcRouteList
	v := verified{TenantID: tenantA, Role: "auditor", Service: &serviceCaller{IDDigest: "d", Role: "injection-classifier", routes: map[string]string{svcRouteList: "review-read"}}}
	g.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) })).ServeHTTP(rec, r.WithContext(withVerified(r.Context(), v)))
	if rec.Code != http.StatusServiceUnavailable || calls.Load() != 0 {
		t.Fatalf("nil db = %d calls %d", rec.Code, calls.Load())
	}
}

// TestServiceListenerNotReadyWithoutSVID: before the Workload API answers, every handshake is
// refused and service_svid is not ready, while the human listener keeps serving.
func TestServiceListenerNotReadyWithoutSVID(t *testing.T) {
	src := &svidauth.LazySource{}
	f := newSvcFixture(t, svcOptions{notReady: true, compose: func() (*composition, *deps, *entDriver) {
		return testComposition(t, func(d *deps) {
			d.cfg.services = mustAllowlist(t, svcAllowlistJSON(false))
			d.serviceSource = src
			d.readiness = append(d.readiness, serviceSVIDReadiness(src))
		})
	}})
	f.ents.set(tenantA, "agp.core", "enabled")
	worker := f.leaf(t, f.ca, testsvid.Leaf{ID: workerID})
	if _, err := f.call(t, f.client(t, worker, nil), http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err == nil {
		t.Fatal("handshake completed without an SVID source")
	}
	if w := do(f.comp.handler, httptest.NewRequest(http.MethodGet, "/readyz", nil)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz without SVID = %d", w.Code)
	}
	if w := do(f.comp.handler, httptest.NewRequest(http.MethodGet, "/healthz", nil)); w.Code != http.StatusOK {
		t.Fatalf("human healthz = %d", w.Code)
	}
	if w := do(f.comp.handler, sessionRequest(http.MethodGet, "/v1/agent-runs", "", "")); w.Code == http.StatusUnauthorized || w.Code == http.StatusNotFound {
		t.Fatalf("human listener stopped serving: %d", w.Code)
	}
	// The source answers: readiness recovers.
	svid, err := f.serverCert.SVID()
	if err != nil {
		t.Fatal(err)
	}
	s := testsvid.NewSource(svid, f.ca)
	src.Set(s, s)
	if w := do(f.comp.handler, httptest.NewRequest(http.MethodGet, "/readyz", nil)); w.Code != http.StatusOK {
		t.Fatalf("readyz with SVID = %d", w.Code)
	}
	// A TLS config over a never-set source refuses every handshake.
	if _, err := newServiceTLSConfig(&svidauth.LazySource{}, f.allow.policy).GetConfigForClient(&tls.ClientHelloInfo{}); !errors.Is(err, errServiceSourceNotReady) {
		t.Fatalf("unset source: %v", err)
	}
	if _, err := newServiceTLSConfig(nil, f.allow.policy).GetConfigForClient(&tls.ClientHelloInfo{}); !errors.Is(err, errServiceSourceNotReady) {
		t.Fatalf("nil source: %v", err)
	}
}

// TestServiceHandshakeRefusalReasons: the refusal classifier maps the handshake errors to the
// bounded reason set and ignores everything else.
func TestServiceHandshakeRefusalReasons(t *testing.T) {
	for msg, want := range map[string]string{
		"http: TLS handshake error from 10.0.0.1:1: tls: client didn't provide a certificate":                                                "no_cert",
		"http: TLS handshake error from 10.0.0.1:1: tls: client offered only unsupported versions: [303 302]":                                "tls_version",
		"http: TLS handshake error from 10.0.0.1:1: tls: failed to verify certificate: x509: certificate has expired or is not yet valid: x": "expired",
		"http: TLS handshake error from 10.0.0.1:1: tls: failed to verify certificate: x509: certificate signed by unknown authority":        "trust_domain",
		"http: TLS handshake error from 10.0.0.1:1: " + svidauth.ErrNotAllowed.Error():                                                       "not_allowed",
		"http: TLS handshake error from 10.0.0.1:1: x509svid: could not get leaf SPIFFE ID: certificate contains more than one URI SAN":      "malformed",
		"http: TLS handshake error from 10.0.0.1:1: EOF":                                                                                     "",
		"http: TLS handshake error from 10.0.0.1:1: " + errServiceSourceNotReady.Error():                                                     "",
	} {
		if got := handshakeRefusal(msg); got != want {
			t.Errorf("%q -> %q, want %q", msg, got, want)
		}
	}
}
