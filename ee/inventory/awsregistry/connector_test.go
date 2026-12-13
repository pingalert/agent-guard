package awsregistry

// the AWS Agent Registry connector against a fake TLS server for the real host name (certificate made at
// test time, reached through the guarded client's test dialer): the two list routes, paging and its bounds, the
// signed request at each attempt, the status mapping, fail-closed pages, poison items, the recorded mode, secret-free
// errors and the method set.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

const (
	testHost      = "agent-registry-control.us-east-1.api.aws"
	testRegion    = "us-east-1"
	testAccount   = "111122223333"
	testTenant    = "01999999-0000-7000-8000-0000000000a1"
	testConnector = "01999999-0000-7000-8000-0000000003a1"
	reg1          = "regAAAAAAAAA01"
	reg2          = "regAAAAAAAAA02"
	reg3          = "regAAAAAAAAA03"
)

var testAuthRef = "tenants/" + testTenant + "/shadow-connectors/aws-registry"

func arn(registry, record string) string {
	return "arn:aws:agent-registry:" + testRegion + ":" + testAccount + ":registry/" + registry + "/record/" + record
}

func record(registry, id, name string) map[string]any {
	return map[string]any{"recordArn": arn(registry, id), "recordId": id, "name": name, "displayName": "Agent " + name, "recordType": "AGENT",
		"status": "APPROVED", "registryArn": "arn:aws:agent-registry:" + testRegion + ":" + testAccount + ":registry/" + registry,
		"description": "dropped at pull", "updatedAt": "2026-12-01T00:00:00Z"}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type seen struct {
	path, body, date, auth, token, target string
}

type reply struct {
	status int
	header map[string]string
	body   string
}

func ok(body string) reply {
	return reply{status: 200, header: map[string]string{"Content-Type": "application/json"}, body: body}
}

// fakeAWS is the registry over TLS for testHost. respond answers the n-th request (0-based); every request's
// signature is verified with the same key.
type fakeAWS struct {
	t       *testing.T
	pki     *shadow.StubPKI
	srv     *httptest.Server
	addr    string
	creds   Credentials
	mu      sync.Mutex
	got     []seen
	respond func(n int, path, body string) reply
	badSig  []string
}

func newFake(t *testing.T, creds Credentials, respond func(n int, path, body string) reply) *fakeAWS {
	t.Helper()
	pki, err := shadow.NewStubPKI(testHost)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAWS{t: t, pki: pki, creds: creds, respond: respond}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{pki.Certificate}, MinVersion: tls.VersionTLS12}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	f.addr = strings.TrimPrefix(f.srv.URL, "https://")
	return f
}

func (f *fakeAWS) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s := seen{path: r.URL.Path, body: string(body), date: r.Header.Get("X-Amz-Date"), auth: r.Header.Get("Authorization"),
		token: r.Header.Get("X-Amz-Security-Token"), target: r.Header.Get("X-Amz-Target")}
	// Verify the signature as the service would, with the same key.
	if at, err := time.Parse("20060102T150405Z", s.date); err == nil && r.Host == testHost {
		check, _ := http.NewRequest(r.Method, "https://"+testHost+r.URL.Path, bytes.NewReader(body))
		check.Host = ""
		check.Header.Set("Content-Type", r.Header.Get("Content-Type"))
		c := f.creds
		c.SessionToken = s.token
		if Sign(check, body, c, testRegion, SigningName, at) != nil || check.Header.Get("Authorization") != s.auth {
			f.mu.Lock()
			f.badSig = append(f.badSig, s.path)
			f.mu.Unlock()
		}
	} else {
		f.mu.Lock()
		f.badSig = append(f.badSig, s.path+" (no date or host "+r.Host+")")
		f.mu.Unlock()
	}
	f.mu.Lock()
	n := len(f.got)
	f.got = append(f.got, s)
	f.mu.Unlock()
	rep := f.respond(n, s.path, s.body)
	for k, v := range rep.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(rep.status)
	_, _ = w.Write([]byte(rep.body))
}

func (f *fakeAWS) requests() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seen(nil), f.got...)
}

func (f *fakeAWS) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, f.addr)
}

func allowList(t *testing.T, hosts ...string) *netutil.AllowList {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{testHost + ":443"}
	}
	a, err := netutil.New(netutil.Config{AllowedHosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func credentialJSON(c Credentials) []byte {
	m := map[string]string{"access_key_id": c.AccessKeyID, "secret_access_key": c.SecretAccessKey}
	if c.SessionToken != "" {
		m["session_token"] = c.SessionToken
	}
	raw, _ := json.Marshal(m)
	return raw
}

type clock struct {
	mu     sync.Mutex
	at     time.Time
	sleeps []time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sleeps = append(c.sleeps, d)
	c.at = c.at.Add(d)
	return nil
}

func descriptor() shadow.ShadowConnectorV1 {
	return shadow.ShadowConnectorV1{ID: testConnector, Kind: shadow.KindAWSAgentRegistry, Endpoint: "https://" + testHost, AuthRef: testAuthRef, ObserveOnly: true}
}

func settings() shadow.ConnectorSettings {
	return shadow.ConnectorSettings{Endpoint: "https://" + testHost, Region: testRegion}
}

// newTest builds the connector as production does, then points its guarded client at the fake with the test dialer
// and gives it a test clock.
func newTest(t *testing.T, f *fakeAWS, provider secrets.SecretProvider) (*Connector, *clock) {
	t.Helper()
	c, err := New(descriptor(), settings(), Config{Secrets: provider, Egress: allowList(t), RootCAs: f.pki.CertPool})
	if err != nil {
		t.Fatal(err)
	}
	conn := c.(*Connector)
	conn.client, err = shadow.NewGuardedClient(shadow.GuardedClientConfig{Egress: allowList(t), RootCAs: f.pki.CertPool, Timeout: 5 * time.Second,
		Routes: routes(testHost), Dial: f.dial})
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{at: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
	conn.now, conn.sleep = clk.now, clk.sleep
	return conn, clk
}

func provider(c Credentials) secrets.SecretProvider {
	return secrets.NewLocalStub(map[string][]byte{testAuthRef: credentialJSON(c)})
}

const recordsFilter = `{"filters":[{"name":"recordType","values":["AGENT"]}],"maxResults":100}`

func recordsBody(token string) string {
	if token == "" {
		return recordsFilter
	}
	return strings.TrimSuffix(recordsFilter, "}") + `,"nextToken":"` + token + `"}`
}

func registriesBody(token string) string {
	if token == "" {
		return `{"maxResults":100}`
	}
	return `{"maxResults":100,"nextToken":"` + token + `"}`
}

// TestPullPagesRegistriesAndRecords: two registry pages, then each registry's records with paging; the exact bodies
// and paths; every request signed (verified by the fake); no X-Amz-Target; the feed keeps only fields and
// normalises to one observation per AGENT record with the ARN's region and account.
func TestPullPagesRegistriesAndRecords(t *testing.T) {
	creds := sessionCredentials()
	f := newFake(t, creds, func(_ int, path, body string) reply {
		switch {
		case path == "/registries-list" && body == registriesBody(""):
			return ok(`{"registries":[{"registryId":"` + reg1 + `","name":"one"},{"registryId":"` + reg2 + `"}],"nextToken":"reg-page-2","extra":1}`)
		case path == "/registries-list" && body == registriesBody("reg-page-2"):
			return ok(`{"registries":[{"registryId":"` + reg3 + `"}]}`)
		case path == "/registries/"+reg1+"/records-list" && body == recordsBody(""):
			return ok(mustJSON(t, map[string]any{"registryRecords": []any{record(reg1, "SupportBot01", "support"), record(reg1, "SalesAgent01", "sales")},
				"nextToken": "rec/page+2="}))
		case path == "/registries/"+reg1+"/records-list" && body == recordsBody("rec/page+2="):
			return ok(mustJSON(t, map[string]any{"registryRecords": []any{record(reg1, "InvoiceBot01", "invoice")}}))
		case path == "/registries/"+reg2+"/records-list" && body == recordsBody(""):
			return ok(mustJSON(t, map[string]any{"registryRecords": []any{record(reg2, "ResearchAg01", "research")}}))
		case path == "/registries/"+reg3+"/records-list" && body == recordsBody(""):
			return ok(`{"registryRecords":[]}`)
		}
		return reply{status: 400, body: `{"message":"unexpected"}`}
	})
	conn, _ := newTest(t, f, provider(creds))
	feed, err := conn.Pull(context.Background())
	if err != nil {
		t.Fatalf("pull: %v (requests %+v)", err, f.requests())
	}
	var paths []string
	for _, s := range f.requests() {
		paths = append(paths, s.path+" "+s.body)
		if s.target != "" || s.token != creds.SessionToken || !strings.HasPrefix(s.auth, "AWS4-HMAC-SHA256 Credential="+creds.AccessKeyID+"/20261207/us-east-1/agent-registry/aws4_request, ") {
			t.Fatalf("request %+v", s)
		}
	}
	want := []string{
		"/registries-list " + registriesBody(""), "/registries-list " + registriesBody("reg-page-2"),
		"/registries/" + reg1 + "/records-list " + recordsBody(""), "/registries/" + reg1 + "/records-list " + recordsBody("rec/page+2="),
		"/registries/" + reg2 + "/records-list " + recordsBody(""), "/registries/" + reg3 + "/records-list " + recordsBody(""),
	}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("requests\n%v\nwant\n%v", paths, want)
	}
	if len(f.badSig) != 0 {
		t.Fatalf("signatures that do not verify: %v", f.badSig)
	}
	if feed.Transport != shadow.TransportHTTPS || feed.TLSVersion == "" || len(feed.PeerSHA256) != 64 {
		t.Fatalf("feed %+v", feed)
	}
	if bytes.Contains(feed.Raw, []byte("dropped at pull")) || bytes.Contains(feed.Raw, []byte("updatedAt")) {
		t.Fatalf("the feed keeps fields the pull drops: %s", feed.Raw)
	}
	norm, err := conn.Normalize(feed)
	if err != nil || norm.SourceFeed != SourceFeed || len(norm.Quarantined) != 0 || len(norm.Observations) != 4 {
		t.Fatalf("normalize %+v %v", norm, err)
	}
	var names []string
	for _, o := range norm.Observations {
		if o.Kind != shadow.KindAWSAgentRegistry || o.Region != testRegion || o.Account != testAccount || !strings.HasPrefix(o.ExternalID, "arn:aws:agent-registry:") {
			t.Fatalf("observation %+v", o)
		}
		names = append(names, o.Name)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, []string{"Agent invoice", "Agent research", "Agent sales", "Agent support"}) {
		t.Fatalf("names %v", names)
	}
}

// TestPullAuthFailures: 401 and 403 are final ErrAuthenticationRequired after one request; a missing, unreadable or
// malformed credential is ErrAuthenticationRequired with no request.
func TestPullAuthFailures(t *testing.T) {
	for _, status := range []int{401, 403} {
		f := newFake(t, exampleCredentials(), func(int, string, string) reply {
			return reply{status: status, header: map[string]string{"Content-Type": "application/json"}, body: `{"message":"denied"}`}
		})
		conn, _ := newTest(t, f, provider(exampleCredentials()))
		if _, err := conn.Pull(context.Background()); !errors.Is(err, shadow.ErrAuthenticationRequired) || len(f.requests()) != 1 {
			t.Fatalf("%d: %v after %d requests", status, err, len(f.requests()))
		}
	}
	for name, p := range map[string]secrets.SecretProvider{
		"missing":   secrets.NewLocalStub(nil),
		"malformed": secrets.NewLocalStub(map[string][]byte{testAuthRef: []byte(`{"access_key_id":"x"}`)}),
		"nil stub":  (*secrets.LocalStub)(nil),
		"panics":    panicking{},
	} {
		f := newFake(t, exampleCredentials(), func(int, string, string) reply { return ok(`{"registries":[]}`) })
		conn, _ := newTest(t, f, p)
		if _, err := conn.Pull(context.Background()); !errors.Is(err, shadow.ErrAuthenticationRequired) || len(f.requests()) != 0 {
			t.Fatalf("%s credential: %v after %d requests, want ErrAuthenticationRequired and none", name, err, len(f.requests()))
		}
	}
}

type panicking struct{}

func (panicking) Get(context.Context, string) ([]byte, error) { panic("provider bug") }

// TestPullThrottleAndRetry: a 429 with Retry-After 2 and a 500 are retried; each attempt is signed again, its
// X-Amz-Date the injected clock at that attempt (the recorded sleeps advance it), and every signature verifies.
func TestPullThrottleAndRetry(t *testing.T) {
	f := newFake(t, exampleCredentials(), func(n int, path, _ string) reply {
		switch n {
		case 0:
			return reply{status: 429, header: map[string]string{"Retry-After": "2", "Content-Type": "application/json"}, body: `{}`}
		case 1:
			return ok(`{"registries":[{"registryId":"` + reg1 + `"}]}`)
		case 2:
			return reply{status: 500, body: `{}`}
		case 3:
			return reply{status: 503, body: `{}`}
		}
		return ok(`{"registryRecords":[]}`)
	})
	conn, clk := newTest(t, f, provider(exampleCredentials()))
	start := clk.now()
	if _, err := conn.Pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(clk.sleeps, []time.Duration{2 * time.Second, 200 * time.Millisecond, 400 * time.Millisecond}) {
		t.Fatalf("sleeps %v", clk.sleeps)
	}
	at := []time.Time{start, start.Add(2 * time.Second), start.Add(2 * time.Second), start.Add(2200 * time.Millisecond), start.Add(2600 * time.Millisecond)}
	got := f.requests()
	if len(got) != len(at) {
		t.Fatalf("%d requests, want %d", len(got), len(at))
	}
	for i, s := range got {
		if s.date != at[i].UTC().Format("20060102T150405Z") {
			t.Fatalf("attempt %d X-Amz-Date %s, want %s (each attempt is signed at its own time)", i, s.date, at[i].UTC().Format("20060102T150405Z"))
		}
	}
	if len(f.badSig) != 0 {
		t.Fatalf("signatures that do not verify: %v", f.badSig)
	}
}

func page(registries ...string) string {
	var items []string
	for _, r := range registries {
		items = append(items, `{"registryId":"`+r+`"}`)
	}
	return `{"registries":[` + strings.Join(items, ",") + `]}`
}

func testdata(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestPullFailClosed: each malformed, looping or over-limit page fails the pull ErrInvalidFeed before any further
// request, with the request count each case allows.
func TestPullFailClosed(t *testing.T) {
	big := `{"registries":[],"pad":"` + strings.Repeat("x", 1<<20) + `"}`
	hundred := func(registry string, n int) string {
		var items []any
		for i := 0; i < 100; i++ {
			items = append(items, record(registry, fmt.Sprintf("Agent%07d", n*100+i), fmt.Sprintf("agent %d", n*100+i)))
		}
		return mustJSON(t, map[string]any{"registryRecords": items, "nextToken": fmt.Sprintf("records-%d", n+1)})
	}
	var fiftyOne []string
	for i := 0; i < 51; i++ {
		fiftyOne = append(fiftyOne, fmt.Sprintf("regBBBBBBBB%03d", i))
	}
	for name, tc := range map[string]struct {
		respond  func(n int, path, body string) reply
		requests int
	}{
		"malformed":         {func(int, string, string) reply { return ok(testdata(t, "malformed.json")) }, 1},
		"duplicate keys":    {func(int, string, string) reply { return ok(testdata(t, "duplicate-keys.json")) }, 1},
		"wrong shape":       {func(int, string, string) reply { return ok(testdata(t, "wrong-shape.json")) }, 1},
		"registries object": {func(int, string, string) reply { return ok(`{"registries":{}}`) }, 1},
		"no registries":     {func(int, string, string) reply { return ok(`{"nextToken":"x"}`) }, 1},
		"null registries":   {func(int, string, string) reply { return ok(`{"registries":null}`) }, 1},
		"repeat token":      {func(int, string, string) reply { return ok(testdata(t, "repeat-token.json")) }, 2},
		"bad token":         {func(int, string, string) reply { return ok(testdata(t, "bad-token.json")) }, 1},
		"empty token":       {func(int, string, string) reply { return ok(`{"registries":[],"nextToken":""}`) }, 1},
		"long token": {func(int, string, string) reply {
			return ok(`{"registries":[],"nextToken":"` + strings.Repeat("t", 2049) + `"}`)
		}, 1},
		"bad registryId":   {func(int, string, string) reply { return ok(page("../registries-list")) }, 1},
		"short registryId": {func(int, string, string) reply { return ok(page("abc")) }, 1},
		"registryId arn": {func(int, string, string) reply {
			return ok(page("arn:aws:agent-registry:us-east-1:111122223333:registry/" + reg1))
		}, 1},
		"101 pages": {func(n int, _, _ string) reply {
			return ok(fmt.Sprintf(`{"registries":[],"nextToken":"page-%d"}`, n+2))
		}, 100},
		"101 pages across lists": {func(n int, path, _ string) reply {
			if path == "/registries-list" {
				return ok(page(reg1))
			}
			return ok(fmt.Sprintf(`{"registryRecords":[],"nextToken":"page-%d"}`, n+2))
		}, 100},
		"51 registries": {func(int, string, string) reply { return ok(page(fiftyOne...)) }, 1},
		"51 over two pages": {func(n int, _, _ string) reply {
			if n == 0 {
				return ok(`{"registries":[` + strings.TrimSuffix(strings.TrimPrefix(page(fiftyOne[:30]...), `{"registries":[`), `]}`) + `],"nextToken":"p2"}`)
			}
			return ok(page(fiftyOne[30:]...))
		}, 2},
		"1001 items": {func(n int, path, _ string) reply {
			if path == "/registries-list" {
				return ok(page(reg1))
			}
			return ok(hundred(reg1, n-1))
		}, 12},
		"oversize page": {func(int, string, string) reply { return ok(big) }, 1},
		"records malformed": {func(n int, path, _ string) reply {
			if path == "/registries-list" {
				return ok(page(reg1, reg2))
			}
			return ok(testdata(t, "malformed.json"))
		}, 2},
		"records repeat token": {func(n int, path, _ string) reply {
			if path == "/registries-list" {
				return ok(page(reg1))
			}
			return ok(`{"registryRecords":[],"nextToken":"again"}`)
		}, 3},
		"records not an array": {func(n int, path, _ string) reply {
			if path == "/registries-list" {
				return ok(page(reg1))
			}
			return ok(`{"registryRecords":{"recordArn":"x"}}`)
		}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t, exampleCredentials(), tc.respond)
			conn, _ := newTest(t, f, provider(exampleCredentials()))
			feed, err := conn.Pull(context.Background())
			if !errors.Is(err, shadow.ErrInvalidFeed) || feed.Raw != nil {
				t.Fatalf("%v (feed %d bytes), want ErrInvalidFeed", err, len(feed.Raw))
			}
			if got := len(f.requests()); got != tc.requests {
				t.Fatalf("%d requests, want %d", got, tc.requests)
			}
		})
	}
}

// TestPullRefusesOffAllowList: an endpoint whose host the allow-list does not list is not built (no request ever);
// an allow-listed name resolved to a blocked address is refused at dial (ErrEgressBlocked), no request.
func TestPullRefusesOffAllowList(t *testing.T) {
	if c, err := New(descriptor(), settings(), Config{Secrets: provider(exampleCredentials()), Egress: allowList(t, "other.example.com:443")}); !errors.Is(err, shadow.ErrEgressNotAllowed) || c != nil {
		t.Fatalf("off the allow-list: %v %v", c, err)
	}
	f := newFake(t, exampleCredentials(), func(int, string, string) reply { return ok(`{"registries":[]}`) })
	conn, _ := newTest(t, f, provider(exampleCredentials()))
	var err error
	conn.client, err = shadow.NewGuardedClient(shadow.GuardedClientConfig{Egress: allowList(t), RootCAs: f.pki.CertPool, Routes: routes(testHost),
		Resolve: func(string) string { return f.addr }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Pull(context.Background()); !errors.Is(err, shadow.ErrEgressBlocked) || len(f.requests()) != 0 {
		t.Fatalf("loopback: %v after %d requests, want ErrEgressBlocked and none", err, len(f.requests()))
	}
	// New refuses what is not a valid aws_agent_registry row.
	for name, tc := range map[string]struct {
		desc shadow.ShadowConnectorV1
		s    shadow.ConnectorSettings
		cfg  Config
	}{
		"another kind": {func() shadow.ShadowConnectorV1 { d := descriptor(); d.Kind = shadow.KindHTTPInventory; return d }(), settings(),
			Config{Secrets: provider(exampleCredentials()), Egress: allowList(t)}},
		"endpoint not the settings'": {func() shadow.ShadowConnectorV1 { d := descriptor(); d.Endpoint += "/x"; return d }(), settings(),
			Config{Secrets: provider(exampleCredentials()), Egress: allowList(t)}},
		"region mismatch": {descriptor(), shadow.ConnectorSettings{Endpoint: "https://" + testHost, Region: "eu-west-1"},
			Config{Secrets: provider(exampleCredentials()), Egress: allowList(t)}},
		"no secrets": {descriptor(), settings(), Config{Egress: allowList(t)}},
		"no egress":  {descriptor(), settings(), Config{Secrets: provider(exampleCredentials())}},
		"observe false": {func() shadow.ShadowConnectorV1 { d := descriptor(); d.ObserveOnly = false; return d }(), settings(),
			Config{Secrets: provider(exampleCredentials()), Egress: allowList(t)}},
	} {
		if c, err := New(tc.desc, tc.s, tc.cfg); err == nil || c != nil {
			t.Fatalf("%s: built %v", name, c)
		}
	}
}

// TestNormalizePoisonItems: each poison record is quarantined with its reason and the good one is observed.
func TestNormalizePoisonItems(t *testing.T) {
	f := newFake(t, exampleCredentials(), func(_ int, path, _ string) reply {
		if path == "/registries-list" {
			return ok(page(reg1))
		}
		return ok(testdata(t, "poison-items.json"))
	})
	conn, _ := newTest(t, f, provider(exampleCredentials()))
	feed, err := conn.Pull(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	norm, err := conn.Normalize(feed)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]int{}
	for _, q := range norm.Quarantined {
		reasons[q.Reason]++
	}
	want := map[string]int{shadow.ReasonMissingField: 1, shadow.ReasonInvalidField: 4, shadow.ReasonCredentialLikeContent: 2,
		shadow.ReasonDuplicateItem: 1, shadow.ReasonKindMismatch: 1}
	if !reflect.DeepEqual(reasons, want) || len(norm.Observations) != 2 {
		t.Fatalf("quarantined %v observations %+v, want %v and two observations", reasons, norm.Observations, want)
	}
	for _, o := range norm.Observations {
		if o.Region != testRegion || o.Account != testAccount {
			t.Fatalf("observation %+v", o)
		}
	}
	if norm.Observations[1].Name != "fallback-name" {
		t.Fatalf("a record without displayName is named by name: %+v", norm.Observations[1])
	}
	out, _ := json.Marshal(norm)
	if bytes.Contains(out, []byte("password")) || bytes.Contains(out, []byte("eu-west-1")) {
		t.Fatalf("normalized output keeps a poison value: %s", out)
	}
	// A feed of another kind or a broken envelope is rejected whole.
	if _, err := conn.Normalize(shadow.Feed{Raw: []byte(`{"feed_version":"1","kind":"http_inventory","source_feed":"x","items":[]}`)}); !errors.Is(err, shadow.ErrInvalidFeed) {
		t.Fatalf("another kind: %v", err)
	}
}

type countingSecrets struct {
	mu    sync.Mutex
	calls int
}

func (c *countingSecrets) Get(context.Context, string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return nil, secrets.ErrNotFound
}

// TestRecordedNeedsNoCredential: the recorded mode reads no credential, signs nothing, opens no socket, and its
// embedded pages page through the same pager and normaliser: four agents and one quarantine.
func TestRecordedNeedsNoCredential(t *testing.T) {
	counting := &countingSecrets{}
	c, err := New(descriptor(), settings(), Config{Secrets: counting, Egress: allowList(t), Recorded: true})
	if err != nil {
		t.Fatal(err)
	}
	feed, err := c.Pull(context.Background())
	if err != nil || feed.Transport != shadow.TransportRecorded || feed.TLSVersion != "" || counting.calls != 0 {
		t.Fatalf("recorded pull %+v %v (secret reads %d)", feed, err, counting.calls)
	}
	norm, err := c.Normalize(feed)
	if err != nil || len(norm.Observations) != 4 || len(norm.Quarantined) != 1 || norm.Quarantined[0].Reason != shadow.ReasonCredentialLikeContent {
		t.Fatalf("recorded normalize %+v %v", norm, err)
	}
	for _, o := range norm.Observations {
		if o.Region != testRegion || o.Account != testAccount {
			t.Fatalf("observation %+v", o)
		}
	}
	// Every recorded request carries no credential or signature and matches a route.
	conn := c.(*Connector)
	var mu sync.Mutex
	var headers []http.Header
	conn.client, err = shadow.NewGuardedClient(shadow.GuardedClientConfig{Egress: allowList(t), Routes: routes(testHost),
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			headers = append(headers, r.Header.Clone())
			mu.Unlock()
			return recordedTransport{}.RoundTrip(r)
		})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(headers) != 6 {
		t.Fatalf("%d recorded requests, want 6 (two registry pages, four record pages for three registries)", len(headers))
	}
	for _, h := range headers {
		for name := range h {
			if name == "Authorization" || strings.HasPrefix(name, "X-Amz-") {
				t.Fatalf("a recorded request carries %s", name)
			}
		}
	}
	// Recorded mode needs no SecretProvider at all.
	if _, err := New(descriptor(), settings(), Config{Egress: allowList(t), Recorded: true}); err != nil {
		t.Fatalf("recorded without secrets: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestErrorsCarryNoSecret: no error of any path carries the credential, the endpoint host or a signature.
func TestErrorsCarryNoSecret(t *testing.T) {
	creds := sessionCredentials()
	var errs []error
	for _, rep := range []reply{
		{status: 401, body: creds.SecretAccessKey}, {status: 403}, {status: 500}, {status: 404, body: creds.SessionToken},
		{status: 429, header: map[string]string{"Retry-After": "60"}}, ok(`{"registries":[`), ok(`{"registries":[],"nextToken":"a b"}`),
		ok(page("bad id " + creds.AccessKeyID)),
	} {
		f := newFake(t, creds, func(int, string, string) reply { return rep })
		conn, _ := newTest(t, f, provider(creds))
		_, err := conn.Pull(context.Background())
		errs = append(errs, err)
	}
	for _, raw := range [][]byte{credentialJSON(Credentials{AccessKeyID: creds.AccessKeyID, SecretAccessKey: creds.SecretAccessKey}),
		[]byte(`{"access_key_id":"` + creds.AccessKeyID + `","secret_access_key":"` + creds.SecretAccessKey + ` "}`),
		[]byte(creds.SecretAccessKey)} {
		_, err := ParseCredentials(raw)
		errs = append(errs, err)
		f := newFake(t, creds, func(int, string, string) reply { return ok(`{"registries":[]}`) })
		conn, _ := newTest(t, f, secrets.NewLocalStub(map[string][]byte{testAuthRef: raw}))
		_, err = conn.Pull(context.Background())
		errs = append(errs, err)
	}
	_, err := New(descriptor(), settings(), Config{Secrets: provider(creds), Egress: allowList(t, "other.example.com:443")})
	errs = append(errs, err)
	req, _ := http.NewRequest(http.MethodPost, "https://"+testHost+"/registries-list?x=1", nil)
	errs = append(errs, Sign(req, nil, creds, testRegion, SigningName, time.Now()))
	for i, err := range errs {
		if err == nil {
			t.Fatalf("path %d did not fail", i)
		}
		msg := err.Error()
		for _, leak := range []string{creds.SecretAccessKey, creds.AccessKeyID, creds.SessionToken, testHost, "AWS4", "Signature", "127.0.0.1"} {
			if strings.Contains(msg, leak) {
				t.Fatalf("path %d: the error %q carries %q", i, msg, leak)
			}
		}
		known := false
		for _, s := range []error{shadow.ErrAuthenticationRequired, shadow.ErrInvalidFeed, shadow.ErrUnavailable, shadow.ErrInvalid, shadow.ErrObserveOnly} {
			known = known || errors.Is(err, s)
		}
		if !known {
			t.Fatalf("path %d: %v is no package sentinel", i, err)
		}
	}
}

// TestVendorConnectorsHaveOnlyConnectorMethods: the connector's exported method set is exactly the protocol's.
func TestVendorConnectorsHaveOnlyConnectorMethods(t *testing.T) {
	iface := reflect.TypeOf((*shadow.Connector)(nil)).Elem()
	for _, typ := range []reflect.Type{reflect.TypeOf(&Connector{}), reflect.TypeOf(Connector{})} {
		var names []string
		for i := 0; i < typ.NumMethod(); i++ {
			names = append(names, typ.Method(i).Name)
		}
		sort.Strings(names)
		if typ.Kind() == reflect.Pointer && (!typ.Implements(iface) || !reflect.DeepEqual(names, []string{"Descriptor", "Normalize", "Pull"})) {
			t.Fatalf("%s methods %v", typ, names)
		}
		if typ.Kind() != reflect.Pointer && len(names) != 0 {
			t.Fatalf("%s value methods %v", typ, names)
		}
	}
	c, err := New(descriptor(), settings(), Config{Egress: allowList(t), Recorded: true})
	if err != nil || reflect.TypeOf(c) != reflect.TypeOf(&Connector{}) {
		t.Fatalf("New returns %T %v", c, err)
	}
	if exported := reflect.TypeOf(Connector{}); exported.NumField() == 0 {
		t.Fatal("unexpected empty connector")
	} else {
		for i := 0; i < exported.NumField(); i++ {
			if exported.Field(i).IsExported() {
				t.Fatalf("exported field %s", exported.Field(i).Name)
			}
		}
	}
}
