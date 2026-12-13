package googleregistry

// the Google Agent Registry connector against a fake TLS server for the real host names (certificate made at
// test time, reached through the guarded client's test dialer): the list route and its paging bounds, the bearer per
// request, authentication failures and cache invalidation, fail-closed pages, the route set, poison items, the
// recorded mode, secret-free errors and the method set.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
)

const liveProject = "123456789012" // Google returns the project number in resource names (O-1)

func agentName(id string) string {
	return "projects/" + liveProject + "/locations/" + testLocation + "/agents/" + id
}

func agent(id, display string) map[string]any {
	a := map[string]any{"name": agentName(id), "agentId": "urn:agent:" + id, "location": testLocation, "skills": []any{map[string]any{"id": "s"}},
		"card": map[string]any{"type": "A2A_AGENT_CARD"}, "createTime": "2026-11-02T09:00:00Z", "description": "dropped at pull"}
	if display != "" {
		a["displayName"] = display
	}
	return a
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func agentsPage(t *testing.T, next string, agents ...map[string]any) string {
	t.Helper()
	m := map[string]any{"agents": agents}
	if next != "" {
		m["nextPageToken"] = next
	}
	return mustJSON(t, m)
}

func descriptor(authRef string) shadow.ShadowConnectorV1 {
	return shadow.ShadowConnectorV1{ID: testConnector, Kind: shadow.KindGoogleAgentRegistry, Endpoint: Endpoint, AuthRef: authRef, ObserveOnly: true}
}

func settings() shadow.ConnectorSettings {
	return shadow.ConnectorSettings{Endpoint: Endpoint, Project: testProject, Location: testLocation}
}

func provider(t *testing.T) secrets.SecretProvider {
	t.Helper()
	return secrets.NewLocalStub(map[string][]byte{testAuthRef: keyFile(t, rsaKey(t, 2048), keyID("a"))})
}

// newTestConnector builds the connector as production does, then points its guarded client at the fake with the test
// dialer and gives it and the cache a test clock.
func newTestConnector(t *testing.T, f *fakeGoogle, p secrets.SecretProvider, cache *TokenCache, authRef string) (*Connector, *clock) {
	t.Helper()
	c, err := New(descriptor(authRef), settings(), Config{Secrets: p, Egress: allowList(t), RootCAs: f.pki.CertPool, Tokens: cache})
	if err != nil {
		t.Fatal(err)
	}
	conn := c.(*Connector)
	conn.client = testClient(t, f)
	clk := newClock()
	conn.now, conn.sleep = clk.now, clk.sleep
	cache.sleep = clk.sleep
	return conn, clk
}

func testdata(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestPullPagesAgents: the exact path and query, pageSize=100, the page token sent back encoded, the bearer and Accept
// on every request, three pages (the last {}), only fields kept, one exchange for two pulls.
func TestPullPagesAgents(t *testing.T) {
	f := newFake(t, rsaKey(t, 2048))
	f.onList(func(_ int, s listSeen) reply {
		switch s.query {
		case "pageSize=100":
			return ok(agentsPage(t, "tok/2+", agent("agentregistry-a1", "Claims triage"), agent("agentregistry-a2", "")))
		case "pageSize=100&pageToken=tok%2F2%2B":
			return ok(`{"agents":[` + mustJSON(t, agent("agentregistry-a3", "Supplier onboarding")) + `],"nextPageToken":"t3","unknownKey":1}`)
		case "pageSize=100&pageToken=t3":
			return ok(testdata(t, "empty.json"))
		}
		return status(400, `{"error":{"code":400}}`)
	})
	conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
	feed, err := conn.Pull(bounded(t))
	if err != nil {
		t.Fatalf("pull: %v (lists %+v)", err, f.listRequests())
	}
	var queries []string
	for _, s := range f.listRequests() {
		if s.host != listHost || s.path != listPath || s.auth != "Bearer at-0-0" || s.accept != "application/json" {
			t.Fatalf("list request %+v", s)
		}
		queries = append(queries, s.query)
	}
	if want := []string{"pageSize=100", "pageSize=100&pageToken=tok%2F2%2B", "pageSize=100&pageToken=t3"}; !reflect.DeepEqual(queries, want) {
		t.Fatalf("queries %v, want %v", queries, want)
	}
	if feed.Transport != shadow.TransportHTTPS || feed.TLSVersion == "" || len(feed.PeerSHA256) != 64 {
		t.Fatalf("feed %+v", feed)
	}
	for _, dropped := range []string{"dropped at pull", "agentId", "skills", "card", "createTime"} {
		if bytes.Contains(feed.Raw, []byte(dropped)) {
			t.Fatalf("the feed keeps %q: %s", dropped, feed.Raw)
		}
	}
	norm, err := conn.Normalize(feed)
	if err != nil || norm.SourceFeed != SourceFeed || len(norm.Quarantined) != 0 || len(norm.Observations) != 3 {
		t.Fatalf("normalize %+v %v", norm, err)
	}
	var names []string
	for _, o := range norm.Observations {
		if o.Kind != shadow.KindGoogleAgentRegistry || o.Region != testLocation || o.Account != liveProject {
			t.Fatalf("observation %+v", o)
		}
		names = append(names, o.Name)
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, []string{"Claims triage", "Supplier onboarding", "agentregistry-a2"}) {
		t.Fatalf("names %v", names)
	}
	if _, err := conn.Pull(bounded(t)); err != nil {
		t.Fatal(err)
	}
	if len(f.tokenRequests()) != 1 || len(f.listRequests()) != 6 {
		t.Fatalf("two pulls: %d token and %d list requests, want 1 and 6", len(f.tokenRequests()), len(f.listRequests()))
	}
}

type panicking struct{}

func (panicking) Get(context.Context, string) ([]byte, error) { panic("provider bug") }

// TestPullAuthFailures: a missing, unreadable or malformed key file is ErrAuthenticationRequired with no request; a
// refused exchange sends no list request; a list 401 or 403 drops the cached value, so the next pull exchanges anew.
func TestPullAuthFailures(t *testing.T) {
	for name, p := range map[string]secrets.SecretProvider{
		"missing":      secrets.NewLocalStub(nil),
		"bad key file": secrets.NewLocalStub(map[string][]byte{testAuthRef: []byte(`{"type":"service_account"}`)}),
		"nil stub":     (*secrets.LocalStub)(nil),
		"panics":       panicking{},
	} {
		f := newFake(t, rsaKey(t, 2048))
		conn, _ := newTestConnector(t, f, p, NewTokenCache(), testAuthRef)
		if _, err := conn.Pull(bounded(t)); !errors.Is(err, shadow.ErrAuthenticationRequired) || len(f.tokenRequests())+len(f.listRequests()) != 0 {
			t.Fatalf("%s: %v after %d token and %d list requests, want ErrAuthenticationRequired and none", name, err, len(f.tokenRequests()),
				len(f.listRequests()))
		}
	}
	f := newFake(t, rsaKey(t, 2048))
	f.onToken(func(int, tokenSeen) reply { return status(400, `{"error":"invalid_grant"}`) })
	conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
	if _, err := conn.Pull(bounded(t)); !errors.Is(err, shadow.ErrAuthenticationRequired) || len(f.tokenRequests()) != 1 || len(f.listRequests()) != 0 {
		t.Fatalf("token 400: %v after %d token and %d list requests", err, len(f.tokenRequests()), len(f.listRequests()))
	}
	for _, code := range []int{401, 403} {
		f := newFake(t, rsaKey(t, 2048))
		f.onList(func(int, listSeen) reply { return status(code, `{"error":{"code":`+strconv.Itoa(code)+`}}`) })
		conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
		for pull := 1; pull <= 2; pull++ {
			if _, err := conn.Pull(bounded(t)); !errors.Is(err, shadow.ErrAuthenticationRequired) {
				t.Fatalf("list %d, pull %d: %v", code, pull, err)
			}
			if len(f.tokenRequests()) != pull || len(f.listRequests()) != pull {
				t.Fatalf("list %d, pull %d: %d token and %d list requests, want a new exchange per pull", code, pull, len(f.tokenRequests()),
					len(f.listRequests()))
			}
		}
	}
}

// TestPullFailClosed: each malformed, looping or over-limit page fails the pull ErrInvalidFeed before any further
// request, with the list-request count each case allows.
func TestPullFailClosed(t *testing.T) {
	big := `{"agents":[],"pad":"` + strings.Repeat("x", 1<<20) + `"}`
	hundred := func(n int) string {
		var items []map[string]any
		for i := 0; i < 100; i++ {
			items = append(items, agent(fmt.Sprintf("agentregistry-%07d", n*100+i), fmt.Sprintf("agent %d", n*100+i)))
		}
		return agentsPage(t, fmt.Sprintf("items-%d", n+1), items...)
	}
	for name, tc := range map[string]struct {
		respond  func(n int, s listSeen) reply
		requests int
	}{
		"malformed":            {func(int, listSeen) reply { return ok(testdata(t, "malformed.json")) }, 1},
		"duplicate keys":       {func(int, listSeen) reply { return ok(testdata(t, "duplicate-keys.json")) }, 1},
		"wrong shape":          {func(int, listSeen) reply { return ok(testdata(t, "wrong-shape.json")) }, 1},
		"agents null":          {func(int, listSeen) reply { return ok(`{"agents":null}`) }, 1},
		"array body":           {func(int, listSeen) reply { return ok(`[]`) }, 1},
		"null body":            {func(int, listSeen) reply { return ok(`null`) }, 1},
		"numeric token":        {func(int, listSeen) reply { return ok(`{"nextPageToken":2}`) }, 1},
		"repeat token":         {func(int, listSeen) reply { return ok(testdata(t, "repeat-token.json")) }, 2},
		"bad token":            {func(int, listSeen) reply { return ok(testdata(t, "bad-token.json")) }, 1},
		"long token":           {func(int, listSeen) reply { return ok(`{"nextPageToken":"` + strings.Repeat("t", 2049) + `"}`) }, 1},
		"non-ASCII token":      {func(int, listSeen) reply { return ok(`{"nextPageToken":"té"}`) }, 1},
		"101 pages":            {func(n int, _ listSeen) reply { return ok(fmt.Sprintf(`{"nextPageToken":"page-%d"}`, n+2)) }, 100},
		"1001 items":           {func(n int, _ listSeen) reply { return ok(hundred(n)) }, 11},
		"oversize with length": {func(int, listSeen) reply { r := ok(big); r.header["Content-Length"] = strconv.Itoa(len(big)); return r }, 1},
		"oversize chunked":     {func(int, listSeen) reply { r := ok(big); r.chunked = true; return r }, 1},
		"404":                  {func(int, listSeen) reply { return status(404, `{"error":{"code":404}}`) }, 1},
		"400":                  {func(int, listSeen) reply { return status(400, `{"error":{"code":400}}`) }, 1},
		"302": {func(int, listSeen) reply {
			return reply{status: 302, header: map[string]string{"Location": "https://" + listHost + "/x"}}
		}, 1},
		"not json": {func(int, listSeen) reply {
			return reply{status: 200, header: map[string]string{"Content-Type": "text/html"}, body: "<p>"}
		}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t, rsaKey(t, 2048))
			f.onList(tc.respond)
			conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
			feed, err := conn.Pull(bounded(t))
			if !errors.Is(err, shadow.ErrInvalidFeed) || feed.Raw != nil {
				t.Fatalf("%v (feed %d bytes), want ErrInvalidFeed", err, len(feed.Raw))
			}
			if got := len(f.listRequests()); got != tc.requests {
				t.Fatalf("%d list requests, want %d", got, tc.requests)
			}
		})
	}
}

// TestNewRefusesOffAllowList (F16): the endpoint or the token host off the allow-list is ErrEgressNotAllowed at build;
// a live connector needs its token cache; an allow-listed name resolved to a blocked address is refused at dial.
func TestNewRefusesOffAllowList(t *testing.T) {
	cfg := func(hosts ...string) Config {
		return Config{Secrets: provider(t), Egress: allowList(t, hosts...), Tokens: NewTokenCache()}
	}
	for name, c := range map[string]Config{
		"endpoint host off the list": cfg(tokenHost + ":443"),
		"token host off the list":    cfg(listHost + ":443"),
		"recorded, token host off":   {Egress: allowList(t, listHost+":443"), Recorded: true},
	} {
		if conn, err := New(descriptor(testAuthRef), settings(), c); !errors.Is(err, shadow.ErrEgressNotAllowed) || conn != nil {
			t.Fatalf("%s: %v %v, want ErrEgressNotAllowed", name, conn, err)
		}
	}
	if conn, err := New(descriptor(testAuthRef), settings(), Config{Secrets: provider(t), Egress: allowList(t)}); !errors.Is(err, shadow.ErrInvalid) || conn != nil {
		t.Fatalf("live without a token cache: %v %v, want ErrInvalid", conn, err)
	}
	for name, tc := range map[string]struct {
		desc shadow.ShadowConnectorV1
		s    shadow.ConnectorSettings
		cfg  Config
	}{
		"another kind": {func() shadow.ShadowConnectorV1 {
			d := descriptor(testAuthRef)
			d.Kind = shadow.KindAWSAgentRegistry
			return d
		}(), settings(), cfg()},
		"endpoint not the settings'": {func() shadow.ShadowConnectorV1 { d := descriptor(testAuthRef); d.Endpoint += "/x"; return d }(), settings(),
			cfg()},
		"project pattern":  {descriptor(testAuthRef), shadow.ConnectorSettings{Endpoint: Endpoint, Project: "Acme", Location: testLocation}, cfg()},
		"location pattern": {descriptor(testAuthRef), shadow.ConnectorSettings{Endpoint: Endpoint, Project: testProject, Location: "US"}, cfg()},
		"with a region": {descriptor(testAuthRef), shadow.ConnectorSettings{Endpoint: Endpoint, Project: testProject, Location: testLocation,
			Region: "us-east-1"}, cfg()},
		"no secrets": {descriptor(testAuthRef), settings(), Config{Egress: allowList(t), Tokens: NewTokenCache()}},
		"no egress":  {descriptor(testAuthRef), settings(), Config{Secrets: provider(t), Tokens: NewTokenCache()}},
		"observe false": {func() shadow.ShadowConnectorV1 { d := descriptor(testAuthRef); d.ObserveOnly = false; return d }(), settings(),
			cfg()},
	} {
		if c, err := New(tc.desc, tc.s, tc.cfg); err == nil || c != nil {
			t.Fatalf("%s: built %v", name, c)
		}
	}
	// An allow-listed name resolved to loopback is refused at dial: no request reaches the server.
	f := newFake(t, rsaKey(t, 2048))
	conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
	var err error
	conn.client, err = shadow.NewGuardedClient(shadow.GuardedClientConfig{Egress: allowList(t), RootCAs: f.pki.CertPool, Routes: routes(testProject, testLocation),
		Resolve: func(string) string { return f.addr }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Pull(bounded(t)); !errors.Is(err, shadow.ErrEgressBlocked) || len(f.tokenRequests())+len(f.listRequests()) != 0 {
		t.Fatalf("loopback: %v, want ErrEgressBlocked and no request", err)
	}
}

// hostless clears req.Host as the connector's builders do, so only the route decides.
func hostless(build func() (*http.Request, error)) func() (*http.Request, error) {
	return func() (*http.Request, error) {
		req, err := build()
		if req != nil {
			req.Host = ""
		}
		return req, err
	}
}

// TestRoutesRefuseOthers: through the connector's own routes, every request outside is ErrObserveOnly and never
// sent; the list route itself is admitted.
func TestRoutesRefuseOthers(t *testing.T) {
	f := newFake(t, rsaKey(t, 2048))
	conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
	form := "grant_type=x&assertion=y"
	for name, build := range map[string]func() (*http.Request, error){
		"another project": func() (*http.Request, error) {
			return http.NewRequest(http.MethodGet, Endpoint+"/v1/projects/other-project/locations/"+testLocation+"/agents", nil)
		},
		"another location": func() (*http.Request, error) {
			return http.NewRequest(http.MethodGet, Endpoint+"/v1/projects/"+testProject+"/locations/europe-west1/agents", nil)
		},
		"agents.get": func() (*http.Request, error) {
			return http.NewRequest(http.MethodGet, Endpoint+listPath+"/agentregistry-a1", nil)
		},
		"POST to the list path": func() (*http.Request, error) {
			return http.NewRequest(http.MethodPost, Endpoint+listPath, nil)
		},
		"query key filter": func() (*http.Request, error) {
			return http.NewRequest(http.MethodGet, Endpoint+listPath+"?pageSize=100&filter=x", nil)
		},
		"token POST with Authorization": func() (*http.Request, error) {
			req, err := http.NewRequest(http.MethodPost, TokenURL, strings.NewReader(form))
			if err == nil {
				req.Header.Set("Content-Type", formMediaType)
				req.Header.Set("Authorization", "Bearer x")
			}
			return req, err
		},
		"token POST with a query": func() (*http.Request, error) {
			req, err := http.NewRequest(http.MethodPost, TokenURL+"?x=1", strings.NewReader(form))
			if err == nil {
				req.Header.Set("Content-Type", formMediaType)
			}
			return req, err
		},
		"GET to the token host": func() (*http.Request, error) {
			return http.NewRequest(http.MethodGet, TokenURL, nil)
		},
		"mcpServers": func() (*http.Request, error) {
			return http.NewRequest(http.MethodGet, Endpoint+"/v1/projects/"+testProject+"/locations/"+testLocation+"/mcpServers", nil)
		},
	} {
		if _, err := shadow.Do(bounded(t), conn.client, hostless(build), 0, nil); !errors.Is(err, shadow.ErrObserveOnly) {
			t.Fatalf("%s: %v, want ErrObserveOnly", name, err)
		}
		if n := len(f.tokenRequests()) + len(f.listRequests()); n != 0 {
			t.Fatalf("%s: %d requests reached the server", name, n)
		}
	}
	// Positive control: the list route and a token POST without Authorization reach the server.
	if _, err := shadow.Do(bounded(t), conn.client, hostless(func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, Endpoint+listPath+"?pageSize=100&pageToken=a", nil)
	}), 0, nil); err != nil || len(f.listRequests()) != 1 {
		t.Fatalf("the list route: %v", err)
	}
	if _, err := shadow.Do(bounded(t), conn.client, hostless(func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodPost, TokenURL, strings.NewReader(form))
		req.Header.Set("Content-Type", formMediaType)
		return req, err
	}), 0, nil); err != nil || len(f.tokenRequests()) != 1 {
		t.Fatalf("the token route: %v", err)
	}
}

func envelope(t *testing.T, items ...any) shadow.Feed {
	t.Helper()
	return shadow.Feed{Raw: []byte(mustJSON(t, map[string]any{"feed_version": "1", "kind": shadow.KindGoogleAgentRegistry, "source_feed": SourceFeed,
		"items": items})), Transport: shadow.TransportHTTPS}
}

// TestNormalizePoisonItems: each poison agent is quarantined with its reason and the good one is observed.
func TestNormalizePoisonItems(t *testing.T) {
	var page map[string][]any
	if err := json.Unmarshal([]byte(testdata(t, "poison-items.json")), &page); err != nil {
		t.Fatal(err)
	}
	// An agent id holding a credential-like word, with a clean display name: TextReason on the id.
	page["agents"] = append(page["agents"], map[string]any{"name": agentName("agentregistry-token01"), "displayName": "Clean agent"})
	f := newFake(t, rsaKey(t, 2048))
	f.onList(func(int, listSeen) reply { return ok(mustJSON(t, page)) })
	conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
	feed, err := conn.Pull(bounded(t))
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
	want := map[string]int{shadow.ReasonMissingField: 2, shadow.ReasonInvalidField: 4, shadow.ReasonCredentialLikeContent: 2,
		shadow.ReasonDuplicateItem: 1}
	if !reflect.DeepEqual(reasons, want) || len(norm.Observations) != 1 {
		t.Fatalf("quarantined %v observations %+v, want %v and one observation", reasons, norm.Observations, want)
	}
	if o := norm.Observations[0]; o.ExternalID != agentName("agentregistry-good01") || o.Name != "Good agent" || o.Region != testLocation ||
		o.Account != liveProject {
		t.Fatalf("observation %+v", o)
	}
	out, _ := json.Marshal(norm)
	for _, leak := range []string{"password", "europe-west1", "token01", "xxxxxxxxxx"} {
		if bytes.Contains(out, []byte(leak)) {
			t.Fatalf("normalized output keeps a poison value %q: %s", leak, out)
		}
	}
	if _, err := conn.Normalize(shadow.Feed{Raw: []byte(`{"feed_version":"1","kind":"aws_agent_registry","source_feed":"x","items":[]}`)}); !errors.Is(err, shadow.ErrInvalidFeed) {
		t.Fatalf("another kind: %v", err)
	}
}

// TestNormalizeFields: ExternalID is the name as returned; Name the trimmed displayName or the agent id;
// Region the location and Account the project segment as returned.
func TestNormalizeFields(t *testing.T) {
	c, err := New(descriptor(testAuthRef), settings(), Config{Egress: allowList(t), Recorded: true})
	if err != nil {
		t.Fatal(err)
	}
	norm, err := c.Normalize(envelope(t,
		map[string]any{"name": agentName("agentregistry-n1"), "displayName": "  Padded name  "},
		map[string]any{"name": agentName("agentregistry-n2")},
		map[string]any{"name": agentName("agentregistry-n3"), "displayName": ""},
		map[string]any{"name": agentName("Agent.n4_x"), "displayName": 5},
		map[string]any{"name": "projects/acme-demo/locations/us-central1/agents/agentregistry-n5", "displayName": "By project id"},
		map[string]any{"name": agentName("agentregistry-n6"), "displayName": "   "},
		"not an object",
	))
	if err != nil {
		t.Fatal(err)
	}
	want := []shadow.Observation{
		{Kind: shadow.KindGoogleAgentRegistry, ExternalID: agentName("agentregistry-n1"), Name: "Padded name", Region: testLocation, Account: liveProject},
		{Kind: shadow.KindGoogleAgentRegistry, ExternalID: agentName("agentregistry-n2"), Name: "agentregistry-n2", Region: testLocation, Account: liveProject},
		{Kind: shadow.KindGoogleAgentRegistry, ExternalID: agentName("agentregistry-n3"), Name: "agentregistry-n3", Region: testLocation, Account: liveProject},
		{Kind: shadow.KindGoogleAgentRegistry, ExternalID: agentName("Agent.n4_x"), Name: "Agent.n4_x", Region: testLocation, Account: liveProject},
		{Kind: shadow.KindGoogleAgentRegistry, ExternalID: "projects/acme-demo/locations/us-central1/agents/agentregistry-n5", Name: "By project id",
			Region: testLocation, Account: "acme-demo"},
	}
	if !reflect.DeepEqual(norm.Observations, want) {
		t.Fatalf("observations\n%+v\nwant\n%+v", norm.Observations, want)
	}
	if len(norm.Quarantined) != 2 || norm.Quarantined[0].Reason != shadow.ReasonInvalidField || norm.Quarantined[1].Reason != shadow.ReasonInvalidField {
		t.Fatalf("quarantined %+v, want the blank display name and the non-object", norm.Quarantined)
	}
	// A connector of location global records the global agents.
	g, err := New(descriptor(testAuthRef), shadow.ConnectorSettings{Endpoint: Endpoint, Project: testProject, Location: "global"},
		Config{Egress: allowList(t), Recorded: true})
	if err != nil {
		t.Fatal(err)
	}
	norm, err = g.Normalize(envelope(t, map[string]any{"name": "projects/" + liveProject + "/locations/global/agents/agentregistry-g1"},
		map[string]any{"name": agentName("agentregistry-g2")}))
	if err != nil || len(norm.Observations) != 1 || norm.Observations[0].Region != "global" || len(norm.Quarantined) != 1 {
		t.Fatalf("global: %+v %v", norm, err)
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

// TestRecordedNeedsNoCredential: the recorded mode reads no credential, signs nothing, sends no token request
// and no Authorization header, and its embedded pages page through the same pager and normaliser: three agents and
// one quarantine, in us-central1 of acme-demo.
func TestRecordedNeedsNoCredential(t *testing.T) {
	counting := &countingSecrets{}
	before := recordedTokenRequests.Load()
	c, err := New(descriptor(testAuthRef), settings(), Config{Secrets: counting, Egress: allowList(t), Recorded: true})
	if err != nil {
		t.Fatal(err)
	}
	feed, err := c.Pull(bounded(t))
	if err != nil || feed.Transport != shadow.TransportRecorded || feed.TLSVersion != "" || counting.calls != 0 {
		t.Fatalf("recorded pull %+v %v (secret reads %d)", feed, err, counting.calls)
	}
	norm, err := c.Normalize(feed)
	if err != nil || len(norm.Observations) != 3 || len(norm.Quarantined) != 1 || norm.Quarantined[0].Reason != shadow.ReasonCredentialLikeContent {
		t.Fatalf("recorded normalize %+v %v", norm, err)
	}
	var names []string
	for _, o := range norm.Observations {
		if o.Region != "us-central1" || o.Account != "acme-demo" || !strings.HasPrefix(o.ExternalID, "projects/acme-demo/locations/us-central1/agents/agentregistry-") {
			t.Fatalf("observation %+v", o)
		}
		names = append(names, o.Name)
	}
	if !reflect.DeepEqual(names, []string{"Claims triage assistant", "agentregistry-8b1d3e22-5a6f-4c7d-8e90-1f2a3b4c5d02", "Supplier onboarding agent"}) {
		t.Fatalf("names %v", names)
	}
	// Every recorded request is a list request matching the route, with no credential.
	conn := c.(*Connector)
	var mu sync.Mutex
	var seen []*http.Request
	conn.client, err = shadow.NewGuardedClient(shadow.GuardedClientConfig{Egress: allowList(t), Routes: routes(testProject, testLocation),
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			seen = append(seen, r)
			mu.Unlock()
			return recordedTransport{}.RoundTrip(r)
		})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Pull(bounded(t)); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 {
		t.Fatalf("%d recorded requests, want 2 list pages", len(seen))
	}
	for _, r := range seen {
		if r.URL.Host != listHost || r.Header.Get("Authorization") != "" {
			t.Fatalf("a recorded request to %s carries Authorization %q", r.URL.Host, r.Header.Get("Authorization"))
		}
	}
	if recordedTokenRequests.Load() != before {
		t.Fatal("the recorded mode sent a token request")
	}
	// The recorded transport answers the token route 404 and counts it.
	req, _ := http.NewRequest(http.MethodPost, TokenURL, strings.NewReader("x=1"))
	if resp, _ := (recordedTransport{}).RoundTrip(req); resp == nil || resp.StatusCode != http.StatusNotFound || recordedTokenRequests.Load() != before+1 {
		t.Fatal("the recorded token route is not a counted 404")
	}
	// Recorded mode needs neither a SecretProvider nor a token cache.
	if _, err := New(descriptor(testAuthRef), settings(), Config{Egress: allowList(t), Recorded: true}); err != nil {
		t.Fatalf("recorded without secrets: %v", err)
	}
}

// TestErrorsCarryNoSecret: no error of any path carries the key, key id, email, assertion, access value or a host.
func TestErrorsCarryNoSecret(t *testing.T) {
	key := rsaKey(t, 2048)
	good := keyFile(t, key, keyID("a"))
	var errs []error
	var assertions []string
	var amu sync.Mutex
	for _, rep := range []func(s tokenSeen) reply{
		func(s tokenSeen) reply {
			return status(400, `{"error":"invalid_grant","error_description":"`+s.assertion+` `+testEmail+`"}`)
		},
		func(s tokenSeen) reply { return status(401, `{"error":"`+keyID("a")+`"}`) },
		func(tokenSeen) reply {
			return ok(`{"access_token":"at secret","token_type":"Bearer","expires_in":3600}`)
		},
		func(tokenSeen) reply { return ok(`{"access_token":"at-x","token_type":"mac","expires_in":3600}`) },
	} {
		f := newFake(t, key)
		f.onToken(func(_ int, s tokenSeen) reply {
			amu.Lock()
			assertions = append(assertions, s.assertion)
			amu.Unlock()
			return rep(s)
		})
		conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
		_, err := conn.Pull(bounded(t))
		errs = append(errs, err)
	}
	for _, rep := range []reply{status(401, `{"error":"at-0-0"}`), status(403, ``), status(404, `at-0-0`), ok(`{"agents":[` + string(good)),
		ok(`{"nextPageToken":"at-0-0 x"}`), status(500, `{}`)} {
		f := newFake(t, key)
		f.onList(func(int, listSeen) reply { return rep })
		conn, _ := newTestConnector(t, f, provider(t), NewTokenCache(), testAuthRef)
		_, err := conn.Pull(bounded(t))
		errs = append(errs, err)
	}
	for _, raw := range [][]byte{
		with(t, key, func(m map[string]any) { m["client_email"] = "x@" + testEmail }),
		with(t, key, func(m map[string]any) { m["extra"] = m["private_key"] }),
		with(t, key, func(m map[string]any) { m["private_key"] = "leading " + m["private_key"].(string) }),
		[]byte(strings.TrimSuffix(string(good), "}") + `,"private_key_id":"` + keyID("a") + `"}`),
		[]byte(pkcs8PEM(t, key)),
	} {
		_, err := ParseServiceAccount(raw)
		errs = append(errs, err)
		f := newFake(t, key)
		conn, _ := newTestConnector(t, f, secrets.NewLocalStub(map[string][]byte{testAuthRef: raw}), NewTokenCache(), testAuthRef)
		_, err = conn.Pull(bounded(t))
		errs = append(errs, err)
	}
	_, err := New(descriptor(testAuthRef), settings(), Config{Secrets: provider(t), Egress: allowList(t, "other.example.com:443"), Tokens: NewTokenCache()})
	errs = append(errs, err)
	_, err = Assertion(ServiceAccount{ClientEmail: testEmail, PrivateKeyID: keyID("a")}, newClock().now())
	errs = append(errs, err)
	leaks := []string{"PRIVATE KEY", "MII", keyID("a"), testEmail, "at-0-0", "at secret", "at-x", "Bearer", listHost, tokenHost, "127.0.0.1", "eyJ"}
	amu.Lock()
	for _, a := range assertions {
		if len(a) > 40 {
			leaks = append(leaks, a[len(a)-40:])
		}
	}
	amu.Unlock()
	for i, err := range errs {
		if err == nil {
			t.Fatalf("path %d did not fail", i)
		}
		msg := err.Error()
		for _, leak := range leaks {
			if strings.Contains(msg, leak) {
				t.Fatalf("path %d: the error %q carries %q", i, msg, leak)
			}
		}
		known := false
		for _, s := range []error{shadow.ErrAuthenticationRequired, shadow.ErrInvalidFeed, shadow.ErrUnavailable, shadow.ErrInvalid, shadow.ErrObserveOnly,
			shadow.ErrEgressNotAllowed} {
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
	c, err := New(descriptor(testAuthRef), settings(), Config{Egress: allowList(t), Recorded: true})
	if err != nil || reflect.TypeOf(c) != reflect.TypeOf(&Connector{}) {
		t.Fatalf("New returns %T %v", c, err)
	}
	typ := reflect.TypeOf(Connector{})
	if typ.NumField() == 0 {
		t.Fatal("unexpected empty connector")
	}
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).IsExported() {
			t.Fatalf("exported field %s", typ.Field(i).Name)
		}
	}
}
