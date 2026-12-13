package shadow

// the vendor-neutral kit (vendor.go) without a database: the refactored envelope normaliser keeps
// NormalizeFeed's behaviour, the guarded client sends only requests matching one route and only to allow-listed
// hosts through the guarded dialer, Do maps every status and transport outcome and bounds retries and bodies, strict
// decoding, the vendor kinds' settings and availability, and the sighting written after every observation of a
// vendor kind.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

const (
	kitHost       = "vendor.example.com"
	awsTestHost   = "agent-registry-control.us-east-1.api.aws"
	awsTestRegion = "us-east-1"
)

// mainNormalizeFeed is NormalizeFeed exactly as main had it before NormalizeEnvelope (the parity reference).
func mainNormalizeFeed(kind string, raw []byte) (Normalized, error) {
	reject := func(reason string) (Normalized, error) {
		return Normalized{Quarantined: []Quarantined{{Reason: reason, ItemSHA256: digest(raw)}}}, ErrInvalidFeed
	}
	if len(raw) > MaxFeedBytes || !utf8.Valid(raw) || duplicateKeys(raw) {
		return reject(ReasonInvalidFeed)
	}
	var envelope map[string]json.RawMessage
	if err := strictDecode(raw, &envelope); err != nil || envelope == nil || len(envelope) != 4 {
		return reject(ReasonInvalidFeed)
	}
	var version, feedKind, source string
	var items []json.RawMessage
	if !decodeString(envelope["feed_version"], &version) || version != FeedVersion ||
		!decodeString(envelope["kind"], &feedKind) || !decodeString(envelope["source_feed"], &source) || !sourceFeed.MatchString(source) {
		return reject(ReasonInvalidFeed)
	}
	rawItems, ok := envelope["items"]
	if !ok || !bytes.HasPrefix(bytes.TrimSpace(rawItems), []byte("[")) || json.Unmarshal(rawItems, &items) != nil {
		return reject(ReasonInvalidFeed)
	}
	if !mainKinds[kind] || feedKind != kind {
		return reject(ReasonKindMismatch)
	}
	if len(items) > MaxFeedItems {
		return reject(ReasonTooManyItems)
	}
	out := Normalized{SourceFeed: source, Observations: []Observation{}, Quarantined: []Quarantined{}}
	seen := map[string]bool{}
	for _, item := range items {
		obs, reason := normalizeItem(kind, item)
		if reason == "" && seen[obs.ExternalID] {
			reason = ReasonDuplicateItem
		}
		if reason != "" {
			out.Quarantined = append(out.Quarantined, Quarantined{Reason: reason, ItemSHA256: itemDigest(item)})
			continue
		}
		seen[obs.ExternalID] = true
		out.Observations = append(out.Observations, obs)
	}
	return out, nil
}

// mainKinds is main's kind set: the parity reference compares the kinds main knew.
var mainKinds = map[string]bool{KindCloudAgent: true, KindUnusualSA: true, KindMCPList: true, KindHTTPInventory: true}

// TestNormalizeEnvelopeKeepsNormalizeFeed: every recorded feed fixture, each envelope and item case of
// TestNormalizationUnits and a set of mutations go through NormalizeFeed (now NormalizeEnvelope with normalizeItem)
// and main's NormalizeFeed with the same Normalized and the same error.
func TestNormalizeEnvelopeKeepsNormalizeFeed(t *testing.T) {
	type input struct {
		kind string
		raw  []byte
	}
	var inputs []input
	for _, name := range feedFixtures {
		fx := loadFeed(t, name)
		inputs = append(inputs, input{fx.Connector.Kind, fx.Feed})
		for _, kind := range []string{KindCloudAgent, KindUnusualSA, KindMCPList, KindHTTPInventory, "saas_suite"} {
			inputs = append(inputs, input{kind, fx.Feed})
		}
		inputs = append(inputs, input{fx.Connector.Kind, append(append([]byte(nil), fx.Feed...), ' ', '{', '}')})
		inputs = append(inputs, input{fx.Connector.Kind, bytes.Replace(fx.Feed, []byte(`"feed_version"`), []byte(`"feed_version":"1","feed_version"`), 1)})
	}
	many := `{"feed_version":"1","kind":"http_inventory","source_feed":"estate-http","items":[` +
		strings.TrimSuffix(strings.Repeat(`{"external_id":"x","name":"y"},`, MaxFeedItems+1), ",") + `]}`
	for _, raw := range []string{
		`{"feed_version":"1","kind":"http_inventory","source_feed":"estate-http","items":[{"external_id":"svc-1","name":"billing-agent"}]}`,
		`{`, `[]`, `null`, many,
		`{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[]} {}`,
		`{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[],"execute":true}`,
		`{"feed_version":"1","kind":"http_inventory","source_feed":"a"}`,
		`{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":null}`,
		`{"feed_version":"2","kind":"http_inventory","source_feed":"a","items":[]}`,
		`{"feed_version":"1","kind":"http_inventory","source_feed":"Bad Feed","items":[]}`,
		`{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":{}}`,
		`{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[],"pad":"` + strings.Repeat("x", MaxFeedBytes) + `"}`,
		`{"feed_version":"1","kind":"http_inventory","source_feed":1,"items":[]}`,
		`{"feed_version":"1","kind":"http_inventory","source_feed":"a","items":[{"external_id":"a","name":"n"},{"external_id":"a","name":"n"},7,"x",{"external_id":"Bearer x","name":"n"},{"external_id":"b\u0007","name":"n"}]}`,
		"{\"feed_version\":\"1\",\"kind\":\"http_inventory\",\"source_feed\":\"a\",\"items\":[{\"external_id\":\"\xff\",\"name\":\"n\"}]}",
		`{"feed_version":"1","kind":"aws_agent_registry","source_feed":"a","items":[{"external_id":"a","name":"n"}]}`,
	} {
		for _, kind := range []string{KindHTTPInventory, KindCloudAgent, "saas_suite"} {
			inputs = append(inputs, input{kind, []byte(raw)})
		}
	}
	if len(inputs) < 60 {
		t.Fatalf("only %d inputs", len(inputs))
	}
	for i, in := range inputs {
		if !mainKinds[in.kind] {
			continue // main refused every other kind; the parity is over main's kinds
		}
		got, gotErr := NormalizeFeed(in.kind, in.raw)
		want, wantErr := mainNormalizeFeed(in.kind, in.raw)
		if !reflect.DeepEqual(got, want) || !errors.Is(gotErr, wantErr) || (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("input %d (%s): NormalizeFeed = %+v %v, main = %+v %v", i, in.kind, got, gotErr, want, wantErr)
		}
	}
	// The kit's entry point with the package's item step is NormalizeFeed.
	raw := []byte(`{"feed_version":"1","kind":"http_inventory","source_feed":"estate-http","items":[{"external_id":"svc-1","name":"billing-agent"}]}`)
	viaKit, err := NormalizeEnvelope(KindHTTPInventory, raw, func(item json.RawMessage) (Observation, string) { return normalizeItem(KindHTTPInventory, item) })
	if direct, derr := NormalizeFeed(KindHTTPInventory, raw); err != nil || derr != nil || !reflect.DeepEqual(viaKit, direct) {
		t.Fatalf("NormalizeEnvelope = %+v %v, NormalizeFeed = %+v %v", viaKit, err, direct, derr)
	}
}

// --- the guarded client -----------------------------------------------------------------

type kitServer struct {
	srv  *httptest.Server
	hits atomic.Int32
	addr string
}

func newKitServer(t *testing.T, pki *StubPKI, h http.HandlerFunc) *kitServer {
	t.Helper()
	k := &kitServer{}
	k.srv = tlsServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		k.hits.Add(1)
		h(w, r)
	})
	k.addr = strings.TrimPrefix(k.srv.URL, "https://")
	return k
}

func kitRoutes() []Route {
	return []Route{
		{Method: http.MethodGet, Host: kitHost, Path: regexp.MustCompile(`^/v1/items$`), QueryKeys: []string{"pageToken"}},
		{Method: http.MethodGet, Host: kitHost, Path: regexp.MustCompile(`^/redirect$`)},
		{Method: http.MethodPost, Host: kitHost, Path: regexp.MustCompile(`^/v1/list$`), ContentType: "application/json", MaxBody: 64,
			DenyHeaders: []string{"X-Target-Op"}},
	}
}

func kitClient(t *testing.T, pki *StubPKI, addr string, mutate func(*GuardedClientConfig)) *http.Client {
	t.Helper()
	cfg := GuardedClientConfig{Egress: saasEgress(t, kitHost+":443"), RootCAs: pki.CertPool, Timeout: 5 * time.Second, Routes: kitRoutes(),
		Dial: dialTo(addr, nil)}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := NewGuardedClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func kitRequest(method, url, body, contentType string) func() (*http.Request, error) {
	return func() (*http.Request, error) {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, url, r)
		if err != nil {
			return nil, err
		}
		req.Host = "" // the route requires an empty req.Host: the URL's host is the only one sent
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		return req, nil
	}
}

type sleeps struct {
	mu  sync.Mutex
	got []time.Duration
}

func (s *sleeps) sleep(_ context.Context, d time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, d)
	return nil
}

// TestGuardedClientRoutes: a request matching a route is sent; one off every route is ErrObserveOnly before any
// byte leaves (method, host, explicit port, scheme, req.Host, path, query key, content type, body bound, a denied
// header, a body on a GET); the route transport's own allow-list check refuses a host the allow-list does not list;
// a redirect is never followed; an allow-listed name resolved to loopback is refused by the dialer's DialControl; a
// recorded transport is still held to the routes.
func TestGuardedClientRoutes(t *testing.T) {
	pki := mustPKI(t, kitHost)
	k := newKitServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/v1/items", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	client := kitClient(t, pki, k.addr, nil)
	base := "https://" + kitHost
	for name, tc := range map[string]struct {
		build func() (*http.Request, error)
		ok    bool
	}{
		"GET":             {kitRequest(http.MethodGet, base+"/v1/items?pageToken=abc", "", ""), true},
		"POST":            {kitRequest(http.MethodPost, base+"/v1/list", `{"maxResults":100}`, "application/json"), true},
		"wrong method":    {kitRequest(http.MethodPut, base+"/v1/list", `{}`, "application/json"), false},
		"DELETE":          {kitRequest(http.MethodDelete, base+"/v1/items", "", ""), false},
		"wrong host":      {kitRequest(http.MethodGet, "https://other.example.com/v1/items", "", ""), false},
		"explicit port":   {kitRequest(http.MethodGet, base+":443/v1/items", "", ""), false},
		"http scheme":     {kitRequest(http.MethodGet, "http://"+kitHost+"/v1/items", "", ""), false},
		"path":            {kitRequest(http.MethodGet, base+"/v1/items/execute", "", ""), false},
		"query key":       {kitRequest(http.MethodGet, base+"/v1/items?execute=1", "", ""), false},
		"query on POST":   {kitRequest(http.MethodPost, base+"/v1/list?pageToken=1", `{}`, "application/json"), false},
		"content type":    {kitRequest(http.MethodPost, base+"/v1/list", `{}`, "text/plain"), false},
		"no content type": {kitRequest(http.MethodPost, base+"/v1/list", `{}`, ""), false},
		"oversize body":   {kitRequest(http.MethodPost, base+"/v1/list", `{"pad":"`+strings.Repeat("x", 60)+`"}`, "application/json"), false},
		"body on GET":     {kitRequest(http.MethodGet, base+"/v1/items", `{}`, "application/json"), false},
		"req.Host": {func() (*http.Request, error) {
			req, err := kitRequest(http.MethodGet, base+"/v1/items", "", "")()
			req.Host = "evil.example.com"
			return req, err
		}, false},
		"denied header": {func() (*http.Request, error) {
			req, err := kitRequest(http.MethodPost, base+"/v1/list", `{}`, "application/json")()
			req.Header.Set("X-Target-Op", "Vendor.DeleteEverything")
			return req, err
		}, false},
		"user info": {kitRequest(http.MethodGet, "https://u:p@"+kitHost+"/v1/items", "", ""), false},
	} {
		before := k.hits.Load()
		resp, err := Do(context.Background(), client, tc.build, 1<<20, (&sleeps{}).sleep)
		sent := k.hits.Load() - before
		if tc.ok {
			if err != nil || sent != 1 || string(resp.Body) != `{"ok":true}` || resp.TLSVersion == "" || len(resp.PeerSHA256) != 64 {
				t.Fatalf("%s: %+v %v sent %d, want one request and the body", name, resp, err, sent)
			}
			continue
		}
		if !errors.Is(err, ErrObserveOnly) || sent != 0 {
			t.Fatalf("%s: err %v sent %d, want ErrObserveOnly and no request", name, err, sent)
		}
	}

	// The route transport's own allow-list check: the host matches the route but is not on the allow-list.
	off := kitClient(t, pki, k.addr, func(c *GuardedClientConfig) { c.Egress = saasEgress(t, "other.example.com:443") })
	before := k.hits.Load()
	if _, err := Do(context.Background(), off, kitRequest(http.MethodGet, base+"/v1/items", "", ""), 1<<20, (&sleeps{}).sleep); !errors.Is(err, ErrEgressNotAllowed) ||
		k.hits.Load() != before {
		t.Fatalf("off the allow-list: %v sent %d, want ErrEgressNotAllowed and no request", err, k.hits.Load()-before)
	}

	// A 302 is answered, never followed.
	before = k.hits.Load()
	if _, err := Do(context.Background(), client, kitRequest(http.MethodGet, base+"/redirect", "", ""), 1<<20, (&sleeps{}).sleep); !errors.Is(err, ErrInvalidFeed) ||
		k.hits.Load()-before != 1 {
		t.Fatalf("302: %v sent %d, want ErrInvalidFeed after one request", err, k.hits.Load()-before)
	}

	// An allow-listed name that resolves to loopback: the guarded dialer's DialControl refuses it.
	var resolved atomic.Int32
	rebound := kitClient(t, pki, k.addr, func(c *GuardedClientConfig) {
		c.Dial = nil
		c.Resolve = func(string) string { resolved.Add(1); return k.addr }
	})
	before = k.hits.Load()
	if _, err := Do(context.Background(), rebound, kitRequest(http.MethodGet, base+"/v1/items", "", ""), 1<<20, (&sleeps{}).sleep); !errors.Is(err, ErrEgressBlocked) ||
		k.hits.Load() != before || resolved.Load() == 0 {
		t.Fatalf("loopback: %v sent %d resolved %d, want ErrEgressBlocked and no request", err, k.hits.Load()-before, resolved.Load())
	}

	// A recorded transport: the routes still apply, the response needs no TLS state.
	var replays atomic.Int32
	rec := kitClient(t, pki, k.addr, func(c *GuardedClientConfig) {
		c.Dial = nil
		c.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			replays.Add(1)
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`[]`))}, nil
		})
	})
	if resp, err := Do(context.Background(), rec, kitRequest(http.MethodGet, base+"/v1/items", "", ""), 1<<20, (&sleeps{}).sleep); err != nil ||
		string(resp.Body) != `[]` || resp.TLSVersion != "" || replays.Load() != 1 {
		t.Fatalf("recorded: %+v %v replays %d", resp, err, replays.Load())
	}
	if _, err := Do(context.Background(), rec, kitRequest(http.MethodPost, base+"/v1/other", `{}`, "application/json"), 1<<20, (&sleeps{}).sleep); !errors.Is(err, ErrObserveOnly) ||
		replays.Load() != 1 {
		t.Fatalf("recorded off-route: %v replays %d, want ErrObserveOnly", err, replays.Load())
	}

	// A configuration without an allow-list or routes is refused.
	for name, cfg := range map[string]GuardedClientConfig{
		"no egress":          {Routes: kitRoutes()},
		"no routes":          {Egress: saasEgress(t, kitHost+":443")},
		"route without path": {Egress: saasEgress(t, kitHost+":443"), Routes: []Route{{Method: http.MethodGet, Host: kitHost}}},
		"route method PUT": {Egress: saasEgress(t, kitHost+":443"), Routes: []Route{{Method: http.MethodPut, Host: kitHost,
			Path: regexp.MustCompile(`^/$`)}}},
	} {
		if _, err := NewGuardedClient(cfg); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type scripted struct {
	status  int
	header  map[string]string
	body    string
	chunked bool
}

// TestDoStatusMapping: each row of the spec's failure table, with the request count and the recorded sleeps.
func TestDoStatusMapping(t *testing.T) {
	pki := mustPKI(t, kitHost)
	big := strings.Repeat("x", 1<<20+1)
	json200 := scripted{status: 200, header: map[string]string{"Content-Type": "application/json"}, body: `{"ok":true}`}
	for name, tc := range map[string]struct {
		script   []scripted
		want     error
		requests int32
		sleeps   []time.Duration
		otherCA  bool
	}{
		"200":             {[]scripted{json200}, nil, 1, nil, false},
		"401":             {[]scripted{{status: 401}}, ErrAuthenticationRequired, 1, nil, false},
		"403":             {[]scripted{{status: 403}}, ErrAuthenticationRequired, 1, nil, false},
		"400":             {[]scripted{{status: 400}}, ErrInvalidFeed, 1, nil, false},
		"404":             {[]scripted{{status: 404}}, ErrInvalidFeed, 1, nil, false},
		"409":             {[]scripted{{status: 409}}, ErrInvalidFeed, 1, nil, false},
		"500x3":           {[]scripted{{status: 500}, {status: 502}, {status: 503}}, ErrUnavailable, 3, []time.Duration{200 * time.Millisecond, 400 * time.Millisecond}, false},
		"500-500-200":     {[]scripted{{status: 500}, {status: 500}, json200}, nil, 3, []time.Duration{200 * time.Millisecond, 400 * time.Millisecond}, false},
		"429 after 2s":    {[]scripted{{status: 429, header: map[string]string{"Retry-After": "2"}}, json200}, nil, 2, []time.Duration{2 * time.Second}, false},
		"429 after 120s":  {[]scripted{{status: 429, header: map[string]string{"Retry-After": "120"}}, json200}, ErrUnavailable, 1, nil, false},
		"429 no header":   {[]scripted{{status: 429}, json200}, ErrUnavailable, 1, nil, false},
		"429 bad header":  {[]scripted{{status: 429, header: map[string]string{"Retry-After": "soon"}}, json200}, ErrUnavailable, 1, nil, false},
		"429 three times": {[]scripted{{status: 429, header: map[string]string{"Retry-After": "0"}}, {status: 429, header: map[string]string{"Retry-After": "0"}}, {status: 429, header: map[string]string{"Retry-After": "0"}}}, ErrUnavailable, 3, []time.Duration{0, 0}, false},
		"302":             {[]scripted{{status: 302, header: map[string]string{"Location": "https://" + kitHost + "/v1/items"}}}, ErrInvalidFeed, 1, nil, false},
		"non-JSON type":   {[]scripted{{status: 200, header: map[string]string{"Content-Type": "text/html"}, body: `{}`}}, ErrInvalidFeed, 1, nil, false},
		"no type":         {[]scripted{{status: 200, body: `{}`}}, ErrInvalidFeed, 1, nil, false},
		"oversize with Content-Length": {[]scripted{{status: 200, header: map[string]string{"Content-Type": "application/json",
			"Content-Length": strconv.Itoa(len(big))}, body: big}}, ErrInvalidFeed, 1, nil, false},
		"oversize chunked": {[]scripted{{status: 200, header: map[string]string{"Content-Type": "application/json"}, body: big, chunked: true}}, ErrInvalidFeed, 1, nil, false},
		"unknown CA":       {[]scripted{json200}, ErrAuthenticationRequired, 0, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			var n atomic.Int32
			k := newKitServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
				i := int(n.Add(1)) - 1
				if i >= len(tc.script) {
					i = len(tc.script) - 1
				}
				s := tc.script[i]
				for key, v := range s.header {
					w.Header().Set(key, v)
				}
				w.WriteHeader(s.status)
				if s.chunked {
					half := len(s.body) / 2
					_, _ = w.Write([]byte(s.body[:half]))
					w.(http.Flusher).Flush()
					_, _ = w.Write([]byte(s.body[half:]))
					return
				}
				_, _ = w.Write([]byte(s.body))
			})
			roots := pki
			if tc.otherCA {
				roots = mustPKI(t, kitHost)
			}
			client := kitClient(t, roots, k.addr, nil)
			rec := &sleeps{}
			resp, err := Do(context.Background(), client, kitRequest(http.MethodGet, "https://"+kitHost+"/v1/items", "", ""), 1<<20, rec.sleep)
			if tc.want == nil && (err != nil || string(resp.Body) != `{"ok":true}`) {
				t.Fatalf("%+v %v, want the body", resp, err)
			}
			if tc.want != nil && (!errors.Is(err, tc.want) || resp.Body != nil) {
				t.Fatalf("err %v body %d bytes, want %v and no body", err, len(resp.Body), tc.want)
			}
			if got := k.hits.Load(); got != tc.requests {
				t.Fatalf("requests %d, want %d", got, tc.requests)
			}
			if !reflect.DeepEqual(rec.got, tc.sleeps) {
				t.Fatalf("sleeps %v, want %v", rec.got, tc.sleeps)
			}
			if err != nil && (strings.Contains(err.Error(), kitHost) || strings.Contains(err.Error(), "127.0.0.1")) {
				t.Fatalf("error carries a host: %v", err)
			}
		})
	}
	// The build step is called for every attempt (a signer re-signs), and its error ends Do.
	var n atomic.Int32
	k := newKitServer(t, pki, func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) < 3 {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	builds := 0
	client := kitClient(t, pki, k.addr, nil)
	if _, err := Do(context.Background(), client, func() (*http.Request, error) {
		builds++
		return kitRequest(http.MethodGet, "https://"+kitHost+"/v1/items", "", "")()
	}, 1<<20, (&sleeps{}).sleep); err != nil || builds != 3 {
		t.Fatalf("builds %d err %v, want 3 builds and success", builds, err)
	}
	if _, err := Do(context.Background(), client, func() (*http.Request, error) { return nil, ErrAuthenticationRequired }, 1<<20,
		(&sleeps{}).sleep); !errors.Is(err, ErrAuthenticationRequired) {
		t.Fatalf("build error: %v", err)
	}
}

// TestRetryAfter: integer seconds and an HTTP date, honoured only from 0 to 5 s.
func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for value, want := range map[string]struct {
		d  time.Duration
		ok bool
	}{
		"0":   {0, true},
		"5":   {5 * time.Second, true},
		"6":   {0, false},
		"-1":  {0, false},
		"abc": {0, false},
		"":    {0, false},
		"1.5": {0, false},
		now.Add(3 * time.Second).Format(http.TimeFormat):  {3 * time.Second, true},
		now.Add(10 * time.Second).Format(http.TimeFormat): {0, false},
	} {
		d, ok := RetryAfter(value, now)
		if ok != want.ok || (ok && d != want.d) {
			t.Fatalf("RetryAfter(%q) = %v %t, want %v %t", value, d, ok, want.d, want.ok)
		}
	}
}

// TestDecodeStrict: one valid JSON value decodes; a duplicate key, a trailing value or invalid UTF-8 is ErrInvalidFeed.
func TestDecodeStrict(t *testing.T) {
	var v map[string]any
	if err := DecodeStrict([]byte(`{"a":1,"b":{"c":[1,2]}}`), &v); err != nil || len(v) != 2 {
		t.Fatalf("valid: %v %v", v, err)
	}
	for name, raw := range map[string]string{
		"duplicate key":  `{"a":1,"a":2}`,
		"nested dup":     `{"a":{"b":1,"b":2}}`,
		"trailing value": `{"a":1} {}`,
		"invalid UTF-8":  "{\"a\":\"\xff\"}",
		"malformed":      `{"a":`,
		"empty":          ``,
	} {
		var into map[string]any
		if err := DecodeStrict([]byte(raw), &into); !errors.Is(err, ErrInvalidFeed) {
			t.Fatalf("%s: %v, want ErrInvalidFeed", name, err)
		}
	}
}

// TestTextReason: TextReason is fieldCheck.text's rule.
func TestTextReason(t *testing.T) {
	for value, want := range map[string]string{
		"billing-agent":          "",
		" padded ":               "",
		"":                       ReasonInvalidField,
		"   ":                    ReasonInvalidField,
		"a\u0007b":               ReasonInvalidField,
		strings.Repeat("n", 257): ReasonInvalidField,
		"password=x":             ReasonCredentialLikeContent,
		"AKIA-like":              ReasonCredentialLikeContent,
	} {
		if got := TextReason(value); got != want {
			t.Fatalf("TextReason(%q) = %q, want %q", value, got, want)
		}
		raw, _ := json.Marshal(value)
		f := &fieldCheck{fields: map[string]json.RawMessage{"v": raw}}
		f.text("v", true)
		if f.reason != want {
			t.Fatalf("fieldCheck.text(%q) = %q, TextReason %q", value, f.reason, want)
		}
	}
}

// --- vendor kinds: settings, availability, build ------------------------------------------

func awsSettings() ConnectorSettings {
	return ConnectorSettings{Endpoint: "https://" + awsTestHost, Region: awsTestRegion}
}

func googleSettings() ConnectorSettings {
	return ConnectorSettings{Endpoint: "https://agentregistry.googleapis.com", Project: "acme-agents-01", Location: "us-central1"}
}

func vendorEgress(t *testing.T) *netutil.AllowList {
	return saasEgress(t, awsTestHost+":443", "agentregistry.googleapis.com:443", saasHost+":443")
}

func vendorInput(kind string, s ConnectorSettings) ConnectorInput {
	name, auth := "Vendor registry", registryAuthName
	return ConnectorInput{Kind: &kind, Name: &name, Config: &s, AuthRef: &auth}
}

// TestVendorSettings: settings per kind (exact keys, patterns, the derived endpoint, the allow-list) and
// availability: a vendor kind not listed is refused at create and not built, and a listed kind is built only by its
// own builder.
func TestVendorSettings(t *testing.T) {
	egress := vendorEgress(t)
	if !ValidVendorSettings(egress, KindAWSAgentRegistry, awsSettings()) || !ValidVendorSettings(egress, KindGoogleAgentRegistry, googleSettings()) ||
		!ValidVendorSettings(egress, KindHTTPInventory, ConnectorSettings{Endpoint: saasEndpoint()}) {
		t.Fatal("valid settings refused")
	}
	with := func(s ConnectorSettings, f func(*ConnectorSettings)) ConnectorSettings { f(&s); return s }
	for name, tc := range map[string]struct {
		kind string
		s    ConnectorSettings
	}{
		"aws endpoint mismatch":      {KindAWSAgentRegistry, with(awsSettings(), func(s *ConnectorSettings) { s.Endpoint = "https://agent-registry-control.eu-west-1.api.aws" })},
		"aws endpoint with path":     {KindAWSAgentRegistry, with(awsSettings(), func(s *ConnectorSettings) { s.Endpoint += "/registries-list" })},
		"aws endpoint other host":    {KindAWSAgentRegistry, with(awsSettings(), func(s *ConnectorSettings) { s.Endpoint = "https://" + saasHost })},
		"aws region pattern":         {KindAWSAgentRegistry, ConnectorSettings{Endpoint: "https://agent-registry-control.US-east-1.api.aws", Region: "US-east-1"}},
		"aws region no number":       {KindAWSAgentRegistry, ConnectorSettings{Endpoint: "https://agent-registry-control.us-east.api.aws", Region: "us-east"}},
		"aws region empty":           {KindAWSAgentRegistry, ConnectorSettings{Endpoint: "https://agent-registry-control..api.aws"}},
		"aws with a project":         {KindAWSAgentRegistry, with(awsSettings(), func(s *ConnectorSettings) { s.Project = "acme-agents-01" })},
		"aws with a location":        {KindAWSAgentRegistry, with(awsSettings(), func(s *ConnectorSettings) { s.Location = "us-central1" })},
		"google endpoint mismatch":   {KindGoogleAgentRegistry, with(googleSettings(), func(s *ConnectorSettings) { s.Endpoint = "https://agentregistry.example.com" })},
		"google project pattern":     {KindGoogleAgentRegistry, with(googleSettings(), func(s *ConnectorSettings) { s.Project = "Acme" })},
		"google project short":       {KindGoogleAgentRegistry, with(googleSettings(), func(s *ConnectorSettings) { s.Project = "acme" })},
		"google location pattern":    {KindGoogleAgentRegistry, with(googleSettings(), func(s *ConnectorSettings) { s.Location = "US" })},
		"google with a region":       {KindGoogleAgentRegistry, with(googleSettings(), func(s *ConnectorSettings) { s.Region = awsTestRegion })},
		"http_inventory with region": {KindHTTPInventory, ConnectorSettings{Endpoint: saasEndpoint(), Region: awsTestRegion}},
		"http_inventory w/ project":  {KindHTTPInventory, ConnectorSettings{Endpoint: saasEndpoint(), Project: "acme-agents-01"}},
		"unknown kind":               {"vendor_registry", awsSettings()},
		"aws off the allow-list":     {KindAWSAgentRegistry, ConnectorSettings{Endpoint: "https://agent-registry-control.eu-west-1.api.aws", Region: "eu-west-1"}},
	} {
		if ValidVendorSettings(egress, tc.kind, tc.s) {
			t.Fatalf("%s: settings accepted", name)
		}
	}
	if ValidVendorSettings(nil, KindAWSAgentRegistry, awsSettings()) {
		t.Fatal("no allow-list: settings accepted")
	}

	// Create: available kinds only; the allow-list refusal is ErrEgressNotAllowed; validateConnector (no kinds)
	// refuses every vendor kind.
	awsOnly := func(kind string) bool { return kind == KindAWSAgentRegistry }
	c, err := validateConnectorKinds(unitTenant, egress, awsOnly, vendorInput(KindAWSAgentRegistry, awsSettings()))
	if err != nil || c.Kind != KindAWSAgentRegistry || c.Config != awsSettings() || c.AuthRef != "tenants/"+unitTenant+"/shadow-connectors/"+registryAuthName {
		t.Fatalf("aws create = %+v %v", c, err)
	}
	for name, tc := range map[string]struct {
		available func(string) bool
		in        ConnectorInput
		want      error
	}{
		"aws not listed":         {func(string) bool { return false }, vendorInput(KindAWSAgentRegistry, awsSettings()), ErrInvalid},
		"no availability":        {nil, vendorInput(KindAWSAgentRegistry, awsSettings()), ErrInvalid},
		"google not listed":      {awsOnly, vendorInput(KindGoogleAgentRegistry, googleSettings()), ErrInvalid},
		"aws endpoint mismatch":  {awsOnly, vendorInput(KindAWSAgentRegistry, ConnectorSettings{Endpoint: "https://" + saasHost, Region: awsTestRegion}), ErrInvalid},
		"aws with a project":     {awsOnly, vendorInput(KindAWSAgentRegistry, with(awsSettings(), func(s *ConnectorSettings) { s.Project = "acme-agents-01" })), ErrInvalid},
		"aws off the allow-list": {awsOnly, vendorInput(KindAWSAgentRegistry, ConnectorSettings{Endpoint: "https://agent-registry-control.eu-west-1.api.aws", Region: "eu-west-1"}), ErrEgressNotAllowed},
		"http_inventory region":  {awsOnly, vendorInput(KindHTTPInventory, ConnectorSettings{Endpoint: saasEndpoint(), Region: awsTestRegion}), ErrInvalid},
		"cloud_agent listed":     {func(string) bool { return true }, vendorInput(KindCloudAgent, awsSettings()), ErrInvalid},
	} {
		if _, err := validateConnectorKinds(unitTenant, egress, tc.available, tc.in); !errors.Is(err, tc.want) || (tc.want == ErrInvalid && errors.Is(err, ErrEgressNotAllowed)) {
			t.Fatalf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if _, err := validateConnector(unitTenant, egress, vendorInput(KindAWSAgentRegistry, awsSettings())); !errors.Is(err, ErrInvalid) {
		t.Fatalf("validateConnector of a vendor kind: %v", err)
	}
	if c, err := validateConnector(unitTenant, egress, registryInput(saasEndpoint(), "n", registryAuthName)); err != nil || c.Kind != KindHTTPInventory {
		t.Fatalf("validateConnector http_inventory: %+v %v", c, err)
	}
	// An extra settings key never reaches validation: the create body decoder refuses unknown fields.
	var in ConnectorInput
	req := httptest.NewRequest(http.MethodPost, registryBase, strings.NewReader(`{"kind":"aws_agent_registry","name":"n","config":{"endpoint":"https://`+
		awsTestHost+`","region":"us-east-1","account":"111122223333"},"auth_ref":"x"}`))
	if err := decodeRegistryBody(req, &in); !errors.Is(err, ErrInvalid) {
		t.Fatalf("extra settings key: %v", err)
	}
	// The service's create checks against the kinds it was given (WithRegistryKinds).
	svc := NewService(nil, newFakeRegistry(), WithRegistryKinds([]KindBuilder{{Kind: KindAWSAgentRegistry, Build: func(ConnectorConfig, RegistryRuntime) (Connector, error) { return nil, ErrInvalid }}}))
	if !svc.kindAvailable(KindAWSAgentRegistry) || svc.kindAvailable(KindGoogleAgentRegistry) || svc.kindAvailable(KindHTTPInventory) {
		t.Fatal("service kind availability")
	}

	// Build: a vendor row is built only by the builder listed for its kind, after its settings are checked again.
	ref, _ := AuthRef(unitTenant, registryAuthName)
	var built []string
	fake := func(kind string) KindBuilder {
		return KindBuilder{Kind: kind, Build: func(c ConnectorConfig, rt RegistryRuntime) (Connector, error) {
			built = append(built, kind)
			return &fakeVendor{desc: ShadowConnectorV1{ID: c.ID, Kind: c.Kind, Endpoint: c.Config.Endpoint, AuthRef: c.AuthRef, ObserveOnly: true}}, nil
		}}
	}
	rt := RegistryRuntime{Egress: egress, Secrets: secrets.NewLocalStub(nil), Kinds: []KindBuilder{fake(KindAWSAgentRegistry)}}
	awsRow := ConnectorConfig{ID: saasAdapterID, Kind: KindAWSAgentRegistry, Name: "n", Enabled: true, Config: awsSettings(), AuthRef: ref}
	if got, err := awsRow.Build(unitTenant, rt); err != nil || got.Descriptor().Kind != KindAWSAgentRegistry || !reflect.DeepEqual(built, []string{KindAWSAgentRegistry}) {
		t.Fatalf("aws build = %v %v (built %v)", got, err, built)
	}
	googleRow := awsRow
	googleRow.Kind, googleRow.Config = KindGoogleAgentRegistry, googleSettings()
	for name, tc := range map[string]struct {
		row ConnectorConfig
		rt  RegistryRuntime
	}{
		"google not listed":        {googleRow, rt},
		"aws not listed":           {awsRow, RegistryRuntime{Egress: egress, Secrets: rt.Secrets}},
		"aws settings now invalid": {func() ConnectorConfig { r := awsRow; r.Config.Region = "eu-west-1"; return r }(), rt},
		"aws host delisted":        {awsRow, RegistryRuntime{Egress: saasEgress(t, saasHost+":443"), Secrets: rt.Secrets, Kinds: rt.Kinds}},
		"aws disabled":             {func() ConnectorConfig { r := awsRow; r.Enabled = false; return r }(), rt},
		"aws another tenant":       {awsRow, rt},
	} {
		built = nil
		tenant := unitTenant
		if name == "aws another tenant" {
			tenant = otherTenant
		}
		if got, err := tc.row.Build(tenant, tc.rt); !errors.Is(err, ErrInvalid) || got != nil || len(built) != 0 {
			t.Fatalf("%s: built %v %v (builders called %v), want ErrInvalid", name, got, err, built)
		}
	}
	if VendorOf(KindAWSAgentRegistry) != "aws" || VendorOf(KindGoogleAgentRegistry) != "google" || VendorOf(KindHTTPInventory) != "" || VendorOf("x") != "" {
		t.Fatal("VendorOf")
	}
}

// --- sightings ----------------------------------------------------------------------------

// fakeVendor is a vendor-kind connector returning fixed observations.
type fakeVendor struct {
	desc ShadowConnectorV1
	obs  []Observation
}

func (f *fakeVendor) Descriptor() ShadowConnectorV1 { return f.desc }

func (f *fakeVendor) Pull(context.Context) (Feed, error) {
	return Feed{Raw: []byte(`{}`), Transport: TransportRecorded}, nil
}

func (f *fakeVendor) Normalize(Feed) (Normalized, error) {
	return Normalized{SourceFeed: "vendor-feed", Observations: append([]Observation(nil), f.obs...), Quarantined: []Quarantined{}}, nil
}

type sightCall struct {
	sighting vendorSighting
	write    bool
}

// sightStore records every upsertSighting over the in-memory store.
type sightStore struct {
	*memStore
	mu    sync.Mutex
	calls []sightCall
}

type sightTx struct {
	storeTx
	s     *sightStore
	write bool
}

func (s *sightStore) begin(ctx context.Context, write bool, key string) (storeTx, error) {
	tx, err := s.memStore.begin(ctx, write, key)
	if err != nil {
		return nil, err
	}
	return &sightTx{storeTx: tx, s: s, write: write}, nil
}

func (t *sightTx) upsertSighting(v vendorSighting) error {
	t.s.mu.Lock()
	defer t.s.mu.Unlock()
	t.s.calls = append(t.s.calls, sightCall{sighting: v, write: t.write})
	return t.storeTx.upsertSighting(v)
}

// TestSyncRecordsVendorSighting: a vendor kind's sync upserts one sighting per observation, whether the item was
// created or already existed, in a write transaction, with the item's id, the connector, the vendor, the resource id,
// region, account and the sync's clock; a non-vendor kind never does; an observation without a region fails the sync
// ErrUnavailable.
func TestSyncRecordsVendorSighting(t *testing.T) {
	ref, _ := AuthRef(unitTenant, registryAuthName)
	desc := ShadowConnectorV1{ID: "01999999-0000-7000-8000-0000000003a1", Kind: KindAWSAgentRegistry, Endpoint: "https://" + awsTestHost, AuthRef: ref, ObserveOnly: true}
	obs := []Observation{
		{Kind: KindAWSAgentRegistry, ExternalID: "arn:aws:agent-registry:us-east-1:111122223333:registry/abcdefghijkl/record/AAAAAAAAAAA1", Name: "one", Region: awsTestRegion, Account: "111122223333"},
		{Kind: KindAWSAgentRegistry, ExternalID: "arn:aws:agent-registry:us-east-1:111122223333:registry/abcdefghijkl/record/AAAAAAAAAAA2", Name: "two", Region: awsTestRegion, Account: "111122223333"},
	}
	at := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	newSvc := func(connectors ...Connector) (*Service, *sightStore) {
		st := &sightStore{memStore: newMemStore()}
		n := 0
		svc := NewService(nil, newFakeRegistry(), withStore(st), WithPack(func(context.Context) bool { return true }),
			WithConnectors(func(context.Context, string) ([]Connector, error) { return connectors, nil }),
			WithIDs(func() (string, error) {
				n++
				return "01999999-0000-7000-8000-" + leftPad(strconv.Itoa(3000+n), 12), nil
			}),
			WithClock(func() time.Time { return at }))
		return svc, st
	}
	svc, st := newSvc(&fakeVendor{desc: desc, obs: obs})
	first, err := svc.Sync(actorCtx(t, unitTenant, "admin", "sight-1"), desc.ID)
	if err != nil || first.Created != 2 {
		t.Fatalf("first sync %+v %v", first, err)
	}
	second, err := svc.Sync(actorCtx(t, unitTenant, "admin", "sight-2"), desc.ID)
	if err != nil || second.Existing != 2 || second.Created != 0 {
		t.Fatalf("second sync %+v %v", second, err)
	}
	if len(st.calls) != 4 {
		t.Fatalf("upsertSighting calls = %d, want 4 (one per observation per sync, created or existing)", len(st.calls))
	}
	items := map[string]string{}
	for _, item := range first.Items {
		items[item.ExternalID] = item.ID
	}
	for i, call := range st.calls {
		o := obs[i%2]
		want := vendorSighting{ItemID: items[o.ExternalID], ConnectorID: desc.ID, Vendor: "aws", ResourceID: o.ExternalID, Region: awsTestRegion,
			Account: "111122223333", At: at}
		if !call.write || call.sighting != want {
			t.Fatalf("call %d = %+v (write %t), want %+v", i, call.sighting, call.write, want)
		}
	}

	// A non-vendor kind never writes a sighting.
	generic := desc
	generic.Kind = KindHTTPInventory
	generic.ID = "01999999-0000-7000-8000-0000000003a2"
	svc, st = newSvc(&fakeVendor{desc: generic, obs: []Observation{{Kind: KindHTTPInventory, ExternalID: "svc-1", Name: "billing"}}})
	if res, err := svc.Sync(actorCtx(t, unitTenant, "admin", "sight-3"), generic.ID); err != nil || res.Created != 1 || len(st.calls) != 0 {
		t.Fatalf("http_inventory sync %+v %v, sightings %d", res, err, len(st.calls))
	}

	// A vendor observation without a region (or account) fails the sync.
	for name, bad := range map[string]Observation{
		"no region":  {Kind: KindAWSAgentRegistry, ExternalID: obs[0].ExternalID, Name: "one", Account: "111122223333"},
		"no account": {Kind: KindAWSAgentRegistry, ExternalID: obs[0].ExternalID, Name: "one", Region: awsTestRegion},
	} {
		svc, st = newSvc(&fakeVendor{desc: desc, obs: []Observation{bad}})
		if _, err := svc.Sync(actorCtx(t, unitTenant, "admin", "sight-4"), desc.ID); !errors.Is(err, ErrUnavailable) || len(st.calls) != 0 {
			t.Fatalf("%s: %v (sightings %d), want ErrUnavailable", name, err, len(st.calls))
		}
	}
	// A failed sighting write fails the sync.
	svc, st = newSvc(&fakeVendor{desc: desc, obs: obs})
	failing := &failingSightStore{sightStore: st}
	svc.store = failing
	if _, err := svc.Sync(actorCtx(t, unitTenant, "admin", "sight-5"), desc.ID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failed sighting write: %v, want ErrUnavailable", err)
	}
}

type failingSightStore struct{ *sightStore }

type failingSightTx struct{ storeTx }

func (s *failingSightStore) begin(ctx context.Context, write bool, key string) (storeTx, error) {
	tx, err := s.sightStore.begin(ctx, write, key)
	if err != nil {
		return nil, err
	}
	return &failingSightTx{storeTx: tx}, nil
}

func (t *failingSightTx) upsertSighting(vendorSighting) error { return errors.New("insert refused") }
