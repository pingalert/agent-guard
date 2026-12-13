package httpguard

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
)

const contractHost, contractPath = "guardrail.example.com", "/v1/guardrail/inspect"

func contractSegments(t *testing.T) []string {
	t.Helper()
	ex := loadExchange(t, "contract_inspect.json")
	var body struct{ Segments []string }
	if err := json.Unmarshal(ex.Request.Body, &body); err != nil || len(body.Segments) != 3 {
		t.Fatalf("fixture segments %v", err)
	}
	return body.Segments
}

// TestContractFixture (F1): the recorded exchange: the request is exactly the contract's (path, content type, bearer
// key, the body), and the answer maps to the result: the classifier contract:<id>@<version>, scores, labels,
// redactions and the unusable finding; guardrail.Run accepts it.
func TestContractFixture(t *testing.T) {
	ex := loadExchange(t, "contract_inspect.json")
	s := replay(t, ex)
	g, err := NewContract(tlsEndpoint(t, s, contractHost, contractPath))
	if err != nil {
		t.Fatal(err)
	}
	segments := contractSegments(t)
	got, err := g.Inspect(context.Background(), guardrail.KindRetrieval, segments)
	if err != nil {
		t.Fatal(err)
	}
	if d := s.differences(); len(d) != 0 || s.hits.Load() != 1 {
		t.Fatalf("request differs from the fixture (%d requests): %v", s.hits.Load(), d)
	}
	want := guardrail.Result{Classifier: guardrail.Identity{ID: "contract:prompt-guard-2-86m", Version: "2.0.0"}, Findings: []guardrail.Finding{
		{Scores: map[string]int{"injection": 1, "jailbreak": 0}},
		{Scores: map[string]int{"injection": 97, "jailbreak": 88}, Labels: []string{"injection"}, Redactions: []guardrail.Redaction{{Start: 0, End: 32, Label: "injection"}}},
		{Unusable: true},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("result %+v, want %+v", got, want)
	}
	out := runClosed(g, guardrail.KindRetrieval, segments, 2*time.Second)
	if score, ok := out.Score(1); out.Status != guardrail.StatusAnswered || out.Classifier.String() != "contract:prompt-guard-2-86m@2.0.0" || !ok || score != 97 || !out.Unscored(2) {
		t.Fatalf("outcome %+v", out)
	}
}

// TestContractBoundsEachSegment (F1): each segment is cut to injection.MaxBytes on a rune boundary before it is sent,
// as on the model path; a shorter one is sent whole.
func TestContractBoundsEachSegment(t *testing.T) {
	var sent sync.Map
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		var req contractRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sent.Store("segments", req.Segments)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(contractAnswerFor(len(req.Segments), "5")))
	})
	g, err := NewContract(tlsEndpoint(t, s, contractHost, contractPath))
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("é", injection.MaxBytes)
	if _, err := g.Inspect(context.Background(), guardrail.KindToolOutput, []string{long, "short"}); err != nil {
		t.Fatal(err)
	}
	got, _ := sent.Load("segments")
	if segs, ok := got.([]string); !ok || len(segs) != 2 || segs[0] != injection.Bound(long) || len(segs[0]) != injection.MaxBytes || segs[1] != "short" {
		t.Fatal("the segments sent are not the bounded segments")
	}
}

// contractAnswerFor is a valid answer for n segments with the given injection score.
func contractAnswerFor(n int, score string) string {
	findings := make([]string, n)
	for i := range findings {
		findings[i] = `{"scores":{"injection":` + score + `}}`
	}
	return `{"contract":"guardrail.v1","classifier":{"id":"prompt-guard-2-86m","version":"2.0.0"},"findings":[` + strings.Join(findings, ",") + `]}`
}

// TestContractFailsClosed (F2): every answer but a strict 200 is an error of this package whose text holds no key,
// host or segment, never ErrNotEntitled; a redirect is not followed; and under guardrail.Run's default (closed) each,
// a refused score and a guardrail that does not answer before the deadline included, fails and closes.
func TestContractFailsClosed(t *testing.T) {
	segments := contractSegments(t)
	valid := contractAnswerFor(3, "5")
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	cases := []struct {
		name    string
		handler http.HandlerFunc
		want    error // nil: Inspect answers and guardrail.Run refuses the result
	}{
		{"500", answer(500, valid), errStatus},
		{"404 is not entitlement", answer(404, valid), errStatus},
		{"401", answer(401, `{"error":"unauthorized"}`), errCredentialRefused},
		{"redirect not followed", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/elsewhere" {
				answer(200, valid)(w, r)
				return
			}
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, errStatus},
		{"text media type", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(valid))
		}, errAnswer},
		{"over the size bound", answer(200, valid+strings.Repeat(" ", maxContractAnswer+1-len(valid))), errAnswer},
		{"truncated", answer(200, valid[:40]), errAnswer},
		{"unknown field", answer(200, strings.Replace(valid, `"contract":`, `"extra":1,"contract":`, 1)), errAnswer},
		{"second value", answer(200, valid+valid), errAnswer},
		{"other contract version", answer(200, strings.Replace(valid, "guardrail.v1", "guardrail.v2", 1)), errAnswer},
		{"one finding short", answer(200, contractAnswerFor(2, "5")), errAnswer},
		{"classifier id outside the grammar", answer(200, strings.Replace(valid, "prompt-guard-2-86m", "Prompt Guard", 1)), errAnswer},
		{"empty classifier version", answer(200, strings.Replace(valid, `"2.0.0"`, `""`, 1)), errAnswer},
		{"fractional score", answer(200, contractAnswerFor(3, "97.5")), errAnswer},
		{"score above 100", answer(200, contractAnswerFor(3, "101")), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := serve(t, tc.handler)
			g, err := NewContract(tlsEndpoint(t, s, contractHost, contractPath))
			if err != nil {
				t.Fatal(err)
			}
			_, err = g.Inspect(context.Background(), guardrail.KindToolOutput, segments)
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Inspect error %v, want %v", err, tc.want)
			}
			if tc.want == nil && err != nil {
				t.Fatalf("Inspect error %v", err)
			}
			assertNoLeak(t, err, segments...)
			out := runClosed(g, guardrail.KindToolOutput, segments, 2*time.Second)
			if out.Status != guardrail.StatusFailed || !out.Closes(guardrail.StageConfig{}) {
				t.Fatalf("outcome %+v does not fail closed", out)
			}
			if s.hits.Load() == 0 {
				t.Fatal("no request reached the server")
			}
		})
	}
	t.Run("no answer before the deadline", func(t *testing.T) {
		s, reached := held(t, false)
		g, err := NewContract(tlsEndpoint(t, s, contractHost, contractPath))
		if err != nil {
			t.Fatal(err)
		}
		got, err := inspectWhen(t, reached, func(ctx context.Context) (guardrail.Result, error) {
			return g.Inspect(ctx, guardrail.KindToolOutput, segments)
		})
		if !errors.Is(err, errTransport) || !reflect.DeepEqual(got, guardrail.Result{}) || s.hits.Load() != 1 {
			t.Fatalf("Inspect past its deadline: %+v, error %v, %d requests", got, err, s.hits.Load())
		}
		out := runClosedHeld(t, g, guardrail.KindToolOutput, segments, 50*time.Millisecond)
		if out.Status != guardrail.StatusFailed || out.Cause != guardrail.CauseDeadline || !out.Closes(guardrail.StageConfig{}) {
			t.Fatalf("outcome %+v", out)
		}
	})
}

// TestContractRefusesBeforeSending (F3): an unknown kind, more than MaxSegments segments, an unresolvable credential
// and a credential that could split a header are refused with no request sent; without a KeyRef no credential header
// is sent at all.
func TestContractRefusesBeforeSending(t *testing.T) {
	segments := contractSegments(t)
	s := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(contractAnswerFor(3, "5")))
	})
	endpoint := func(key []byte) Endpoint {
		e := tlsEndpoint(t, s, contractHost, contractPath)
		e.Secrets = secrets.NewLocalStub(map[string][]byte{keyRef: key})
		return e
	}
	cases := []struct {
		name     string
		e        Endpoint
		kind     guardrail.Kind
		segments []string
		want     error
	}{
		{"unknown kind", endpoint([]byte(testKey)), "web", segments, errRequest},
		{"too many segments", endpoint([]byte(testKey)), guardrail.KindToolOutput, make([]string, MaxSegments+1), errRequest},
		{"missing secret", func() Endpoint { e := endpoint([]byte(testKey)); e.KeyRef = "other-key"; return e }(), guardrail.KindToolOutput, segments, errCredential},
		{"key with a space", endpoint([]byte("placeholder key")), guardrail.KindToolOutput, segments, errCredential},
		{"key with a newline", endpoint([]byte(testKey + "\nX-Injected: 1")), guardrail.KindToolOutput, segments, errCredential},
		{"key over the bound", endpoint([]byte(strings.Repeat("k", maxKeyBytes+1))), guardrail.KindToolOutput, segments, errCredential},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, err := NewContract(tc.e)
			if err != nil {
				t.Fatal(err)
			}
			before := s.hits.Load()
			_, err = g.Inspect(context.Background(), tc.kind, tc.segments)
			if !errors.Is(err, tc.want) || s.hits.Load() != before {
				t.Fatalf("error %v (want %v), %d requests sent", err, tc.want, s.hits.Load()-before)
			}
			assertNoLeak(t, err, segments...)
		})
	}
	t.Run("no key reference sends no credential", func(t *testing.T) {
		var seen sync.Map
		bare := serve(t, func(w http.ResponseWriter, r *http.Request) {
			seen.Store("authorization", r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(contractAnswerFor(3, "5")))
		})
		e := tlsEndpoint(t, bare, contractHost, contractPath)
		e.KeyRef, e.Secrets = "", nil
		g, err := NewContract(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.Inspect(context.Background(), guardrail.KindToolOutput, segments); err != nil {
			t.Fatal(err)
		}
		if got, _ := seen.Load("authorization"); got != "" {
			t.Fatalf("Authorization %q sent without a key reference", got)
		}
	})
}

// TestContractEndpointRules (F4): the endpoint is https (http only with PlainHTTP, and never with a key), with a host
// and no user info, query or fragment; a key reference needs a secret provider; an allow-list must permit it. The
// refusal never names the URL.
func TestContractEndpointRules(t *testing.T) {
	stub := secrets.NewLocalStub(map[string][]byte{keyRef: []byte(testKey)})
	other, err := netutil.New(netutil.Config{AllowedHosts: []string{"other.example.com:443"}})
	if err != nil {
		t.Fatal(err)
	}
	refused := []Endpoint{
		{URL: "http://guardrail.example.com/v1/guardrail/inspect"},
		{URL: "https://u@guardrail.example.com/v1/guardrail/inspect"},
		{URL: "https://guardrail.example.com/v1/guardrail/inspect?a=1"},
		{URL: "https://guardrail.example.com/v1/guardrail/inspect?"},
		{URL: "https://guardrail.example.com/v1/guardrail/inspect#f"},
		{URL: "ftp://guardrail.example.com/v1/guardrail/inspect", PlainHTTP: true},
		{URL: "https:///v1/guardrail/inspect"},
		{URL: "guardrail.example.com/v1/guardrail/inspect"},
		{URL: "https://guardrail.example.com/v1/guardrail/inspect", KeyRef: keyRef},
		{URL: "https://guardrail.example.com/v1/guardrail/inspect", Egress: other},
		{URL: "http://127.0.0.1:8085/v1/guardrail/inspect", PlainHTTP: true, KeyRef: keyRef, Secrets: stub},
	}
	for _, e := range refused {
		if g, err := NewContract(e); !errors.Is(err, ErrConfig) || g != nil || strings.Contains(err.Error(), "guardrail.example.com") {
			t.Fatalf("NewContract(%q) = %v, %v", e.URL, g, err)
		}
	}
	for _, e := range []Endpoint{
		{URL: "https://guardrail.example.com/v1/guardrail/inspect", KeyRef: keyRef, Secrets: stub},
		{URL: "http://127.0.0.1:8085/v1/guardrail/inspect", PlainHTTP: true},
	} {
		if _, err := NewContract(e); err != nil {
			t.Fatalf("NewContract(%q) = %v", e.URL, err)
		}
	}
}

// TestEgressDialGuard (F5): with an allow-list, every address dialled passes netutil's DialControl: an allow-listed
// name that resolves to loopback is refused at dial time and no request reaches the server, for both adapters.
// Without an allow-list, every address dialled passes dialGuard: link-local (cloud metadata), AWS's IPv6 metadata
// address, unspecified and multicast addresses are refused before connecting, private and loopback ones admitted. The
// unspecified case runs before the link-local one, so a run without the guard fails on loopback before it can dial
// 169.254.0.1 (link-local, refused like the metadata address, which this loop never dials; the table above keeps it).
func TestEgressDialGuard(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(contractAnswerFor(1, "5")))
	})
	rebound := func(e Endpoint) Endpoint {
		addr := s.Listener.Addr().String()
		e.testDial, e.testResolve = nil, func(string) string { return addr }
		return e
	}
	contract, err := NewContract(rebound(tlsEndpoint(t, s, contractHost, contractPath)))
	if err != nil {
		t.Fatal(err)
	}
	shields, err := NewPromptShields(rebound(tlsEndpoint(t, s, shieldsHost, "")))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []guardrail.Guardrail{contract, shields} {
		_, err := g.Inspect(context.Background(), guardrail.KindToolOutput, []string{"benign text"})
		if !errors.Is(err, errTransport) {
			t.Fatalf("%T: error %v, want the dial refused", g, err)
		}
		assertNoLeak(t, err, "benign text")
	}
	if s.hits.Load() != 0 {
		t.Fatalf("%d requests reached a loopback address", s.hits.Load())
	}

	for address, refused := range map[string]bool{
		"169.254.169.254:443": true, "[fe80::1]:443": true, "[fd00:ec2::254]:443": true, "[::ffff:169.254.169.254]:443": true,
		"0.0.0.0:443": true, "[::]:443": true, "224.0.0.1:443": true, "[ff02::1]:443": true, "not-an-address": true,
		"10.0.0.5:443": false, "192.168.1.10:443": false, "[fd12::5]:443": false, "127.0.0.1:443": false, "[::1]:443": false,
		"203.0.113.7:443": false,
	} {
		if err := dialGuard("tcp", address, nil); (err != nil) != refused {
			t.Fatalf("dialGuard(%s) = %v, want refused %t", address, err, refused)
		}
	}
	port := s.Listener.Addr().(*net.TCPAddr).Port
	for _, address := range []string{fmt.Sprintf("0.0.0.0:%d", port), "169.254.0.1:9"} {
		e := tlsEndpoint(t, s, contractHost, contractPath)
		e.Egress, e.testDial, e.testResolve = nil, nil, func(string) string { return address }
		g, err := NewContract(e)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err = g.Inspect(ctx, guardrail.KindToolOutput, []string{"benign text"})
		cancel()
		if !errors.Is(err, errTransport) || s.hits.Load() != 0 {
			t.Fatalf("no allow-list, dial to %s: error %v, %d requests reached the server", address, err, s.hits.Load())
		}
		assertNoLeak(t, err, "benign text", "169.254")
	}
}

// TestAdaptersConcurrentInspect (F6): both adapters serve concurrent Inspects (the Tool Gateway runs one per kind at
// once): against the recordings every request matches, and against echo servers each call, with its own text (half
// of them marked), gets the scores of its own text; the -race line of the Exact Commands runs it.
func TestAdaptersConcurrentInspect(t *testing.T) {
	contractServer := replay(t, loadExchange(t, "contract_inspect.json"))
	contract, err := NewContract(tlsEndpoint(t, contractServer, contractHost, contractPath))
	if err != nil {
		t.Fatal(err)
	}
	shieldsServer := replay(t, loadExchange(t, "promptshields_documents.json"))
	shields, err := NewPromptShields(tlsEndpoint(t, shieldsServer, shieldsHost, ""))
	if err != nil {
		t.Fatal(err)
	}
	documents := shieldsDocuments(t)
	segments := contractSegments(t)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := contract.Inspect(context.Background(), guardrail.KindRetrieval, segments)
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := shields.Inspect(context.Background(), guardrail.KindRetrieval, documents)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if d := append(contractServer.differences(), shieldsServer.differences()...); len(d) != 0 {
		t.Fatalf("requests differ from the fixtures: %v", d)
	}

	contract, err = NewContract(tlsEndpoint(t, serve(t, contractEcho), contractHost, contractPath))
	if err != nil {
		t.Fatal(err)
	}
	shields = newShields(t, serve(t, (&shieldsEcho{}).handle))
	echoed := make(chan error, 16)
	for i := range 8 {
		for _, g := range []guardrail.Guardrail{contract, shields} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				text, want := fmt.Sprintf("call %d of %T", i, g), 0
				if i%2 == 0 {
					text, want = text+" MARKER", 100
				}
				got, err := g.Inspect(context.Background(), guardrail.KindRetrieval, []string{text, fmt.Sprintf("benign line %d", i)})
				if err == nil && (len(got.Findings) != 2 || got.Findings[0].Scores["injection"] != want || got.Findings[1].Scores["injection"] != 0) {
					err = fmt.Errorf("%s: scores %+v, want injection %d then 0", text, got.Findings, want)
				}
				echoed <- err
			}()
		}
	}
	wg.Wait()
	close(echoed)
	for err := range echoed {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// contractEcho answers the contract from the request's own segments: injection 100 where a segment holds "MARKER",
// else 0.
func contractEcho(w http.ResponseWriter, r *http.Request) {
	var req contractRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	findings := make([]string, len(req.Segments))
	for i, text := range req.Segments {
		findings[i] = `{"scores":{"injection":0}}`
		if strings.Contains(text, "MARKER") {
			findings[i] = `{"scores":{"injection":100}}`
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"contract":"guardrail.v1","classifier":{"id":"prompt-guard-2-86m","version":"2.0.0"},"findings":[` + strings.Join(findings, ",") + `]}`))
}

// rotatingSecrets is a secret provider whose one value the test changes between Inspects; nil is a removed secret.
type rotatingSecrets struct {
	mu    sync.Mutex
	value []byte
}

func (r *rotatingSecrets) set(value []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.value = value
}

func (r *rotatingSecrets) Get(_ context.Context, name string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name != keyRef || len(r.value) == 0 {
		return nil, errors.New("secret not found")
	}
	return append([]byte(nil), r.value...), nil
}

// TestKeyReadPerInspect (F12): each adapter reads its key at the start of every Inspect: after a rotation the next
// Inspect sends the new key, and once the secret is removed the next Inspect fails with the credential unavailable
// and sends nothing.
func TestKeyReadPerInspect(t *testing.T) {
	rotated := "placeholder-key-" + strings.Repeat("fedcba9876543210", 2)
	for _, tc := range []struct {
		name, host, path, header, prefix string
		handler                          http.HandlerFunc
		build                            func(Endpoint) (guardrail.Guardrail, error)
	}{
		{"contract", contractHost, contractPath, "Authorization", "Bearer ", contractEcho,
			func(e Endpoint) (guardrail.Guardrail, error) { return NewContract(e) }},
		{"prompt shields", shieldsHost, "", "Ocp-Apim-Subscription-Key", "", (&shieldsEcho{}).handle,
			func(e Endpoint) (guardrail.Guardrail, error) { return NewPromptShields(e) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var sent []string
			s := serve(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				sent = append(sent, r.Header.Get(tc.header))
				mu.Unlock()
				tc.handler(w, r)
			})
			provider := &rotatingSecrets{value: []byte(testKey)}
			e := tlsEndpoint(t, s, tc.host, tc.path)
			e.Secrets = provider
			g, err := tc.build(e)
			if err != nil {
				t.Fatal(err)
			}
			inspect := func() error {
				_, err := g.Inspect(context.Background(), guardrail.KindToolOutput, []string{"benign text"})
				return err
			}
			if err := inspect(); err != nil {
				t.Fatal(err)
			}
			provider.set([]byte(rotated))
			if err := inspect(); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			got := append([]string(nil), sent...)
			mu.Unlock()
			if len(got) != 2 || got[0] != tc.prefix+testKey || got[1] != tc.prefix+rotated {
				t.Fatalf("%d requests; the rotated key was not sent by the next Inspect", len(got))
			}
			provider.set(nil)
			err = inspect()
			if !errors.Is(err, errCredential) || s.hits.Load() != 2 {
				t.Fatalf("secret removed: error %v, %d requests sent", err, s.hits.Load()-2)
			}
			assertNoLeak(t, err, rotated)
		})
	}
}

// TestFailureReasons (F15): each failure class has its own error and Reason, from a closed set that never holds the
// error's text, for both adapters over real exchanges: a missing secret, 401 and 403 (the key refused), 429, 500, a
// closed listener, untrusted roots, a text media type and 17 segments; an answer that stalls after its headers is a
// transport failure when Inspect is called directly with a deadline, and closes on deadline under guardrail.Run.
func TestFailureReasons(t *testing.T) {
	answer := func(status int, media string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", media)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":{"code":"failure"}}`))
		}
	}
	adapters := []struct {
		name, host, path string
		build            func(Endpoint) (guardrail.Guardrail, error)
	}{
		{"contract", contractHost, contractPath, func(e Endpoint) (guardrail.Guardrail, error) { return NewContract(e) }},
		{"prompt shields", shieldsHost, "", func(e Endpoint) (guardrail.Guardrail, error) { return NewPromptShields(e) }},
	}
	cases := []struct {
		name     string
		handler  http.HandlerFunc
		change   func(*Endpoint, *server)
		segments int
		want     error
		reason   string
	}{
		{"missing secret", answer(200, "application/json"), func(e *Endpoint, _ *server) { e.KeyRef = "other-key" }, 1, errCredential, "credential_unavailable"},
		{"401", answer(401, "application/json"), nil, 1, errCredentialRefused, "credential_refused"},
		{"403", answer(403, "application/json"), nil, 1, errCredentialRefused, "credential_refused"},
		{"429", answer(429, "application/json"), nil, 1, errThrottled, "throttled"},
		{"500", answer(500, "application/json"), nil, 1, errStatus, "status"},
		{"closed listener", answer(200, "application/json"), func(_ *Endpoint, s *server) { s.Close() }, 1, errTransport, "transport"},
		{"untrusted roots", answer(200, "application/json"), func(e *Endpoint, _ *server) { e.RootCAs = x509.NewCertPool() }, 1, errTransport, "transport"},
		{"text media type", answer(200, "text/plain"), nil, 1, errAnswer, "answer"},
		{"17 segments", answer(200, "application/json"), nil, MaxSegments + 1, errRequest, "request"},
	}
	for _, a := range adapters {
		for _, tc := range cases {
			t.Run(a.name+"/"+tc.name, func(t *testing.T) {
				s := serve(t, tc.handler)
				e := tlsEndpoint(t, s, a.host, a.path)
				if tc.change != nil {
					tc.change(&e, s)
				}
				g, err := a.build(e)
				if err != nil {
					t.Fatal(err)
				}
				segments := make([]string, tc.segments)
				for i := range segments {
					segments[i] = fmt.Sprintf("benign line %d", i)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, err = g.Inspect(ctx, guardrail.KindToolOutput, segments)
				if !errors.Is(err, tc.want) || Reason(err) != tc.reason {
					t.Fatalf("error %v, reason %q; want %v, %q", err, Reason(err), tc.want, tc.reason)
				}
				assertNoLeak(t, err, segments...)
			})
		}
	}
	t.Run("stall after the headers", func(t *testing.T) {
		s, _ := held(t, true)
		g, err := NewContract(tlsEndpoint(t, s, contractHost, contractPath))
		if err != nil {
			t.Fatal(err)
		}
		seen := make(chan struct{})
		sh := &seenHeaders{base: g.client.Transport, seen: seen}
		g.client.Transport = sh
		got, err := inspectWhen(t, seen, func(ctx context.Context) (guardrail.Result, error) {
			return g.Inspect(ctx, guardrail.KindToolOutput, []string{"benign text"})
		})
		if !errors.Is(err, errTransport) || Reason(err) != "transport" || !reflect.DeepEqual(got, guardrail.Result{}) {
			t.Fatalf("stalled answer: %+v, error %v, reason %q", got, err, Reason(err))
		}
		// The deadline fired after the headers had arrived: the stall is in the body, not before the response.
		if sh.res == nil || sh.res.StatusCode != http.StatusOK || sh.res.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("the headers the stall followed: %+v", sh.res)
		}
		out := runClosedHeld(t, g, guardrail.KindToolOutput, []string{"benign text"}, 50*time.Millisecond)
		if out.Status != guardrail.StatusFailed || out.Cause != guardrail.CauseDeadline || !out.Closes(guardrail.StageConfig{}) {
			t.Fatalf("outcome %+v", out)
		}
	})
	t.Run("closed set", func(t *testing.T) {
		if got := Reason(errors.New("httpguard: guardrail throttled the request")); got != "unknown" {
			t.Fatalf("an error from elsewhere: reason %q", got)
		}
		if got := Reason(fmt.Errorf("wrapped: %w", errThrottled)); got != "throttled" {
			t.Fatalf("a wrapped error: reason %q", got)
		}
		if got := Reason(nil); got != "unknown" {
			t.Fatalf("nil: reason %q", got)
		}
	})
}

// TestContractInvalidUTF8 (F1): a segment that is not valid UTF-8 is sent with each invalid byte as U+FFFD (JSON's
// rule), so redaction offsets are into the text as sent: an answer without a redaction is accepted, and a redaction
// past the segment's own length is refused by guardrail.Run (malformed) and closes.
func TestContractInvalidUTF8(t *testing.T) {
	segment := "abc\xffdef"
	for _, tc := range []struct {
		name, finding string
		status        guardrail.Status
		cause         guardrail.Cause
	}{
		{"no redaction", `{"scores":{"injection":3}}`, guardrail.StatusAnswered, ""},
		{"redaction past the segment", `{"scores":{"injection":3},"redactions":[{"start":0,"end":9,"label":"injection"}]}`, guardrail.StatusFailed, guardrail.CauseMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent sync.Map
			s := serve(t, func(w http.ResponseWriter, r *http.Request) {
				var req contractRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				sent.Store("segments", req.Segments)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"contract":"guardrail.v1","classifier":{"id":"prompt-guard-2-86m","version":"2.0.0"},"findings":[` + tc.finding + `]}`))
			})
			g, err := NewContract(tlsEndpoint(t, s, contractHost, contractPath))
			if err != nil {
				t.Fatal(err)
			}
			out := runClosed(g, guardrail.KindToolOutput, []string{segment}, 2*time.Second)
			got, _ := sent.Load("segments")
			if segs, ok := got.([]string); !ok || len(segs) != 1 || segs[0] != "abc\uFFFDdef" {
				t.Fatalf("sent %q, want the invalid byte as U+FFFD", got)
			}
			if out.Status != tc.status || out.Cause != tc.cause || out.Closes(guardrail.StageConfig{}) != (tc.status == guardrail.StatusFailed) {
				t.Fatalf("outcome %+v", out)
			}
		})
	}
}
