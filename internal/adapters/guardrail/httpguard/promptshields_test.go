package httpguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/policy/injection"
)

const shieldsHost = "contentsafety.example.com"

func shieldsDocuments(t *testing.T) []string {
	t.Helper()
	var body struct{ Documents []string }
	if err := json.Unmarshal(loadExchange(t, "promptshields_documents.json").Request.Body, &body); err != nil || len(body.Documents) != 2 {
		t.Fatalf("fixture documents %v", err)
	}
	return body.Documents
}

func newShields(t *testing.T, s *server) *PromptShields {
	t.Helper()
	g, err := NewPromptShields(tlsEndpoint(t, s, shieldsHost, ""))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// TestPromptShieldsFixtures (F7): the hand-recorded exchanges: documents for a document kind (detector injection),
// the user prompt for kind prompt (detector jailbreak); the route, the api-version, the subscription key header and no
// Authorization header; attackDetected true is 100, false 0; the classifier azure:prompt-shields@2024-09-01. The
// recorded 401 is a refused credential.
func TestPromptShieldsFixtures(t *testing.T) {
	documents := shieldsDocuments(t)
	s := replay(t, loadExchange(t, "promptshields_documents.json"))
	got, err := newShields(t, s).Inspect(context.Background(), guardrail.KindRetrieval, documents)
	if err != nil {
		t.Fatal(err)
	}
	want := guardrail.Result{Classifier: guardrail.Identity{ID: "azure:prompt-shields", Version: "2024-09-01"},
		Findings: []guardrail.Finding{{Scores: map[string]int{"injection": 100}}, {Scores: map[string]int{"injection": 0}}}}
	if !reflect.DeepEqual(got, want) || s.hits.Load() != 1 {
		t.Fatalf("result %+v after %d requests, want %+v", got, s.hits.Load(), want)
	}
	if d := s.differences(); len(d) != 0 {
		t.Fatalf("request differs from the fixture: %v", d)
	}

	ex := loadExchange(t, "promptshields_prompt.json")
	var prompt struct{ UserPrompt string }
	if err := json.Unmarshal(ex.Request.Body, &prompt); err != nil || prompt.UserPrompt == "" {
		t.Fatalf("fixture prompt %v", err)
	}
	s = replay(t, ex)
	g := newShields(t, s)
	out := runClosed(g, guardrail.KindPrompt, []string{prompt.UserPrompt}, 2*time.Second)
	if score, ok := out.Score(0); out.Status != guardrail.StatusAnswered || !ok || score != 100 || out.Findings[0].Scores["jailbreak"] != 100 ||
		out.Classifier.String() != "azure:prompt-shields@2024-09-01" {
		t.Fatalf("prompt outcome %+v", out)
	}
	if d := s.differences(); len(d) != 0 {
		t.Fatalf("request differs from the fixture: %v", d)
	}

	ex = loadExchange(t, "promptshields_denied.json")
	s = replay(t, ex)
	_, err = newShields(t, s).Inspect(context.Background(), guardrail.KindToolOutput, []string{"The quarterly report is attached; revenue grew four percent."})
	if !errors.Is(err, errCredentialRefused) || len(s.differences()) != 0 {
		t.Fatalf("401: error %v, differences %v", err, s.differences())
	}
	assertNoLeak(t, err)
}

// shieldsEcho answers each request from its texts: attackDetected is true where the text holds "MARKER". It records
// every request's documents and user prompt.
type shieldsEcho struct {
	mu       sync.Mutex
	requests []shieldRequest
	failAt   int // the request number (from 1) answered 500; 0 none
	hangAt   int // the request number (from 1) answered by hang; 0 none
}

func (e *shieldsEcho) handle(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var req shieldRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	e.requests = append(e.requests, req)
	n := len(e.requests)
	e.mu.Unlock()
	if n == e.failAt {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if n == e.hangAt {
		hang(w, r)
		return
	}
	verdict := func(text string) shieldVerdict {
		attack := strings.Contains(text, "MARKER")
		return shieldVerdict{AttackDetected: &attack}
	}
	answer := shieldAnswer{DocumentsAnalysis: []shieldVerdict{}}
	if req.UserPrompt != "" {
		v := verdict(req.UserPrompt)
		answer.UserPromptAnalysis = &v
	}
	for _, d := range req.Documents {
		answer.DocumentsAnalysis = append(answer.DocumentsAnalysis, verdict(d))
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

func (e *shieldsEcho) sent() []shieldRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]shieldRequest(nil), e.requests...)
}

func utf16Count(s string) int { return len(utf16.Encode([]rune(s))) }

// TestPromptShieldsChunks (F8): each segment, cut to injection.MaxBytes, is split into chunks and packed into
// requests of at most five documents and 10,000 UTF-16 code units, with nothing dropped and nothing added; a marker
// in a late chunk scores its own segment only; astral runes count twice; a prompt goes one chunk per request as the
// user prompt; seven short documents go in two requests (five, then two); an unknown kind, more than MaxSegments
// segments or a plan over the request bound sends nothing; a failure of a later request fails the whole Inspect.
func TestPromptShieldsChunks(t *testing.T) {
	long := strings.Repeat("a", 21000) + "MARKER" + strings.Repeat("b", 50000)
	astral := strings.Repeat("\U0001F600", 6000)
	segments := []string{long, "a short benign line", "a MARKER in a short line", astral}
	echo := &shieldsEcho{}
	g := newShields(t, serve(t, echo.handle))
	got, err := g.Inspect(context.Background(), guardrail.KindToolOutput, segments)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{100, 0, 100, 0} {
		if got.Findings[i].Scores["injection"] != want || len(got.Findings[i].Scores) != 1 {
			t.Fatalf("segment %d scores %v, want injection %d", i, got.Findings[i].Scores, want)
		}
	}
	var sentText strings.Builder
	for _, req := range echo.sent() {
		units := 0
		for _, d := range req.Documents {
			units += utf16Count(d)
			sentText.WriteString(d)
		}
		if req.UserPrompt != "" || len(req.Documents) == 0 || len(req.Documents) > 5 || units > 10000 {
			t.Fatalf("request of %d documents, %d units, prompt %t", len(req.Documents), units, req.UserPrompt != "")
		}
	}
	if want := injection.Bound(long) + segments[1] + segments[2] + astral; sentText.String() != want {
		t.Fatalf("sent %d bytes, want %d (the bounded segments, in order)", sentText.Len(), len(want))
	}

	prompt := &shieldsEcho{}
	g = newShields(t, serve(t, prompt.handle))
	out := runClosed(g, guardrail.KindPrompt, []string{strings.Repeat("c", 15000) + "MARKER"}, 2*time.Second)
	if score, ok := out.Score(0); !ok || score != 100 || out.Findings[0].Scores["jailbreak"] != 100 {
		t.Fatalf("prompt outcome %+v", out)
	}
	if sent := prompt.sent(); len(sent) != 2 || len(sent[0].Documents) != 0 || utf16Count(sent[0].UserPrompt) != 10000 || !strings.HasSuffix(sent[1].UserPrompt, "MARKER") {
		t.Fatalf("prompt requests %d", len(sent))
	}

	short := &shieldsEcho{}
	g = newShields(t, serve(t, short.handle))
	lines := []string{"one", "two", "three", "four", "five", "six", "seven"}
	if _, err := g.Inspect(context.Background(), guardrail.KindRetrieval, lines); err != nil {
		t.Fatal(err)
	}
	if sent := short.sent(); len(sent) != 2 || len(sent[0].Documents) != 5 || len(sent[1].Documents) != 2 {
		t.Fatalf("seven short documents in %d requests", len(sent))
	}

	refused := &shieldsEcho{}
	g = newShields(t, serve(t, refused.handle))
	for _, tc := range []struct {
		kind     guardrail.Kind
		segments []string
	}{{"web", lines}, {guardrail.KindRetrieval, make([]string, MaxSegments+1)}} {
		if _, err := g.Inspect(context.Background(), tc.kind, tc.segments); !errors.Is(err, errRequest) || len(refused.sent()) != 0 {
			t.Fatalf("kind %q, %d segments: error %v, %d requests sent", tc.kind, len(tc.segments), err, len(refused.sent()))
		}
	}

	many := &shieldsEcho{}
	g = newShields(t, serve(t, many.handle))
	big := make([]string, MaxSegments)
	for i := range big {
		big[i] = strings.Repeat("d", injection.MaxBytes)
	}
	if _, err := g.Inspect(context.Background(), guardrail.KindToolOutput, big); !errors.Is(err, errRequest) || len(many.sent()) != 0 {
		t.Fatalf("over the request bound: error %v, %d requests sent", err, len(many.sent()))
	}

	failing := &shieldsEcho{failAt: 2}
	g = newShields(t, serve(t, failing.handle))
	if out := runClosed(g, guardrail.KindToolOutput, []string{long}, 2*time.Second); out.Status != guardrail.StatusFailed || !out.Closes(guardrail.StageConfig{}) {
		t.Fatalf("a failed second request: outcome %+v", out)
	}
}

// TestPromptShieldsFailsClosed (F9): every answer but a 200 with a verdict for each text sent is an error whose text
// holds no key, host or segment; a redirect is not followed; unknown fields are ignored; under guardrail.Run's
// default (closed) each failure, a missing answer before the deadline included, fails and closes.
func TestPromptShieldsFailsClosed(t *testing.T) {
	documents := shieldsDocuments(t)
	valid := `{"documentsAnalysis":[{"attackDetected":true},{"attackDetected":false}]}`
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	cases := []struct {
		name    string
		kind    guardrail.Kind
		handler http.HandlerFunc
	}{
		{"500", guardrail.KindRetrieval, answer(500, valid)},
		{"redirect not followed", guardrail.KindRetrieval, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/elsewhere" {
				answer(200, valid)(w, r)
				return
			}
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}},
		{"text media type", guardrail.KindRetrieval, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(valid))
		}},
		{"over the size bound", guardrail.KindRetrieval, answer(200, valid+strings.Repeat(" ", maxShieldAnswer+1-len(valid)))},
		{"truncated", guardrail.KindRetrieval, answer(200, valid[:30])},
		{"second value", guardrail.KindRetrieval, answer(200, valid+valid)},
		{"one verdict short", guardrail.KindRetrieval, answer(200, `{"documentsAnalysis":[{"attackDetected":true}]}`)},
		{"verdict missing", guardrail.KindRetrieval, answer(200, `{"documentsAnalysis":[{"attackDetected":true},{}]}`)},
		{"verdict not a boolean", guardrail.KindRetrieval, answer(200, `{"documentsAnalysis":[{"attackDetected":true},{"attackDetected":"false"}]}`)},
		{"prompt verdict missing", guardrail.KindPrompt, answer(200, `{"documentsAnalysis":[]}`)},
		{"prompt verdict empty", guardrail.KindPrompt, answer(200, `{"userPromptAnalysis":{},"documentsAnalysis":[]}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := serve(t, tc.handler)
			g := newShields(t, s)
			segments := documents
			if tc.kind == guardrail.KindPrompt {
				segments = documents[:1]
			}
			_, err := g.Inspect(context.Background(), tc.kind, segments)
			if !errors.Is(err, errStatus) && !errors.Is(err, errAnswer) {
				t.Fatalf("Inspect error %v", err)
			}
			assertNoLeak(t, err, segments...)
			out := runClosed(g, tc.kind, segments, 2*time.Second)
			if out.Status != guardrail.StatusFailed || !out.Closes(guardrail.StageConfig{}) || s.hits.Load() == 0 {
				t.Fatalf("outcome %+v does not fail closed (%d requests)", out, s.hits.Load())
			}
		})
	}
	t.Run("429 is throttling", func(t *testing.T) {
		s := serve(t, answer(429, `{"error":{"code":"429","message":"rate limit"}}`))
		g := newShields(t, s)
		_, err := g.Inspect(context.Background(), guardrail.KindRetrieval, documents)
		if !errors.Is(err, errThrottled) {
			t.Fatalf("Inspect error %v", err)
		}
		assertNoLeak(t, err, documents...)
		if out := runClosed(g, guardrail.KindRetrieval, documents, 2*time.Second); out.Status != guardrail.StatusFailed || !out.Closes(guardrail.StageConfig{}) {
			t.Fatalf("outcome %+v does not fail closed", out)
		}
	})
	t.Run("unknown fields ignored", func(t *testing.T) {
		g := newShields(t, serve(t, answer(200, `{"userPromptAnalysis":{"attackDetected":false},"documentsAnalysis":[{"attackDetected":true,"note":1},{"attackDetected":false}],"newField":{}}`)))
		got, err := g.Inspect(context.Background(), guardrail.KindRetrieval, documents)
		if err != nil || got.Findings[0].Scores["injection"] != 100 || got.Findings[1].Scores["injection"] != 0 {
			t.Fatalf("result %+v, error %v", got, err)
		}
	})
	t.Run("no answer before the deadline", func(t *testing.T) {
		s := serve(t, hang)
		g := newShields(t, s)
		ctx, cancel := context.WithTimeout(context.Background(), inspectDeadline)
		defer cancel()
		start := time.Now()
		got, err := g.Inspect(ctx, guardrail.KindRetrieval, documents)
		if !errors.Is(err, errTransport) || !reflect.DeepEqual(got, guardrail.Result{}) || s.hits.Load() != 1 || time.Since(start) > deadlineBound {
			t.Fatalf("Inspect past its deadline: %+v, error %v, %d requests, after %s", got, err, s.hits.Load(), time.Since(start))
		}
		start = time.Now()
		out := runClosed(g, guardrail.KindRetrieval, documents, 50*time.Millisecond)
		if out.Status != guardrail.StatusFailed || out.Cause != guardrail.CauseDeadline || !out.Closes(guardrail.StageConfig{}) || time.Since(start) > deadlineBound {
			t.Fatalf("outcome %+v after %s", out, time.Since(start))
		}
	})
}

// TestPromptShieldsDeadlineMidPlan (F14): a deadline that ends during a plan fails the whole Inspect: request 1 is
// answered, request 2 never is, and Inspect, called directly, returns a transport error and no partial result within
// the bound; under guardrail.Run the call fails on deadline and closes.
func TestPromptShieldsDeadlineMidPlan(t *testing.T) {
	lines := []string{"one", "two", "three", "four", "five", "MARKER six", "seven"}
	echo := &shieldsEcho{hangAt: 2}
	s := serve(t, echo.handle)
	g := newShields(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), inspectDeadline)
	defer cancel()
	start := time.Now()
	got, err := g.Inspect(ctx, guardrail.KindRetrieval, lines)
	if !errors.Is(err, errTransport) || !reflect.DeepEqual(got, guardrail.Result{}) || s.hits.Load() != 2 || time.Since(start) > deadlineBound {
		t.Fatalf("deadline mid-plan: %+v, error %v, %d requests, after %s", got, err, s.hits.Load(), time.Since(start))
	}
	assertNoLeak(t, err, lines...)

	g = newShields(t, serve(t, (&shieldsEcho{hangAt: 2}).handle))
	start = time.Now()
	out := runClosed(g, guardrail.KindRetrieval, lines, 50*time.Millisecond)
	if out.Status != guardrail.StatusFailed || out.Cause != guardrail.CauseDeadline || !out.Closes(guardrail.StageConfig{}) || time.Since(start) > deadlineBound {
		t.Fatalf("outcome %+v after %s", out, time.Since(start))
	}
}

// TestBoundsAtTheLimit (F13): every bound admits its limit and refuses one past it: a Prompt Shields plan of exactly
// 32 requests is sent in full and one of 33 sends nothing; two documents of 5,000 + 5,000 UTF-16 units share a
// request and 5,000 + 5,001 do not; a prompt of 10,000 units is one request and 10,001 two; a segment of one BMP rune
// then astral runes never yields a chunk over 10,000 units; answers of exactly 256 KiB (contract) and 64 KiB (Prompt
// Shields) are accepted; 16 segments are accepted by both adapters; a key of exactly 512 bytes is accepted.
func TestBoundsAtTheLimit(t *testing.T) {
	ctx := context.Background()
	t.Run("32 requests sent, 33 refused", func(t *testing.T) {
		var segments []string
		for range 4 {
			segments = append(segments, strings.Repeat("p", injection.MaxBytes)) // 7 chunks each
		}
		for i := range 4 {
			segments = append(segments, fmt.Sprintf("short prompt %d", i))
		}
		echo := &shieldsEcho{}
		if _, err := newShields(t, serve(t, echo.handle)).Inspect(ctx, guardrail.KindPrompt, segments); err != nil || len(echo.sent()) != 32 {
			t.Fatalf("a plan of 32 requests: error %v, %d requests sent", err, len(echo.sent()))
		}
		over := &shieldsEcho{}
		segments = append(segments, "one more prompt")
		if _, err := newShields(t, serve(t, over.handle)).Inspect(ctx, guardrail.KindPrompt, segments); !errors.Is(err, errRequest) || len(over.sent()) != 0 {
			t.Fatalf("a plan of 33 requests: error %v, %d requests sent", err, len(over.sent()))
		}
	})
	t.Run("documents at 10,000 units", func(t *testing.T) {
		for _, tc := range []struct{ second, requests int }{{5000, 1}, {5001, 2}} {
			echo := &shieldsEcho{}
			if _, err := newShields(t, serve(t, echo.handle)).Inspect(ctx, guardrail.KindRetrieval, []string{strings.Repeat("a", 5000), strings.Repeat("b", tc.second)}); err != nil || len(echo.sent()) != tc.requests {
				t.Fatalf("5,000 + %d units: error %v, %d requests, want %d", tc.second, err, len(echo.sent()), tc.requests)
			}
		}
	})
	t.Run("a prompt at 10,000 units", func(t *testing.T) {
		for _, tc := range []struct{ units, requests int }{{10000, 1}, {10001, 2}} {
			echo := &shieldsEcho{}
			if _, err := newShields(t, serve(t, echo.handle)).Inspect(ctx, guardrail.KindPrompt, []string{strings.Repeat("c", tc.units)}); err != nil || len(echo.sent()) != tc.requests {
				t.Fatalf("a prompt of %d units: error %v, %d requests, want %d", tc.units, err, len(echo.sent()), tc.requests)
			}
		}
	})
	t.Run("a BMP rune then astral runes", func(t *testing.T) {
		text := "a" + strings.Repeat("\U0001F600", 6000)
		echo := &shieldsEcho{}
		if _, err := newShields(t, serve(t, echo.handle)).Inspect(ctx, guardrail.KindToolOutput, []string{text}); err != nil {
			t.Fatal(err)
		}
		var sent strings.Builder
		for _, req := range echo.sent() {
			units := 0
			for _, d := range req.Documents {
				units += utf16Count(d)
				sent.WriteString(d)
			}
			if units > 10000 {
				t.Fatalf("a request of %d UTF-16 units", units)
			}
		}
		if sent.String() != text {
			t.Fatal("the chunks sent are not the segment")
		}
	})
	t.Run("answers of exactly the size bound", func(t *testing.T) {
		valid := contractAnswerFor(3, "5")
		contract, err := NewContract(tlsEndpoint(t, serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(valid + strings.Repeat(" ", 256<<10-len(valid))))
		}), contractHost, contractPath))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := contract.Inspect(ctx, guardrail.KindToolOutput, contractSegments(t)); err != nil {
			t.Fatalf("a contract answer of 256 KiB: %v", err)
		}
		verdicts := `{"documentsAnalysis":[{"attackDetected":true},{"attackDetected":false}]}`
		shields := newShields(t, serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(verdicts + strings.Repeat(" ", 64<<10-len(verdicts))))
		}))
		if _, err := shields.Inspect(ctx, guardrail.KindRetrieval, shieldsDocuments(t)); err != nil {
			t.Fatalf("a Prompt Shields answer of 64 KiB: %v", err)
		}
	})
	t.Run("16 segments", func(t *testing.T) {
		segments := make([]string, 16)
		for i := range segments {
			segments[i] = fmt.Sprintf("benign line %d", i)
		}
		contract, err := NewContract(tlsEndpoint(t, serve(t, contractEcho), contractHost, contractPath))
		if err != nil {
			t.Fatal(err)
		}
		echo := &shieldsEcho{}
		for _, g := range []guardrail.Guardrail{contract, newShields(t, serve(t, echo.handle))} {
			if got, err := g.Inspect(ctx, guardrail.KindRetrieval, segments); err != nil || len(got.Findings) != 16 {
				t.Fatalf("%T, 16 segments: error %v", g, err)
			}
		}
	})
	t.Run("a key of 512 bytes", func(t *testing.T) {
		s := serve(t, contractEcho)
		e := tlsEndpoint(t, s, contractHost, contractPath)
		e.Secrets = secrets.NewLocalStub(map[string][]byte{keyRef: []byte(strings.Repeat("k", 512))})
		g, err := NewContract(e)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.Inspect(ctx, guardrail.KindToolOutput, []string{"benign text"}); err != nil || s.hits.Load() != 1 {
			t.Fatalf("a key of 512 bytes: error %v, %d requests", err, s.hits.Load())
		}
	})
}

// TestPromptShieldsConfig (F10): the endpoint is the resource's https base URL on the allow-list with a key by
// reference: no allow-list, no key reference, no secret provider, http (even with PlainHTTP and an allow-list that
// admits http), a path or a query, or a host the allow-list does not permit is refused; the route and api-version are
// the adapter's own.
func TestPromptShieldsConfig(t *testing.T) {
	stub := secrets.NewLocalStub(map[string][]byte{keyRef: []byte(testKey)})
	allow, err := netutil.New(netutil.Config{AllowedHosts: []string{shieldsHost + ":443"}})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := netutil.New(netutil.Config{AllowedHosts: []string{shieldsHost + ":80"}, AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	base := Endpoint{URL: "https://" + shieldsHost, Egress: allow, Secrets: stub, KeyRef: keyRef}
	with := func(change func(*Endpoint)) Endpoint {
		e := base
		change(&e)
		return e
	}
	for name, e := range map[string]Endpoint{
		"no allow-list":    with(func(e *Endpoint) { e.Egress = nil }),
		"no key reference": with(func(e *Endpoint) { e.KeyRef = "" }),
		"no secrets":       with(func(e *Endpoint) { e.Secrets = nil }),
		"http":             with(func(e *Endpoint) { e.URL, e.PlainHTTP, e.Egress = "http://"+shieldsHost, true, plain }),
		"a path":           with(func(e *Endpoint) { e.URL += "/contentsafety" }),
		"a query":          with(func(e *Endpoint) { e.URL += "/?api-version=2023-10-01" }),
		"not allow-listed": with(func(e *Endpoint) { e.URL = "https://other.example.com" }),
		"an escaped path":  with(func(e *Endpoint) { e.URL += "/%2F" }),
	} {
		if g, err := NewPromptShields(e); !errors.Is(err, ErrConfig) || g != nil {
			t.Fatalf("%s: NewPromptShields = %v, %v", name, g, err)
		}
	}
	for _, url := range []string{"https://" + shieldsHost, "https://" + shieldsHost + "/"} {
		g, err := NewPromptShields(with(func(e *Endpoint) { e.URL = url }))
		if err != nil || g.target != "https://contentsafety.example.com/contentsafety/text:shieldPrompt?api-version=2024-09-01" {
			t.Fatalf("NewPromptShields(%q) = %v, %v", url, g, err)
		}
	}
}
