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
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/guardrail"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

// the adapters against recorded fixtures (testdata/*.json), served by a local httptest TLS server: the
// request shape is asserted, the response replayed. Every wait is bounded (L-0003).

// testKey is an obvious placeholder credential, built at run time (L-0002).
var testKey = "placeholder-key-" + strings.Repeat("0123456789abcdef", 2)

const keyRef = "guardrail-key"

// exchange is one recorded request and its answer.
type exchange struct {
	Source  string `json:"source"`
	Request struct {
		Method           string          `json:"method"`
		Path             string          `json:"path"`
		Query            string          `json:"query"`
		ContentType      string          `json:"content_type"`
		CredentialHeader string          `json:"credential_header"`
		CredentialPrefix string          `json:"credential_prefix"`
		Body             json.RawMessage `json:"body"`
	} `json:"request"`
	Response struct {
		Status      int             `json:"status"`
		ContentType string          `json:"content_type"`
		Body        json.RawMessage `json:"body"`
	} `json:"response"`
}

func loadExchange(t *testing.T, name string) exchange {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var ex exchange
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ex); err != nil || ex.Source == "" || ex.Request.Method == "" || ex.Response.Status == 0 {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return ex
}

// server is a TLS httptest server that counts the requests it serves and records how each differed from the
// recorded request.
type server struct {
	*httptest.Server
	hits       atomic.Int64
	mu         sync.Mutex
	mismatches []string
}

func (s *server) mismatch(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mismatches = append(s.mismatches, strings.TrimSpace(strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", " ")))
}

func (s *server) differences() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.mismatches...)
}

// serve starts a TLS server whose handler is h, counting every request.
func serve(t *testing.T, h http.HandlerFunc) *server {
	t.Helper()
	s := &server{}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		h(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

// replay serves ex: each request is checked against the recorded one (method, path, query, content type, the
// credential header and no other credential header, the JSON body), then the recorded answer is written.
func replay(t *testing.T, ex exchange) *server {
	t.Helper()
	var s *server
	s = serve(t, func(w http.ResponseWriter, r *http.Request) {
		s.check(ex, r)
		w.Header().Set("Content-Type", ex.Response.ContentType)
		w.WriteHeader(ex.Response.Status)
		_, _ = w.Write(ex.Response.Body)
	})
	return s
}

func (s *server) check(ex exchange, r *http.Request) {
	want := ex.Request
	if r.Method != want.Method || r.URL.Path != want.Path || r.URL.RawQuery != want.Query || r.Header.Get("Content-Type") != want.ContentType {
		s.mismatch("request %s %s?%s %q", r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type"))
	}
	if got := r.Header.Get(want.CredentialHeader); got != want.CredentialPrefix+testKey {
		s.mismatch("credential header %s missing or wrong", want.CredentialHeader)
	}
	for _, other := range []string{"Authorization", "Ocp-Apim-Subscription-Key"} {
		if other != want.CredentialHeader && r.Header.Get(other) != "" {
			s.mismatch("unexpected header %s", other)
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	var got, recorded any
	if err != nil || json.Unmarshal(body, &got) != nil || json.Unmarshal(want.Body, &recorded) != nil || !reflect.DeepEqual(got, recorded) {
		s.mismatch("body %s", body)
	}
}

// tlsEndpoint is an https endpoint on host (a name the httptest certificate covers), allow-listed, with the
// placeholder key by reference, whose every dial reaches s.
func tlsEndpoint(t *testing.T, s *server, host, path string) Endpoint {
	t.Helper()
	egress, err := netutil.New(netutil.Config{AllowedHosts: []string{host + ":443"}})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	addr := s.Listener.Addr().String()
	return Endpoint{URL: "https://" + host + path, Egress: egress, RootCAs: roots, KeyRef: keyRef,
		Secrets: secrets.NewLocalStub(map[string][]byte{keyRef: []byte(testKey)}),
		testDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		}}
}

// runClosed runs g under the default stage config (closed) with a bounded deadline.
func runClosed(g guardrail.Guardrail, kind guardrail.Kind, segments []string, timeout time.Duration) guardrail.Outcome {
	return guardrail.Run(context.Background(), g, guardrail.StageConfig{Timeout: timeout}, kind, segments)
}

// assertNoLeak fails when err's text holds the key, a host, an address or any of the texts.
func assertNoLeak(t *testing.T, err error, texts ...string) {
	t.Helper()
	if err == nil {
		return
	}
	for _, leak := range append([]string{testKey, "example.com", "127.0.0.1", "https://", keyRef}, texts...) {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error %q holds %q", err, leak)
		}
	}
	if errors.Is(err, guardrail.ErrNotEntitled) {
		t.Fatalf("error %q is not entitled", err)
	}
}

// held starts a server whose handler reads the request, sends the 200 headers and the first bytes of a body when
// afterHeaders, closes the returned channel (on the first request) to say it has the request, and then holds the
// answer until the test ends. It never answers by itself and does not watch the request's context: only the client's
// deadline ends the call. (A handler that returned when it saw the client leave once let a 200 with no body reach an
// Inspect that was still giving up, 2 runs in 160,000.)
func held(t *testing.T, afterHeaders bool) (*server, <-chan struct{}) {
	t.Helper()
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if afterHeaders {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"contract":`))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
		once.Do(func() { close(reached) })
		<-release // never on r.Context(): a handler that returned early would answer the client it is meant to leave waiting
	})
	t.Cleanup(func() { close(release) }) // registered after serve, so it runs before the server's Close: no handler outlives the test
	return s, reached
}

// firedContext is a context whose deadline the test fires itself: Err is err (context.DeadlineExceeded unless the
// test sets another) from fire on. Nothing about it depends on the host's clock.
type firedContext struct {
	done chan struct{}
	once sync.Once
	err  error
}

func newFiredContext() *firedContext {
	return &firedContext{done: make(chan struct{}), err: context.DeadlineExceeded}
}

func (c *firedContext) fire()                     { c.once.Do(func() { close(c.done) }) }
func (*firedContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *firedContext) Done() <-chan struct{}     { return c.done }
func (*firedContext) Value(any) any               { return nil }
func (c *firedContext) Err() error {
	select {
	case <-c.done:
		return c.err
	default:
		return nil
	}
}

// seenHeaders wraps a client's transport and closes seen once a response's headers have arrived. It records the
// response before it closes seen, so a reader of seen can read res.
type seenHeaders struct {
	base http.RoundTripper
	seen chan struct{}
	once sync.Once
	res  *http.Response
}

func (s *seenHeaders) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := s.base.RoundTrip(r)
	if err == nil {
		s.once.Do(func() {
			s.res = res
			close(s.seen)
		})
	}
	return res, err
}

// inspectWhen runs inspect with a context whose deadline fires the moment ready is closed, and returns what inspect
// returned. The wait on each side is only a watchdog (watchdog), never the thing under test: a host that is slow
// delays the test, it does not fail it.
func inspectWhen(t *testing.T, ready <-chan struct{}, inspect func(context.Context) (guardrail.Result, error)) (guardrail.Result, error) {
	t.Helper()
	return inspectWhenErr(t, ready, context.DeadlineExceeded, inspect)
}

// inspectWhenErr is inspectWhen with the error the fired context reports (context.DeadlineExceeded or context.Canceled).
func inspectWhenErr(t *testing.T, ready <-chan struct{}, cause error, inspect func(context.Context) (guardrail.Result, error)) (guardrail.Result, error) {
	t.Helper()
	ctx := newFiredContext()
	ctx.err = cause
	type answer struct {
		result guardrail.Result
		err    error
	}
	done := make(chan answer, 1)
	go func() {
		result, err := inspect(ctx)
		done <- answer{result, err}
	}()
	select {
	case <-ready:
	case <-time.After(watchdog):
		t.Fatalf("the request did not reach the server within %s", watchdog)
	}
	ctx.fire()
	select {
	case a := <-done:
		return a.result, a.err
	case <-time.After(watchdog):
		t.Fatalf("Inspect did not return within %s of its deadline", watchdog)
	}
	return guardrail.Result{}, nil
}

// runClosedHeld is runClosed with a watchdog: guardrail.Run must return on its own deadline though the server never
// answers.
func runClosedHeld(t *testing.T, g guardrail.Guardrail, kind guardrail.Kind, segments []string, timeout time.Duration) guardrail.Outcome {
	t.Helper()
	done := make(chan guardrail.Outcome, 1)
	go func() { done <- runClosed(g, kind, segments, timeout) }()
	select {
	case out := <-done:
		return out
	case <-time.After(watchdog):
		t.Fatalf("guardrail.Run did not return within %s of its %s deadline", watchdog, timeout)
	}
	return guardrail.Outcome{}
}

// watchdog bounds every wait of the held tests (L-0003): it ends a hung test, and decides nothing else.
const watchdog = 10 * time.Second

// hang answers nothing until the client goes away or 3 s pass. It reads the body first, so the server notices the
// client closing the connection.
func hang(_ http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	select {
	case <-r.Context().Done():
	case <-time.After(3 * time.Second):
	}
}

// inspectDeadline is the context deadline the no-answer tests give Inspect, and deadlineBound how long they let it
// take to return. The handlers hang or stall for 3 s, so a deadline that is ignored returns after about 3 s, past
// the bound; a loaded host has a full second to dial, handshake and reach the handler, and 1.5 s more to notice the
// deadline.
const (
	inspectDeadline = time.Second
	deadlineBound   = 2500 * time.Millisecond
)
