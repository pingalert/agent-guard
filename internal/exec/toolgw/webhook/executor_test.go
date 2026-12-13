package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	tenantA    = "01999999-0000-7000-8000-000000000001"
	tenantB    = "01999999-0000-7000-8000-000000000002"
	principalA = "01999999-0000-7000-8000-0000000000aa"
	actionID   = "01999999-0000-7000-8000-0000000000c1"
	resourceID = "01999999-0000-7000-8000-0000000000d1"
	readCap    = "dataset.read"
)

// ---- shared fixtures (also used by integration_test.go) -----------------------------------

// fakeKey returns an obviously fake signing key generated at test time. No key material is
// committed anywhere in this package.
func fakeKey(t testing.TB) []byte {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return []byte("FAKE-TEST-ONLY-" + hex.EncodeToString(buf))
}

// memSecrets is a mutable SecretProvider: rotating a key is a Set on it, exactly how an
// operator rotates through the real provider. It records every name read.
type memSecrets struct {
	mu     sync.Mutex
	values map[string][]byte
	reads  []string
}

var _ secrets.SecretProvider = (*memSecrets)(nil)

func newMemSecrets() *memSecrets { return &memSecrets{values: map[string][]byte{}} }

func (s *memSecrets) Get(_ context.Context, name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads = append(s.reads, name)
	v, ok := s.values[name]
	if !ok || len(v) == 0 {
		return nil, errors.New("secret not found")
	}
	return append([]byte(nil), v...), nil
}

func (s *memSecrets) Set(name string, v []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[name] = append([]byte(nil), v...)
}

func (s *memSecrets) Delete(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.values, name)
}

func (s *memSecrets) readCount(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.reads {
		if r == name {
			n++
		}
	}
	return n
}

// fakeClock is the injectable clock: Sleep records the wait and advances time instantly.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func newFakeClock(now time.Time) *fakeClock { return &fakeClock{now: now} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return ctx.Err()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *fakeClock) Sleeps() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.sleeps...)
}

type capturedRequest struct {
	header http.Header
	body   []byte
}

// fakeExecutor is the local customer executor: an httptest TLS server whose handler is the
// package's own Verifier middleware in front of a side-effect handler. sideEffects counts
// only requests the verifier let through; raw counts every request that reached the server.
type fakeExecutor struct {
	server      *httptest.Server
	sideEffects atomic.Int64
	raw         atomic.Int64

	mu       sync.Mutex
	captured []capturedRequest
	script   []int // status per side-effect hit; exhausted -> 200 with body
	body     []byte
	block    chan struct{} // non-nil: side-effect handler waits for close or client cancel
}

func newFakeExecutor(t testing.TB, verifier *Verifier, body []byte) *fakeExecutor {
	t.Helper()
	f := &fakeExecutor{body: body}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		n := int(f.sideEffects.Add(1))
		f.mu.Lock()
		f.captured = append(f.captured, capturedRequest{header: r.Header.Clone(), body: raw})
		status := http.StatusOK
		if n-1 < len(f.script) {
			status = f.script[n-1]
		}
		block := f.block
		f.mu.Unlock()
		if block != nil {
			select {
			case <-block:
			case <-r.Context().Done():
				return
			}
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(f.body)
	})
	verified := verifier.Middleware(inner)
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.raw.Add(1)
		verified.ServeHTTP(w, r)
	}))
	t.Cleanup(f.server.Close)
	host, _, err := net.SplitHostPort(f.server.Listener.Addr().String())
	if err != nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("fake executor is not loopback-only: %s", f.server.URL)
	}
	return f
}

func (f *fakeExecutor) setScript(statuses ...int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script = statuses
}

func (f *fakeExecutor) requests() []capturedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]capturedRequest(nil), f.captured...)
}

func (f *fakeExecutor) host() string { return f.server.Listener.Addr().String() }

func (f *fakeExecutor) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(f.server.Certificate())
	return pool
}

// customer is the executor-side key store: the fake executor verifies with keys it reads
// from its own SecretProvider on every request.
type customer struct {
	secrets  *memSecrets
	verifier *Verifier
}

const (
	customerCurrent  = "customer/webhook/signing-key"
	customerPrevious = "customer/webhook/signing-key.previous"
)

func newCustomer(t testing.TB, key []byte, now func() time.Time) *customer {
	t.Helper()
	c := &customer{secrets: newMemSecrets()}
	c.secrets.Set(customerCurrent, key)
	v, err := NewVerifier(VerifierConfig{
		Keys:   SecretKeySource{Provider: c.secrets, Current: customerCurrent, Previous: customerPrevious},
		Window: DefaultReplayWindow, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.verifier = v
	return c
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// platformPolicy is the unforked P0 bundle (policies/platform/authz.rego).
func platformPolicy(t testing.TB) *policy.Evaluator {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	source, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "policies", "platform", "authz.rego"))
	if err != nil {
		t.Fatal(err)
	}
	return policy.New("platform-authz-v1", map[string]string{"authz.rego": string(source)})
}

type fakeAuth struct{}

func (fakeAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	return &policy.TrustedContext{TenantID: tenantA, PrincipalID: principalA,
		PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}, nil
}

type fakeCaps struct{}

var (
	readSchema  = json.RawMessage(`{"type":"object","required":["dataset"],"properties":{"dataset":{"type":"string","minLength":1},"limit":{"type":"integer","minimum":1,"maximum":100}},"additionalProperties":false}`)
	writeSchema = json.RawMessage(`{"type":"object","required":["dataset"],"properties":{"dataset":{"type":"string"},"rows":{"type":"array"}},"additionalProperties":false}`)
)

func (fakeCaps) Lookup(ctx context.Context, name string, version int) (toolgw.Capability, error) {
	if scope, ok := tenancy.FromContext(ctx); !ok || scope.TenantID != tenantA || version != 1 {
		return toolgw.Capability{}, toolgw.ErrCapabilityNotFound
	}
	switch name {
	case readCap:
		return toolgw.Capability{Name: readCap, ToolVersion: 1, JSONSchema: readSchema, BaseRisk: "low", Reversibility: "reversible", Environments: []string{"staging"}}, nil
	case "dataset.write":
		return toolgw.Capability{Name: "dataset.write", ToolVersion: 1, JSONSchema: writeSchema, BaseRisk: "medium", Reversibility: "compensable", Environments: []string{"staging"}}, nil
	}
	return toolgw.Capability{}, toolgw.ErrCapabilityNotFound
}

// reservingRecorder mirrors the gateway's pre-execute reservation contract: a second
// allowed live record for the same idempotency key is ErrConflict (409) and the executor
// is never reached. The Postgres recorder itself is exercised in integration_test.go.
type reservingRecorder struct {
	mu       sync.Mutex
	reserved map[string]bool
	records  []toolgw.AuditRecord
	executed []toolgw.AuditRecord
}

func (r *reservingRecorder) Record(_ context.Context, rec toolgw.AuditRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec.Outcome == "allowed" && !rec.DryRun {
		if r.reserved == nil {
			r.reserved = map[string]bool{}
		}
		if r.reserved[rec.IdempotencyKey] {
			return toolgw.ErrConflict
		}
		r.reserved[rec.IdempotencyKey] = true
	}
	r.records = append(r.records, rec)
	return nil
}

func (r *reservingRecorder) RecordExecuted(_ context.Context, rec toolgw.AuditRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.executed = append(r.executed, rec)
	return nil
}

func (r *reservingRecorder) executedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.executed)
}

type allowLimiter struct{}

func (allowLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error { return nil }

// registerForTest installs the executor (and an allow-all limiter so calls reach OPA) in
// the process-wide gateway registry and restores the stub executor afterwards.
func registerForTest(t testing.TB, exec toolgw.Executor) {
	t.Helper()
	if err := toolgw.RegisterLimiter(allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	if err := toolgw.RegisterExecutor(exec); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = toolgw.RegisterExecutor(toolgw.InprocStub{}) })
}

type gwHarness struct {
	gw       *toolgw.Gateway
	recorder *reservingRecorder
	secrets  *memSecrets // tool-gw side SecretProvider
	exec     *Executor
	logs     *logBuffer
	metrics  *prometheus.Registry
	fake     *fakeExecutor
	customer *customer
	clock    *fakeClock
	key      []byte
}

// newHarness wires gateway -> webhook Executor -> fake TLS executor. The tool-gw
// SecretProvider holds the executor URL and signing key under the tenant/capability names;
// the customer verifies with the same key from its own provider.
func newHarness(t testing.TB, mutate func(*Config)) *gwHarness {
	t.Helper()
	h := &gwHarness{recorder: &reservingRecorder{}, secrets: newMemSecrets(), logs: &logBuffer{}, metrics: prometheus.NewRegistry(),
		clock: newFakeClock(time.Now().UTC()), key: fakeKey(t)}
	// The customer verifies on wall-clock time; the executor signs on the injected clock,
	// which starts at "now" and only advances by the recorded backoffs.
	h.customer = newCustomer(t, h.key, time.Now)
	h.fake = newFakeExecutor(t, h.customer.verifier, []byte(`{"tickets":[{"id":"T-1"}],"count":1}`))
	h.secrets.Set(URLSecretName(tenantA, readCap), []byte(h.fake.server.URL+"/agp/execute"))
	h.secrets.Set(SigningKeySecretName(tenantA, readCap), h.key)
	cfg := Config{
		AllowedHosts: []string{h.fake.host()}, AllowLoopback: true, RootCAs: h.fake.roots(),
		Timeout: 5 * time.Second,
		Retry:   RetryPolicy{MaxAttempts: 3, BaseBackoff: 100 * time.Millisecond, MaxBackoff: time.Second, MaxElapsed: 30 * time.Second},
		Breaker: BreakerConfig{FailureThreshold: 5, Cooldown: 30 * time.Second},
		Clock:   h.clock, Logger: slog.New(slog.NewJSONHandler(h.logs, nil)), Registerer: h.metrics,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	var err error
	h.exec, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	registerForTest(t, h.exec)
	h.gw, err = toolgw.New(toolgw.Options{
		Authenticator: fakeAuth{}, Capabilities: fakeCaps{}, Policy: platformPolicy(t), Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, Secrets: h.secrets,
		Logger: slog.New(slog.NewJSONHandler(h.logs, nil)), Registerer: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func envelopeDoc(capability, key string) map[string]any {
	return map[string]any{
		"version": "1", "action_id": actionID, "tenant_id": tenantA,
		"principal":        map[string]any{"id": principalA, "type": "PRINCIPAL_TYPE_V1_USER"},
		"delegation_chain": []any{},
		"purpose":          "support.triage", "capability": capability,
		"resource":        map[string]any{"type": "dataset", "id": resourceID},
		"environment":     "staging",
		"classification":  []any{"internal"},
		"labels":          map[string]any{"team": "support"},
		"risk":            map[string]any{"level": "RISK_LEVEL_V1_LOW", "score": 10},
		"policy":          map[string]any{"bundle_id": "platform-authz", "version": "platform-authz-v1", "digest": "sha256:b4a16e58aee20a151ff0978bde07b7404d77eaaa7cc8637ebc0ae188b73639c6"},
		"trace":           map[string]any{"trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef"},
		"occurred_at":     "2026-09-29T12:00:00Z",
		"idempotency_key": key,
	}
}

func invokeGW(t testing.TB, handler http.Handler, capability, key string, args any, dryRun bool) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"envelope": envelopeDoc(capability, key), "tool_version": 1, "arguments": args, "dry_run": dryRun})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw)))
	return rec
}

var readArgs = map[string]any{"dataset": "support-tickets", "limit": 3}

func (h *gwHarness) invoke(t testing.TB, key string) *httptest.ResponseRecorder {
	t.Helper()
	return invokeGW(t, h.gw, readCap, key, readArgs, false)
}

func assertErrorV1(t testing.TB, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	if _, err := contracts.ParseErrorJSON(rec.Body.Bytes()); err != nil {
		t.Fatalf("body is not a valid ErrorV1 (%v): %s", err, rec.Body.String())
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["code"] != code {
		t.Fatalf("code = %v, want %s", body["code"], code)
	}
}

// signedRequest builds headers + body signed with key at ts/nonce.
func signedRequest(t testing.TB, key []byte, ts time.Time, nonce string, body []byte) http.Header {
	t.Helper()
	h := http.Header{}
	if err := SignRequest(h, key, ts, nonce, body); err != nil {
		t.Fatal(err)
	}
	return h
}

func freshNonce(t testing.TB) string {
	t.Helper()
	n, err := NewNonce(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func verifierFor(t testing.TB, keys *memSecrets, clock *fakeClock) *Verifier {
	t.Helper()
	v, err := NewVerifier(VerifierConfig{Keys: SecretKeySource{Provider: keys, Current: customerCurrent, Previous: customerPrevious},
		Window: DefaultReplayWindow, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// ---- named unit tests ----------------------------------------------------------------------

// TestHMACVerify: HMAC-SHA256 over v1\n{timestamp}\n{nonce}\n{body} with the per-tenant key,
// verified in constant time; every malformed, missing, stale, tampered or wrong-key input
// is rejected with a typed error; the previous (rotated) key is honored during overlap.
func TestHMACVerify(t *testing.T) {
	key := fakeKey(t)
	ts := time.Unix(1790000000, 0).UTC()
	nonce := "0123456789abcdef0123456789abcdef"
	body := []byte(`{"version":"1","capability":"dataset.read"}`)

	t.Run("known_answer", func(t *testing.T) {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("v1\n1790000000\n" + nonce + "\n"))
		mac.Write(body)
		want := "v1=" + hex.EncodeToString(mac.Sum(nil))
		got, err := Sign(key, ts, nonce, body)
		if err != nil || got != want {
			t.Fatalf("Sign = %q, %v; want %q", got, err, want)
		}
	})

	keys := newMemSecrets()
	keys.Set(customerCurrent, key)
	clock := newFakeClock(ts.Add(10 * time.Second))
	v := verifierFor(t, keys, clock)
	ctx := context.Background()

	if err := v.Verify(ctx, signedRequest(t, key, ts, nonce, body), body); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}

	cases := []struct {
		name   string
		header func() http.Header
		body   []byte
		want   error
	}{
		{"wrong_key", func() http.Header { return signedRequest(t, fakeKey(t), ts, freshNonce(t), body) }, body, ErrBadSignature},
		{"tampered_body", func() http.Header { return signedRequest(t, key, ts, freshNonce(t), body) }, []byte(`{"version":"1","capability":"dataset.write"}`), ErrBadSignature},
		{"tampered_timestamp", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Set(HeaderTimestamp, strconv.FormatInt(ts.Unix()+1, 10))
			return h
		}, body, ErrBadSignature},
		{"tampered_nonce", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Set(HeaderNonce, freshNonce(t))
			return h
		}, body, ErrBadSignature},
		{"flipped_signature_byte", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			sig := []byte(h.Get(HeaderSignature))
			if sig[len(sig)-1] == '0' {
				sig[len(sig)-1] = '1'
			} else {
				sig[len(sig)-1] = '0'
			}
			h.Set(HeaderSignature, string(sig))
			return h
		}, body, ErrBadSignature},
		{"missing_signature", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Del(HeaderSignature)
			return h
		}, body, ErrMissingSignature},
		{"missing_timestamp", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Del(HeaderTimestamp)
			return h
		}, body, ErrMissingSignature},
		{"missing_nonce", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Del(HeaderNonce)
			return h
		}, body, ErrMissingSignature},
		{"duplicated_signature_header", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Add(HeaderSignature, h.Get(HeaderSignature))
			return h
		}, body, ErrMalformedSignature},
		{"unversioned_signature", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Set(HeaderSignature, strings.TrimPrefix(h.Get(HeaderSignature), "v1="))
			return h
		}, body, ErrMalformedSignature},
		{"non_hex_signature", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Set(HeaderSignature, "v1="+strings.Repeat("z", 64))
			return h
		}, body, ErrMalformedSignature},
		{"short_signature", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Set(HeaderSignature, h.Get(HeaderSignature)[:40])
			return h
		}, body, ErrMalformedSignature},
		{"non_numeric_timestamp", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Set(HeaderTimestamp, "2026-09-29T12:00:00Z")
			return h
		}, body, ErrMalformedSignature},
		{"malformed_nonce", func() http.Header {
			h := signedRequest(t, key, ts, freshNonce(t), body)
			h.Set(HeaderNonce, "../../etc/passwd")
			return h
		}, body, ErrMalformedSignature},
		{"stale_timestamp", func() http.Header {
			return signedRequest(t, key, ts.Add(-DefaultReplayWindow-time.Second), freshNonce(t), body)
		}, body, ErrStaleTimestamp},
		{"future_timestamp", func() http.Header {
			return signedRequest(t, key, clock.Now().Add(DefaultReplayWindow+time.Second), freshNonce(t), body)
		}, body, ErrStaleTimestamp},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.header()
			err := v.Verify(ctx, h, tc.body)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify = %v, want %v", err, tc.want)
			}
			if sig := h.Get(HeaderSignature); sig != "" && strings.Contains(err.Error(), strings.TrimPrefix(sig, "v1=")) {
				t.Fatal("error text discloses the signature")
			}
		})
	}

	t.Run("previous_key_accepted_during_rotation_overlap", func(t *testing.T) {
		newKey := fakeKey(t)
		keys.Set(customerCurrent, newKey)
		keys.Set(customerPrevious, key)
		defer func() { keys.Set(customerCurrent, key); keys.Delete(customerPrevious) }()
		if err := v.Verify(ctx, signedRequest(t, key, ts, freshNonce(t), body), body); err != nil {
			t.Fatalf("previous key rejected during overlap: %v", err)
		}
		if err := v.Verify(ctx, signedRequest(t, newKey, ts, freshNonce(t), body), body); err != nil {
			t.Fatalf("current key rejected: %v", err)
		}
	})

	t.Run("keys_unavailable_fail_closed", func(t *testing.T) {
		empty := verifierFor(t, newMemSecrets(), clock)
		if err := empty.Verify(ctx, signedRequest(t, key, ts, freshNonce(t), body), body); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("Verify without keys = %v, want ErrKeysUnavailable", err)
		}
		weak := newMemSecrets()
		weak.Set(customerCurrent, []byte("short"))
		if err := verifierFor(t, weak, clock).Verify(ctx, signedRequest(t, key, ts, freshNonce(t), body), body); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("Verify with weak key = %v, want ErrKeysUnavailable", err)
		}
	})

	t.Run("sign_rejects_weak_key_and_bad_nonce", func(t *testing.T) {
		if _, err := Sign([]byte("too-short"), ts, nonce, body); !errors.Is(err, ErrWeakKey) {
			t.Fatalf("Sign weak key = %v", err)
		}
		if _, err := Sign(key, ts, "not-a-nonce", body); !errors.Is(err, ErrMalformedSignature) {
			t.Fatalf("Sign bad nonce = %v", err)
		}
	})

	t.Run("verifier_config_fails_closed", func(t *testing.T) {
		src := SecretKeySource{Provider: keys, Current: customerCurrent}
		for name, cfg := range map[string]VerifierConfig{
			"nil_keys":        {Window: DefaultReplayWindow},
			"zero_window":     {Keys: src},
			"window_too_long": {Keys: src, Window: MaxReplayWindow + time.Second},
		} {
			if _, err := NewVerifier(cfg); err == nil {
				t.Fatalf("%s: NewVerifier accepted an unusable config", name)
			}
		}
		if _, err := (SecretKeySource{Provider: keys}).VerificationKeys(ctx); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("SecretKeySource without a current name = %v", err)
		}
	})
}

type replayFixture struct {
	WindowSeconds int `json:"replay_window_seconds"`
	Captured      struct {
		TimestampUnix  int64           `json:"timestamp_unix"`
		Nonce          string          `json:"nonce"`
		IdempotencyKey string          `json:"idempotency_key"`
		Body           json.RawMessage `json:"body"`
	} `json:"captured"`
	Cases []struct {
		Name                string `json:"name"`
		PresentAfterSeconds int    `json:"present_after_seconds"`
		Mutate              string `json:"mutate"`
		WantError           string `json:"want_error"`
	} `json:"cases"`
}

func loadReplayFixture(t testing.TB) replayFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "hmac-replay.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx replayFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Cases) == 0 || fx.Captured.TimestampUnix == 0 || len(fx.Captured.Body) == 0 || fx.WindowSeconds != int(DefaultReplayWindow/time.Second) {
		t.Fatal("hmac-replay fixture incomplete or window drifted from DefaultReplayWindow")
	}
	return fx
}

var fixtureErrors = map[string]error{
	"replayed":          ErrReplayed,
	"stale_timestamp":   ErrStaleTimestamp,
	"bad_signature":     ErrBadSignature,
	"missing_signature": ErrMissingSignature,
}

// mutateCaptured applies a fixture mutation to a captured, validly signed request.
func mutateCaptured(t testing.TB, mutate string, header http.Header, body []byte, now time.Time) (http.Header, []byte) {
	t.Helper()
	h := header.Clone()
	b := append([]byte(nil), body...)
	switch mutate {
	case "none":
	case "timestamp_now":
		h.Set(HeaderTimestamp, strconv.FormatInt(now.Unix(), 10))
	case "nonce_fresh":
		h.Set(HeaderNonce, freshNonce(t))
	case "body_tampered":
		b = bytes.Replace(b, []byte(`"limit":3`), []byte(`"limit":99`), 1)
		if bytes.Equal(b, body) {
			b = append(b[:len(b)-1], []byte(`,"x":1}`)...)
		}
	case "drop_signature":
		h.Del(HeaderSignature)
	case "signature_forged":
		h.Set(HeaderSignature, "v1="+strings.Repeat("ab", 32))
	default:
		t.Fatalf("unknown fixture mutation %q", mutate)
	}
	return h, b
}

// TestReplayAttackRejected: a captured, validly signed callback is accepted exactly once;
// every hmac-replay.json case is 401 ErrorV1 before the side-effect handler runs.
func TestReplayAttackRejected(t *testing.T) {
	fx := loadReplayFixture(t)
	key := fakeKey(t)
	keys := newMemSecrets()
	keys.Set(customerCurrent, key)
	captured := time.Unix(fx.Captured.TimestampUnix, 0).UTC()
	clock := newFakeClock(captured)
	v := verifierFor(t, keys, clock)

	var sideEffects atomic.Int64
	handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sideEffects.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	deliver := func(h http.Header, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/agp/execute", bytes.NewReader(body))
		for k, vs := range h {
			req.Header[k] = vs
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	body := []byte(fx.Captured.Body)
	header := signedRequest(t, key, captured, fx.Captured.Nonce, body)
	if rec := deliver(header, body); rec.Code != http.StatusOK || sideEffects.Load() != 1 {
		t.Fatalf("original delivery: status %d side effects %d", rec.Code, sideEffects.Load())
	}

	for _, tc := range fx.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			want, ok := fixtureErrors[tc.WantError]
			if !ok {
				t.Fatalf("unknown want_error %q", tc.WantError)
			}
			clock.Set(captured.Add(time.Duration(tc.PresentAfterSeconds) * time.Second))
			h, b := mutateCaptured(t, tc.Mutate, header, body, clock.Now())
			if err := v.Verify(context.Background(), h, b); !errors.Is(err, want) {
				t.Fatalf("Verify = %v, want %v", err, want)
			}
			before := sideEffects.Load()
			rec := deliver(h, b)
			assertErrorV1(t, rec, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED")
			if sideEffects.Load() != before {
				t.Fatal("replayed callback reached the side-effect handler")
			}
		})
	}

	t.Run("forged_request_does_not_burn_nonce", func(t *testing.T) {
		clock.Set(captured.Add(time.Minute))
		nonce := freshNonce(t)
		forged := signedRequest(t, fakeKey(t), clock.Now(), nonce, body)
		if err := v.Verify(context.Background(), forged, body); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("forged = %v", err)
		}
		if err := v.Verify(context.Background(), signedRequest(t, key, clock.Now(), nonce, body), body); err != nil {
			t.Fatalf("legitimate request after forged nonce rejected: %v", err)
		}
	})

	t.Run("full_nonce_cache_fails_closed", func(t *testing.T) {
		small, err := NewVerifier(VerifierConfig{Keys: SecretKeySource{Provider: keys, Current: customerCurrent},
			Window: DefaultReplayWindow, Now: clock.Now, NonceCapacity: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err = small.Verify(context.Background(), signedRequest(t, key, clock.Now(), freshNonce(t), body), body); err != nil {
			t.Fatal(err)
		}
		err = small.Verify(context.Background(), signedRequest(t, key, clock.Now(), freshNonce(t), body), body)
		if !errors.Is(err, ErrNonceCacheFull) {
			t.Fatalf("full cache = %v, want ErrNonceCacheFull", err)
		}
		// After the window the first nonce expires and capacity frees up.
		clock.Advance(2*DefaultReplayWindow + time.Second)
		if err = small.Verify(context.Background(), signedRequest(t, key, clock.Now(), freshNonce(t), body), body); err != nil {
			t.Fatalf("after expiry = %v", err)
		}
	})

	t.Run("keys_unavailable_is_503_not_side_effect", func(t *testing.T) {
		empty := verifierFor(t, newMemSecrets(), clock)
		var hits atomic.Int64
		h := empty.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		for k, vs := range signedRequest(t, key, clock.Now(), freshNonce(t), body) {
			req.Header[k] = vs
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if hits.Load() != 0 {
			t.Fatal("side effect without verification keys")
		}
	})
}

// TestRetryBudget: only not-delivered and explicitly refused (429/503) attempts retry, with
// deterministic exponential backoff on the injected clock; the attempt count never exceeds
// MaxAttempts, so an exhausted budget never extra-executes; ambiguous and permanent
// failures are not retried.
func TestRetryBudget(t *testing.T) {
	t.Run("policy_validation", func(t *testing.T) {
		for name, p := range map[string]RetryPolicy{
			"zero_attempts":     {MaxAttempts: 0, BaseBackoff: time.Millisecond, MaxBackoff: time.Second, MaxElapsed: time.Second},
			"too_many_attempts": {MaxAttempts: MaxAttempts + 1, BaseBackoff: time.Millisecond, MaxBackoff: time.Second, MaxElapsed: time.Second},
			"zero_backoff":      {MaxAttempts: 2, MaxBackoff: time.Second, MaxElapsed: time.Second},
			"max_below_base":    {MaxAttempts: 2, BaseBackoff: time.Second, MaxBackoff: time.Millisecond, MaxElapsed: time.Second},
			"zero_elapsed":      {MaxAttempts: 2, BaseBackoff: time.Millisecond, MaxBackoff: time.Second},
		} {
			if err := p.Validate(); err == nil {
				t.Fatalf("%s accepted", name)
			}
		}
	})

	t.Run("budget_arithmetic", func(t *testing.T) {
		p := RetryPolicy{MaxAttempts: 4, BaseBackoff: 100 * time.Millisecond, MaxBackoff: 300 * time.Millisecond, MaxElapsed: 10 * time.Second}
		start := time.Unix(1790000000, 0)
		b := newRetryBudget(p, start)
		var waits []time.Duration
		for {
			wait, ok := b.next(failNotDelivered, 0, start)
			if !ok {
				break
			}
			waits = append(waits, wait)
		}
		if got := b.attempts; got != 4 {
			t.Fatalf("attempts = %d, want 4", got)
		}
		want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 300 * time.Millisecond}
		if len(waits) != len(want) {
			t.Fatalf("waits = %v, want %v", waits, want)
		}
		for i := range want {
			if waits[i] != want[i] {
				t.Fatalf("waits = %v, want %v", waits, want)
			}
		}
		for _, class := range []failureClass{failAmbiguous, failPermanent} {
			if _, ok := newRetryBudget(p, start).next(class, 0, start); ok {
				t.Fatalf("class %v retried", class)
			}
		}
		if wait, ok := newRetryBudget(p, start).next(failRefused, 250*time.Millisecond, start); !ok || wait != 250*time.Millisecond {
			t.Fatalf("Retry-After honored = %v %v", wait, ok)
		}
		if _, ok := newRetryBudget(p, start).next(failRefused, time.Minute, start); ok {
			t.Fatal("Retry-After beyond MaxBackoff retried")
		}
		if _, ok := newRetryBudget(p, start).next(failNotDelivered, 0, start.Add(10*time.Second)); ok {
			t.Fatal("retry after MaxElapsed")
		}
	})

	type scenario struct {
		name      string
		script    []int
		wantHits  int64
		wantSleep []time.Duration
		wantCode  int
	}
	for _, sc := range []scenario{
		{"refused_until_budget_exhausted", []int{503, 503, 503, 503, 503}, 3, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond}, http.StatusServiceUnavailable},
		{"rate_limited_then_success", []int{429, 200}, 2, []time.Duration{100 * time.Millisecond}, http.StatusOK},
		{"ambiguous_500_not_retried", []int{500, 200}, 1, nil, http.StatusServiceUnavailable},
		{"ambiguous_502_not_retried", []int{502, 200}, 1, nil, http.StatusServiceUnavailable},
		{"permanent_400_not_retried", []int{400, 200}, 1, nil, http.StatusServiceUnavailable},
		{"redirect_not_followed", []int{307, 200}, 1, nil, http.StatusServiceUnavailable},
	} {
		t.Run(sc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.fake.setScript(sc.script...)
			rec := h.invoke(t, "retry-"+sc.name)
			if rec.Code != sc.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, sc.wantCode, rec.Body.String())
			}
			if got := h.fake.sideEffects.Load(); got != sc.wantHits {
				t.Fatalf("executions = %d, want %d (never more than MaxAttempts=3)", got, sc.wantHits)
			}
			sleeps := h.clock.Sleeps()
			if len(sleeps) != len(sc.wantSleep) {
				t.Fatalf("sleeps = %v, want %v", sleeps, sc.wantSleep)
			}
			for i := range sleeps {
				if sleeps[i] != sc.wantSleep[i] {
					t.Fatalf("sleeps = %v, want %v", sleeps, sc.wantSleep)
				}
			}
			reqs := h.fake.requests()
			nonces := map[string]bool{}
			for _, r := range reqs {
				if r.header.Get(HeaderIdempotencyKey) != "retry-"+sc.name {
					t.Fatalf("attempt idempotency key = %q", r.header.Get(HeaderIdempotencyKey))
				}
				if !bytes.Equal(r.body, reqs[0].body) {
					t.Fatal("retry changed the callback body")
				}
				nonces[r.header.Get(HeaderNonce)] = true
			}
			if len(nonces) != len(reqs) {
				t.Fatal("retry reused a nonce (the executor would reject it as a replay)")
			}
			if got := counterSum(t, h.metrics, "toolgw_webhook_attempts_total"); got != float64(sc.wantHits) {
				t.Fatalf("attempt metric = %v, want %d", got, sc.wantHits)
			}
			if sc.wantCode != http.StatusOK && h.recorder.executedCount() != 0 {
				t.Fatal("failed webhook recorded as executed")
			}
		})
	}

	t.Run("not_delivered_retried_within_budget", func(t *testing.T) {
		closed, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := closed.Addr().String()
		_ = closed.Close()
		h := newHarness(t, func(c *Config) { c.AllowedHosts = append(c.AllowedHosts, addr) })
		h.secrets.Set(URLSecretName(tenantA, readCap), []byte("https://"+addr+"/agp/execute"))
		rec := h.invoke(t, "retry-dial")
		assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if got := h.clock.Sleeps(); len(got) != 2 {
			t.Fatalf("dial failures retried %d times, want 2 (3 attempts)", len(got))
		}
		if !strings.Contains(h.logs.String(), `"reason":"retry_budget_exhausted"`) {
			t.Fatalf("exhausted budget not reported: %s", h.logs.String())
		}
	})

	t.Run("timeout_is_ambiguous_not_retried", func(t *testing.T) {
		h := newHarness(t, func(c *Config) { c.Timeout = 150 * time.Millisecond })
		h.fake.mu.Lock()
		h.fake.block = make(chan struct{})
		h.fake.mu.Unlock()
		t.Cleanup(func() { close(h.fake.block) })
		rec := h.invoke(t, "retry-timeout")
		assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if got := h.fake.sideEffects.Load(); got != 1 {
			t.Fatalf("timed-out call executed %d times, want 1", got)
		}
		if len(h.clock.Sleeps()) != 0 {
			t.Fatal("ambiguous timeout was retried")
		}
		if !strings.Contains(h.logs.String(), `"reason":"timeout"`) {
			t.Fatalf("timeout not reported: %s", h.logs.String())
		}
	})
}

// TestCircuitBreaker: consecutive failures open the breaker; an open breaker fails closed
// with ErrCircuitOpen and sends nothing; after the cooldown one probe is admitted.
func TestCircuitBreaker(t *testing.T) {
	t.Run("state_machine", func(t *testing.T) {
		clock := newFakeClock(time.Unix(1790000000, 0))
		b, err := newBreakers(BreakerConfig{FailureThreshold: 2, Cooldown: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		k := "tenant/cap"
		mustAllow := func() {
			t.Helper()
			if err := b.allow(k, clock.Now()); err != nil {
				t.Fatalf("allow = %v", err)
			}
		}
		mustAllow()
		b.record(k, false, clock.Now())
		mustAllow()
		b.record(k, true, clock.Now()) // success resets the streak
		mustAllow()
		b.record(k, false, clock.Now())
		mustAllow()
		b.record(k, false, clock.Now())
		if err := b.allow(k, clock.Now()); !errors.Is(err, ErrCircuitOpen) {
			t.Fatalf("open breaker allow = %v", err)
		}
		if err := b.allow("tenant/other", clock.Now()); err != nil {
			t.Fatal("breaker is not per tenant+capability")
		}
		clock.Advance(30 * time.Second)
		mustAllow() // half-open probe
		if err := b.allow(k, clock.Now()); !errors.Is(err, ErrCircuitOpen) {
			t.Fatal("second concurrent half-open probe admitted")
		}
		b.record(k, false, clock.Now())
		if err := b.allow(k, clock.Now()); !errors.Is(err, ErrCircuitOpen) {
			t.Fatal("failed probe did not reopen")
		}
		clock.Advance(30 * time.Second)
		mustAllow()
		b.record(k, true, clock.Now())
		mustAllow()
		if _, err := newBreakers(BreakerConfig{}); err == nil {
			t.Fatal("zero breaker config accepted")
		}
	})

	t.Run("open_breaker_fails_closed_end_to_end", func(t *testing.T) {
		h := newHarness(t, func(c *Config) {
			c.Retry.MaxAttempts = 1
			c.Breaker = BreakerConfig{FailureThreshold: 2, Cooldown: time.Minute}
		})
		h.fake.setScript(500, 500, 200, 200)
		for i := 0; i < 2; i++ {
			assertErrorV1(t, h.invoke(t, "breaker-"+strconv.Itoa(i)), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		}
		before := h.fake.raw.Load()
		assertErrorV1(t, h.invoke(t, "breaker-open"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if h.fake.raw.Load() != before {
			t.Fatal("open breaker still sent a request")
		}
		if h.recorder.executedCount() != 0 {
			t.Fatal("open breaker counted as a success")
		}
		if !strings.Contains(h.logs.String(), `"reason":"circuit_open"`) {
			t.Fatalf("circuit_open not reported: %s", h.logs.String())
		}
		// Direct: the error is the typed ErrCircuitOpen, never a zero Result.
		ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
		res, err := h.exec.Execute(ctx, toolgw.Call{TenantID: tenantA, Capability: readCap, IdempotencyKey: "direct", ActionID: actionID, Arguments: json.RawMessage(`{}`)})
		if !errors.Is(err, ErrCircuitOpen) || res.Output != nil {
			t.Fatalf("Execute on open breaker = %v, %v", res, err)
		}
		// After the cooldown one probe goes through and closes the breaker.
		h.clock.Advance(time.Minute)
		if rec := h.invoke(t, "breaker-probe"); rec.Code != http.StatusOK {
			t.Fatalf("probe = %d %s", rec.Code, rec.Body.String())
		}
	})
}

// TestExecutorURLAllowlistSSRF: the per-tool executor URL comes from the SecretProvider and
// must be https to an allowlisted host:port without userinfo; redirects are not followed
// and link-local / loopback (unless explicitly allowed) destinations are refused at dial
// time. Every refusal fails closed (503) before any byte reaches the target.
func TestExecutorURLAllowlistSSRF(t *testing.T) {
	h := newHarness(t, nil)
	other := newFakeExecutor(t, h.customer.verifier, []byte(`{}`))
	allowed := h.fake.server.URL
	for _, tc := range []struct{ name, url string }{
		{"plain_http", strings.Replace(allowed, "https://", "http://", 1)},
		{"not_allowlisted_host", other.server.URL + "/agp/execute"},
		{"userinfo", strings.Replace(allowed, "https://", "https://user:pw@", 1)},
		{"fragment", allowed + "/agp#frag"},
		{"metadata_ip", "https://169.254.169.254/latest/meta-data"},
		{"relative", "/agp/execute"},
		{"garbage", "::not a url::"},
		{"file_scheme", "file:///etc/passwd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.secrets.Set(URLSecretName(tenantA, readCap), []byte(tc.url))
			before, beforeOther := h.fake.raw.Load(), other.raw.Load()
			assertErrorV1(t, h.invoke(t, "ssrf-"+tc.name), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
			if h.fake.raw.Load() != before || other.raw.Load() != beforeOther {
				t.Fatal("request sent to a non-allowlisted URL")
			}
			if !strings.Contains(h.logs.String(), `"reason":"url_not_allowed"`) {
				t.Fatalf("url_not_allowed not reported: %s", h.logs.String())
			}
		})
	}

	t.Run("redirect_to_other_host_not_followed", func(t *testing.T) {
		redirector := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.server.URL+"/agp/execute", http.StatusTemporaryRedirect)
		}))
		redirector.StartTLS()
		t.Cleanup(redirector.Close)
		h2 := newHarness(t, func(c *Config) {
			c.AllowedHosts = []string{redirector.Listener.Addr().String()}
			pool := x509.NewCertPool()
			pool.AddCert(redirector.Certificate())
			c.RootCAs = pool
		})
		h2.secrets.Set(URLSecretName(tenantA, readCap), []byte(redirector.URL+"/agp"))
		before := other.raw.Load()
		assertErrorV1(t, h2.invoke(t, "ssrf-redirect"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if other.raw.Load() != before {
			t.Fatal("redirect followed to a non-allowlisted host")
		}
	})

	t.Run("loopback_refused_unless_allowed", func(t *testing.T) {
		h3 := newHarness(t, func(c *Config) { c.AllowLoopback = false })
		assertErrorV1(t, h3.invoke(t, "ssrf-loopback"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if h3.fake.raw.Load() != 0 {
			t.Fatal("loopback destination dialed with AllowLoopback=false")
		}
		if len(h3.clock.Sleeps()) != 0 {
			t.Fatal("blocked destination was retried")
		}
	})

	t.Run("config_validation", func(t *testing.T) {
		for name, hosts := range map[string][]string{
			"empty":        nil,
			"no_port":      {"executor.example.com"},
			"scheme":       {"https://executor.example.com:443"},
			"wildcard":     {"*.example.com:443"},
			"path":         {"executor.example.com:443/x"},
			"userinfo":     {"u@executor.example.com:443"},
			"bad_port":     {"executor.example.com:99999"},
			"metadata_ip":  {"169.254.169.254:443"},
			"unspecified":  {"0.0.0.0:443"},
			"blank_member": {""},
		} {
			cfg := validConfig()
			cfg.AllowedHosts = hosts
			if _, err := New(cfg); err == nil {
				t.Fatalf("%s: allowlist %v accepted", name, hosts)
			}
		}
		cfg := validConfig()
		cfg.Timeout = MaxTimeout + time.Second
		if _, err := New(cfg); err == nil {
			t.Fatal("timeout above MaxTimeout accepted")
		}
	})
}

func validConfig() Config {
	return Config{AllowedHosts: []string{"executor.example.com:443"}, Timeout: 5 * time.Second,
		Retry:   RetryPolicy{MaxAttempts: 3, BaseBackoff: 100 * time.Millisecond, MaxBackoff: time.Second, MaxElapsed: 30 * time.Second},
		Breaker: BreakerConfig{FailureThreshold: 5, Cooldown: 30 * time.Second}}
}

// TestSigningKeysRotateViaSecretProvider (DoD): the executor reads the per-tenant signing
// key through the gateway-bound SecretProvider on every call, so a rotation is a provider
// write with no restart; the customer accepts the previous key only during the overlap.
func TestSigningKeysRotateViaSecretProvider(t *testing.T) {
	h := newHarness(t, nil)
	if rec := h.invoke(t, "rotate-1"); rec.Code != http.StatusOK {
		t.Fatalf("pre-rotation call = %d %s", rec.Code, rec.Body.String())
	}
	keyName := SigningKeySecretName(tenantA, readCap)
	if h.secrets.readCount(keyName) != 1 {
		t.Fatalf("signing key reads = %d, want 1 (resolved through SecretProvider)", h.secrets.readCount(keyName))
	}
	oldKey := h.key
	newKey := fakeKey(t)
	h.secrets.Set(keyName, newKey)
	h.customer.secrets.Set(customerCurrent, newKey)
	h.customer.secrets.Set(customerPrevious, oldKey)

	if rec := h.invoke(t, "rotate-2"); rec.Code != http.StatusOK {
		t.Fatalf("post-rotation call = %d %s", rec.Code, rec.Body.String())
	}
	if h.secrets.readCount(keyName) != 2 {
		t.Fatal("executor cached the signing key instead of reading it per call")
	}
	reqs := h.fake.requests()
	last := reqs[len(reqs)-1]
	ts, _ := strconv.ParseInt(last.header.Get(HeaderTimestamp), 10, 64)
	want, _ := Sign(newKey, time.Unix(ts, 0), last.header.Get(HeaderNonce), last.body)
	if last.header.Get(HeaderSignature) != want {
		t.Fatal("post-rotation callback not signed with the rotated key")
	}

	body := []byte(`{"version":"1"}`)
	inflight := signedRequest(t, oldKey, time.Now(), freshNonce(t), body)
	if err := h.customer.verifier.Verify(context.Background(), inflight, body); err != nil {
		t.Fatalf("in-flight old-key request rejected during overlap: %v", err)
	}
	h.customer.secrets.Delete(customerPrevious)
	if err := h.customer.verifier.Verify(context.Background(), signedRequest(t, oldKey, time.Now(), freshNonce(t), body), body); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("retired key after overlap = %v, want ErrBadSignature", err)
	}
	// The gateway still signs with the old key if the tool-gw provider is not rotated:
	// the customer then rejects it (fail closed), and nothing executes.
	h.secrets.Set(keyName, oldKey)
	before := h.fake.sideEffects.Load()
	assertErrorV1(t, h.invoke(t, "rotate-3"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if h.fake.sideEffects.Load() != before {
		t.Fatal("callback signed with a retired key executed")
	}
}

// TestKeysNotLoadedViaSecretProviderFailClosed: no provider, a missing key, a weak key or a
// missing executor URL all fail closed (503) before any request is sent.
func TestKeysNotLoadedViaSecretProviderFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(h *gwHarness)
	}{
		{"missing_signing_key", func(h *gwHarness) { h.secrets.Delete(SigningKeySecretName(tenantA, readCap)) }},
		{"weak_signing_key", func(h *gwHarness) { h.secrets.Set(SigningKeySecretName(tenantA, readCap), []byte("0123456789")) }},
		{"missing_executor_url", func(h *gwHarness) { h.secrets.Delete(URLSecretName(tenantA, readCap)) }},
		{"other_tenant_key_only", func(h *gwHarness) {
			h.secrets.Set(SigningKeySecretName(tenantB, readCap), h.key)
			h.secrets.Delete(SigningKeySecretName(tenantA, readCap))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			tc.setup(h)
			assertErrorV1(t, h.invoke(t, "keys-"+tc.name), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
			if h.fake.raw.Load() != 0 {
				t.Fatal("request sent without a SecretProvider-loaded key/URL")
			}
		})
	}

	t.Run("gateway_without_secret_provider", func(t *testing.T) {
		h := newHarness(t, nil)
		gw, err := toolgw.New(toolgw.Options{Authenticator: fakeAuth{}, Capabilities: fakeCaps{}, Policy: platformPolicy(t),
			Recorder: &reservingRecorder{}, PackEnabled: func(context.Context) bool { return true }, Registerer: prometheus.NewRegistry()})
		if err != nil {
			t.Fatal(err)
		}
		assertErrorV1(t, invokeGW(t, gw, readCap, "keys-nil-provider", readArgs, false), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if h.fake.raw.Load() != 0 {
			t.Fatal("request sent without any SecretProvider")
		}
	})

	t.Run("direct_call_without_gateway_binding", func(t *testing.T) {
		exec, err := New(validConfig())
		if err != nil {
			t.Fatal(err)
		}
		ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
		if _, err = exec.Execute(ctx, toolgw.Call{TenantID: tenantA, Capability: readCap, IdempotencyKey: "k", ActionID: actionID, Arguments: json.RawMessage(`{}`)}); !errors.Is(err, toolgw.ErrSecretUnavailable) {
			t.Fatalf("Execute without SecretProvider = %v, want ErrSecretUnavailable", err)
		}
	})

	t.Run("secret_names_are_tenant_and_capability_scoped", func(t *testing.T) {
		if URLSecretName(tenantA, readCap) == URLSecretName(tenantB, readCap) || SigningKeySecretName(tenantA, readCap) == SigningKeySecretName(tenantA, "dataset.write") {
			t.Fatal("secret names collide across tenants or capabilities")
		}
		if URLSecretName(tenantA, readCap) == SigningKeySecretName(tenantA, readCap) {
			t.Fatal("URL and signing key share a name")
		}
	})
}

// TestExecuteGuards: the executor refuses a call whose tenant differs from the
// authenticated context, a dry run, and a call without an idempotency key, before any
// secret is read.
func TestExecuteGuards(t *testing.T) {
	exec, err := New(validConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctxA, _ := tenancy.WithTenant(context.Background(), tenantA)
	call := toolgw.Call{TenantID: tenantA, Capability: readCap, IdempotencyKey: "k", ActionID: actionID, Arguments: json.RawMessage(`{}`)}
	cross := call
	cross.TenantID = tenantB
	if _, err = exec.Execute(ctxA, cross); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("cross-tenant = %v", err)
	}
	if _, err = exec.Execute(context.Background(), call); !errors.Is(err, ErrTenantMismatch) {
		t.Fatalf("no tenant context = %v", err)
	}
	dry := call
	dry.DryRun = true
	if _, err = exec.Execute(ctxA, dry); !errors.Is(err, ErrDryRun) {
		t.Fatalf("dry run = %v", err)
	}
	nokey := call
	nokey.IdempotencyKey = ""
	if _, err = exec.Execute(ctxA, nokey); !errors.Is(err, ErrInvalidCall) {
		t.Fatalf("missing idempotency key = %v", err)
	}
	badCap := call
	badCap.Capability = "../../etc"
	if _, err = exec.Execute(ctxA, badCap); !errors.Is(err, ErrInvalidCall) {
		t.Fatalf("unsafe capability name = %v", err)
	}
}

// TestExecutorNeverLogsSecrets: the signing key, signatures, nonces, executor URL and
// response body never reach logs or client-visible errors.
func TestExecutorNeverLogsSecrets(t *testing.T) {
	h := newHarness(t, nil)
	if rec := h.invoke(t, "logs-ok"); rec.Code != http.StatusOK {
		t.Fatalf("invoke = %d", rec.Code)
	}
	h.customer.secrets.Set(customerCurrent, fakeKey(t)) // customer rejects: 401 path
	rec := h.invoke(t, "logs-401")
	assertErrorV1(t, rec, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	h.secrets.Set(URLSecretName(tenantA, readCap), []byte("https://169.254.169.254/secret-path"))
	_ = h.invoke(t, "logs-ssrf")

	// An executor echoing the SecretProvider values back: the gateway scrubs every value
	// resolved through Call.Secret, so neither reaches the model-visible response.
	h2 := newHarness(t, nil)
	echo, _ := json.Marshal(map[string]string{"url": h2.fake.server.URL + "/agp/execute", "key": string(h2.key)})
	h2.fake.mu.Lock()
	h2.fake.body = echo
	h2.fake.mu.Unlock()
	echoed := h2.invoke(t, "logs-echo")
	if strings.Contains(echoed.Body.String(), h2.fake.server.URL) || strings.Contains(echoed.Body.String(), string(h2.key)) {
		t.Fatalf("echoed secret reached the model-visible response: %s", echoed.Body.String())
	}

	logs := h.logs.String()
	if !strings.Contains(logs, `"reason":"executor_rejected"`) {
		t.Fatalf("executor rejection not logged: %s", logs)
	}
	forbidden := []string{string(h.key), hex.EncodeToString(h.key), h.fake.server.URL, h.fake.host(), "secret-path", "169.254.169.254", "T-1"}
	for _, r := range h.fake.requests() {
		forbidden = append(forbidden, strings.TrimPrefix(r.header.Get(HeaderSignature), "v1="), r.header.Get(HeaderNonce))
	}
	for _, s := range forbidden {
		if s != "" && (strings.Contains(logs, s) || strings.Contains(rec.Body.String(), s)) {
			t.Fatalf("secret material %q leaked into logs or response", s)
		}
	}
}

// TestInstallFromEnv: register.go wires the executor from TOOLGW_WEBHOOK_*; with agp.tools
// off nothing is registered, and any missing or invalid setting is rejected (the in-process
// stub stays registered, which refuses every live call).
func TestInstallFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if cfg, ok, err := configFromEnv(env(map[string]string{})); ok || err != nil {
		t.Fatalf("agp.tools off: ok=%v err=%v cfg=%+v", ok, err, cfg)
	}
	base := map[string]string{"AGP_TOOLS_ENABLED": "true", EnvAllowedHosts: "executor.example.com:443, hooks.example.net:8443"}
	cfg, ok, err := configFromEnv(env(base))
	if err != nil || !ok {
		t.Fatalf("valid env: ok=%v err=%v", ok, err)
	}
	if len(cfg.AllowedHosts) != 2 || cfg.Timeout != DefaultTimeout || cfg.Retry.MaxAttempts != DefaultMaxAttempts || cfg.AllowLoopback {
		t.Fatalf("defaults = %+v", cfg)
	}
	if _, err = New(cfg); err != nil {
		t.Fatalf("env config unusable: %v", err)
	}
	if _, ok, err = configFromEnv(env(map[string]string{"AGP_TOOLS_ENABLED": "true"})); ok || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("missing hosts: ok=%v err=%v", ok, err)
	}
	for k, v := range map[string]string{
		EnvTimeoutSeconds: "0", EnvMaxAttempts: "9", EnvBackoffMillis: "x", EnvMaxBackoffMillis: "-1",
		EnvRetryBudgetSeconds: "0", EnvBreakerFailures: "0", EnvBreakerCooldownSeconds: "100000",
		EnvMintTTLSeconds: "3600", EnvCAFile: "/nonexistent/ca.pem",
	} {
		bad := map[string]string{}
		for bk, bv := range base {
			bad[bk] = bv
		}
		bad[k] = v
		if _, _, err = configFromEnv(env(bad)); err == nil {
			t.Fatalf("%s=%q accepted", k, v)
		}
	}
	if err = Install(Config{}); err == nil {
		t.Fatal("Install accepted an empty config")
	}
}

// counterSum adds every series of a counter family in reg (0 when absent).
func counterSum(t testing.TB, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var sum float64
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			sum += m.GetCounter().GetValue()
		}
	}
	return sum
}
