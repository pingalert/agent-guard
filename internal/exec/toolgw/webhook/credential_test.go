package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/prometheus/client_golang/prometheus"
)

// the credential broker. Every key, secret and token below is a placeholder built at run time.

const (
	stsClientID = "tool-gw-test"
	stsAudience = "https://tickets.example.test"
	stsScope    = "tickets.read"
)

var (
	stsClientSecret = "client-" + strings.Repeat("0123456789abcdef", 2)
	stsSubjectKey   = []byte("subject-" + strings.Repeat("0123456789abcdef", 2))
	stsToken        = "minted-" + strings.Repeat("0123456789abcdef", 3)
	// stsMarker is in the token service's error and unusable answers: it must never reach a log line.
	stsMarker = "answer-marker-" + strings.Repeat("0123456789abcdef", 1)
)

// stsRequest is one request the fake token service received, and the access token it answered with.
type stsRequest struct {
	user, password string
	basic          bool
	contentType    string
	path           string
	form           url.Values
	token          string
}

// fakeSTS is a local RFC 8693 token service (TLS, loopback). It records each request and answers with
// status and body (and location, when set). delay holds the answer until the client gives up; slow sends
// the 200 headers at once and never completes the body; distinct answers each request with its own token.
type fakeSTS struct {
	server   *httptest.Server
	mu       sync.Mutex
	seen     []stsRequest
	status   int
	body     []byte
	location string
	delay    bool
	slow     bool
	distinct bool
	done     chan struct{} // closed when the test ends: no handler outlives it
}

// tokenAnswer is a valid answer for token, changed by mutate.
func tokenAnswerJSON(token string, mutate func(map[string]any)) []byte {
	answer := map[string]any{"access_token": token, "issued_token_type": typeAccess, "token_type": "Bearer", "expires_in": 60, "scope": stsScope}
	if mutate != nil {
		mutate(answer)
	}
	raw, _ := json.Marshal(answer)
	return raw
}

func newFakeSTS(t testing.TB) *fakeSTS {
	t.Helper()
	s := &fakeSTS{status: http.StatusOK, body: tokenAnswerJSON(stsToken, nil), done: make(chan struct{})}
	s.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, basic := r.BasicAuth()
		_ = r.ParseForm()
		s.mu.Lock()
		status, body, location, delay, slow, token := s.status, s.body, s.location, s.delay, s.slow, stsToken
		if s.distinct {
			token = fmt.Sprintf("%s-%02d", stsToken, len(s.seen))
			body = tokenAnswerJSON(token, nil)
		}
		s.seen = append(s.seen, stsRequest{user: user, password: password, basic: basic, contentType: r.Header.Get("Content-Type"), path: r.URL.Path,
			form: r.PostForm, token: token})
		s.mu.Unlock()
		if delay {
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if location != "" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(status)
		if slow {
			w.(http.Flusher).Flush()
			select { // the body never completes: only the client giving up (or the test ending) ends this
			case <-r.Context().Done():
			case <-s.done:
			}
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.server.Close)
	t.Cleanup(func() { close(s.done) }) // runs before server.Close: a held handler is released first
	return s
}

func (s *fakeSTS) endpoint() string { return s.server.URL + "/oauth2/token" }

func (s *fakeSTS) answer(v any) {
	raw, _ := json.Marshal(v)
	s.set(http.StatusOK, raw)
}

func (s *fakeSTS) set(status int, body []byte) {
	s.mu.Lock()
	s.status, s.body = status, body
	s.mu.Unlock()
}

func (s *fakeSTS) update(f func(*fakeSTS)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *fakeSTS) requests() []stsRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]stsRequest(nil), s.seen...)
}

func tokenEntry(endpoint string) CredentialEntry {
	return CredentialEntry{TenantID: tenantA, Capability: readCap, Mode: decisionlog.CredentialModeTokenExchange, TokenEndpoint: endpoint,
		ClientID: stsClientID, Audience: stsAudience, Scope: stsScope}
}

// passDelegation proves every chain: the call acts for its envelope's root user (or the calling user).
type passDelegation struct{}

func (passDelegation) Check(context.Context, toolgw.Call, *platformv1.ActionEnvelopeV1) (toolgw.DelegationDecision, error) {
	return toolgw.DelegationDecision{Depth: 1}, nil
}

// failingRandom is a randomness source that always fails.
type failingRandom struct{}

func (failingRandom) Read([]byte) (int, error) { return 0, errors.New("no randomness") }

// newBrokerHarness is newHarness with entries configured, the token service's secrets in the gateway's
// SecretProvider and, when identity is on, agp.identity on with a delegation check that passes (so the call
// has a proven subject, principalA).
func newBrokerHarness(t testing.TB, identity bool, mutate func(*Config)) *gwHarness {
	t.Helper()
	h := newHarness(t, mutate)
	h.secrets.Set(STSClientSecretName(tenantA, readCap), []byte(stsClientSecret))
	h.secrets.Set(SubjectKeySecretName(tenantA, readCap), stsSubjectKey)
	if !identity {
		return h
	}
	if err := toolgw.RegisterDelegationChecker(passDelegation{}); err != nil {
		t.Fatal(err)
	}
	gw, err := toolgw.New(toolgw.Options{
		Authenticator: fakeAuth{}, Capabilities: fakeCaps{}, Policy: platformPolicy(t), Recorder: h.recorder,
		PackEnabled: func(context.Context) bool { return true }, IdentityPackEnabled: func(context.Context) bool { return true },
		Secrets: h.secrets, Logger: slog.New(slog.NewJSONHandler(h.logs, nil)), Registerer: prometheus.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.gw = gw
	return h
}

// callbackCredential is the credential member of the n-th callback, as raw JSON and decoded, with the
// callback's arguments member as sent.
func callbackCredential(t testing.TB, h *gwHarness, n int) (json.RawMessage, Credential, json.RawMessage) {
	t.Helper()
	requests := h.fake.requests()
	if len(requests) <= n {
		t.Fatalf("callbacks = %d, want more than %d", len(requests), n)
	}
	var body struct {
		Credential json.RawMessage `json:"credential"`
		Arguments  json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(requests[n].body, &body); err != nil {
		t.Fatal(err)
	}
	var c Credential
	if err := json.Unmarshal(body.Credential, &c); err != nil {
		t.Fatal(err)
	}
	return body.Credential, c, body.Arguments
}

func lastAllowed(t testing.TB, h *gwHarness) toolgw.AuditRecord {
	t.Helper()
	h.recorder.mu.Lock()
	defer h.recorder.mu.Unlock()
	for i := len(h.recorder.records) - 1; i >= 0; i-- {
		if h.recorder.records[i].Outcome == "allowed" {
			return h.recorder.records[i]
		}
	}
	t.Fatal("no allowed record")
	return toolgw.AuditRecord{}
}

func lastRecordOf(t testing.TB, h *gwHarness) toolgw.AuditRecord {
	t.Helper()
	h.recorder.mu.Lock()
	defer h.recorder.mu.Unlock()
	if len(h.recorder.records) == 0 {
		t.Fatal("no record")
	}
	return h.recorder.records[len(h.recorder.records)-1]
}

func credentialCount(t testing.TB, reg *prometheus.Registry, mode, outcome string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "toolgw_webhook_credentials_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["mode"] == mode && labels["outcome"] == outcome {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// signedWith reports whether the subject assertion's header is the pinned HS256 one and its signature
// verifies with key.
func signedWith(token string, key []byte) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || string(header) != `{"alg":"HS256","typ":"JWT"}` {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	return err == nil && hmac.Equal(sig, mac.Sum(nil))
}

// verifyAssertion checks the subject assertion's HS256 signature with key and returns its claims.
func verifyAssertion(t testing.TB, token string, key []byte) map[string]any {
	t.Helper()
	if !signedWith(token, key) {
		t.Fatal("subject assertion is not an HS256 JWT signed with the subject key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err = dec.Decode(&claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// TestTokenExchangeMintsAUseScopedCredential (F1 to F4): a token_exchange tool gets, per live call, one RFC 8693
// exchange at its token service (Basic client credentials, the exact form, a subject assertion signed for this
// call: the proven user, the token endpoint, the tenant, capability, version, action and the digest of the
// arguments the callback carries, living one minute) and the callback carries the minted token as a
// non-standing token_exchange credential expiring when the service said. The allowed row records
// token_exchange. A rotated client secret and subject key are used by the next call. An executor echoing the
// token cannot hand it to the model, and no log holds a secret.
func TestTokenExchangeMintsAUseScopedCredential(t *testing.T) {
	sts := newFakeSTS(t)
	h := newBrokerHarness(t, true, func(c *Config) { c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())} })
	if rec := h.invoke(t, "tx-1"); rec.Code != http.StatusOK {
		t.Fatalf("invoke = %d %s", rec.Code, rec.Body.String())
	}
	seen := sts.requests()
	if len(seen) != 1 {
		t.Fatalf("token service requests = %d, want 1", len(seen))
	}
	r := seen[0]
	if !r.basic || r.user != stsClientID || r.password != stsClientSecret || r.path != "/oauth2/token" || r.contentType != "application/x-www-form-urlencoded" {
		t.Fatalf("token request: basic %v user %q path %q content type %q", r.basic, r.user, r.path, r.contentType)
	}
	want := map[string]string{"grant_type": grantExchange, "subject_token_type": typeJWT, "requested_token_type": typeAccess,
		"audience": stsAudience, "scope": stsScope}
	for name, value := range want {
		if got := r.form[name]; len(got) != 1 || got[0] != value {
			t.Fatalf("form %s = %v, want %q", name, got, value)
		}
	}
	if len(r.form) != len(want)+1 || len(r.form["subject_token"]) != 1 {
		t.Fatalf("form members %v", r.form)
	}
	_, credential, arguments := callbackCredential(t, h, 0)
	claims := verifyAssertion(t, r.form["subject_token"][0], stsSubjectKey)
	digest := sha256.Sum256(arguments)
	iat, _ := claims["iat"].(json.Number).Int64()
	exp, _ := claims["exp"].(json.Number).Int64()
	jti, _ := claims["jti"].(string)
	if claims["iss"] != stsClientID || claims["sub"] != principalA || claims["aud"] != sts.endpoint() || claims["tid"] != tenantA ||
		claims["capability"] != readCap || claims["tool_version"] != json.Number("1") || claims["action_id"] != actionID ||
		claims["args_sha256"] != hex.EncodeToString(digest[:]) || iat != h.clock.Now().Unix() || exp-iat != 60 || len(jti) != 32 || claims["act"] != nil {
		t.Fatalf("assertion claims %v", claims)
	}
	if credential.Mode != decisionlog.CredentialModeTokenExchange || credential.Standing || credential.AccessToken != stsToken ||
		credential.TokenType != "Bearer" || credential.Audience != stsAudience || credential.Scope != stsScope ||
		credential.ExpiresAt == nil || !credential.ExpiresAt.Equal(h.clock.Now().UTC().Add(time.Minute)) {
		t.Fatalf("callback credential %s", credentialJSON(t, credential))
	}
	if got := lastAllowed(t, h).Decision.CredentialMode; got != decisionlog.CredentialModeTokenExchange {
		t.Fatalf("allowed row credential mode %q", got)
	}
	if n := credentialCount(t, h.metrics, decisionlog.CredentialModeTokenExchange, "minted"); n != 1 {
		t.Fatalf("minted token_exchange = %v", n)
	}

	// The client secret and the subject key rotate by a provider write: the second call uses the new ones and
	// gets its own exchange and assertion. The executor echoes the token: it is scrubbed.
	rotatedSecret := "client-rotated-" + strings.Repeat("0123456789abcdef", 2)
	rotatedKey := []byte("subject-rotated-" + strings.Repeat("0123456789abcdef", 2))
	h.secrets.Set(STSClientSecretName(tenantA, readCap), []byte(rotatedSecret))
	h.secrets.Set(SubjectKeySecretName(tenantA, readCap), rotatedKey)
	echo, _ := json.Marshal(map[string]string{"note": stsToken})
	h.fake.mu.Lock()
	h.fake.body = echo
	h.fake.mu.Unlock()
	rec := h.invoke(t, "tx-2")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), stsToken) {
		t.Fatalf("echoed token: %d %s", rec.Code, rec.Body.String())
	}
	if seen = sts.requests(); len(seen) != 2 || seen[1].password != rotatedSecret {
		t.Fatal("the second call did not get its own exchange with the rotated client secret")
	}
	second := seen[1].form.Get("subject_token")
	if signedWith(second, stsSubjectKey) {
		t.Fatal("the second assertion is signed with the key that was rotated out")
	}
	if claims = verifyAssertion(t, second, rotatedKey); claims["jti"] == jti {
		t.Fatal("the second assertion reuses the first one's jti")
	}
	logs := h.logs.String()
	for _, secret := range []string{stsToken, stsClientSecret, string(stsSubjectKey), r.form.Get("subject_token"), rotatedSecret, string(rotatedKey), second} {
		if strings.Contains(logs, secret) {
			t.Fatal("a token, a client secret, a subject key or an assertion reached the logs")
		}
	}
}

func credentialJSON(t testing.TB, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// padded is raw followed by blanks up to n bytes: still one valid JSON answer.
func padded(raw []byte, n int) []byte {
	return append(raw, bytes.Repeat([]byte(" "), n-len(raw))...)
}

// refusedBeforeTheCallback asserts that the call is 503 with reason in its log lines, before the callback.
func refusedBeforeTheCallback(t *testing.T, h *gwHarness, key, reason string) {
	t.Helper()
	effects, logged := h.fake.sideEffects.Load(), len(h.logs.String())
	assertErrorV1(t, h.invoke(t, key), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if h.fake.sideEffects.Load() != effects || !strings.Contains(h.logs.String()[logged:], `"reason":"`+reason+`"`) {
		t.Fatalf("%s: the callback was sent, or reason %s not logged", key, reason)
	}
}

// TestTokenExchangeFailsClosed (F5 to F7): every failure to mint answers 503 before the callback is sent, with
// a fixed reason in the log and the call's failed row still naming token_exchange, and no token, secret,
// endpoint, assertion or answer in the call's log lines: no proven subject, a missing client secret, a missing
// or short subject key, no randomness (the token service is not asked), a refusing, rate-limiting, failing,
// redirecting, unreachable, silent or slow token service, and every unusable answer. A failed call has used its
// idempotency key; a new key succeeds, and so does every answer at the limits.
func TestTokenExchangeFailsClosed(t *testing.T) {
	sts := newFakeSTS(t)
	token := func(mutate func(map[string]any)) []byte { return tokenAnswerJSON(stsToken, mutate) }
	answers := []struct {
		name   string
		status int
		body   []byte
		reason string
	}{
		{"400", http.StatusBadRequest, []byte(`{"error":"invalid_grant","error_description":"` + stsMarker + `"}`), "sts_refused"},
		{"401", http.StatusUnauthorized, []byte(`{"error":"invalid_client","error_description":"` + stsMarker + `"}`), "sts_refused"},
		{"408", http.StatusRequestTimeout, nil, "sts_rate_limited"},
		{"429", http.StatusTooManyRequests, []byte(`{"error":"slow_down"}`), "sts_rate_limited"},
		{"500", http.StatusInternalServerError, nil, "sts_failed"},
		{"not json", http.StatusOK, []byte(`access_token=` + stsMarker), "sts_answer_invalid"},
		{"no token", http.StatusOK, token(func(m map[string]any) { delete(m, "access_token") }), "sts_answer_invalid"},
		{"token too short", http.StatusOK, token(func(m map[string]any) { m["access_token"] = "0123456789abcde" }), "sts_answer_invalid"},
		{"token too long", http.StatusOK, token(func(m map[string]any) { m["access_token"] = strings.Repeat("0123456789abcdef", 512) + "0" }), "sts_answer_invalid"},
		{"token with a space", http.StatusOK, token(func(m map[string]any) { m["access_token"] = "minted 0123456789abcdef" }), "sts_answer_invalid"},
		{"token with a newline", http.StatusOK, token(func(m map[string]any) { m["access_token"] = stsToken + "\n" }), "sts_answer_invalid"},
		{"token with a quote", http.StatusOK, token(func(m map[string]any) { m["access_token"] = stsToken + `"` }), "sts_answer_invalid"},
		{"issued a jwt", http.StatusOK, token(func(m map[string]any) { m["issued_token_type"] = typeJWT }), "sts_answer_invalid"},
		{"dpop token", http.StatusOK, token(func(m map[string]any) { m["token_type"] = "DPoP" }), "sts_answer_invalid"},
		{"no expiry", http.StatusOK, token(func(m map[string]any) { delete(m, "expires_in") }), "credential_ttl_refused"},
		{"expiry 0", http.StatusOK, token(func(m map[string]any) { m["expires_in"] = 0 }), "credential_ttl_refused"},
		{"expiry over the ttl", http.StatusOK, token(func(m map[string]any) { m["expires_in"] = 61 }), "credential_ttl_refused"},
		{"expiry overflows", http.StatusOK, token(func(m map[string]any) { m["expires_in"] = int64(1) << 62 }), "credential_ttl_refused"},
		{"expiry as text", http.StatusOK, token(func(m map[string]any) { m["expires_in"] = "60" }), "sts_answer_invalid"},
		{"fractional expiry", http.StatusOK, token(func(m map[string]any) { m["expires_in"] = 59.5 }), "sts_answer_invalid"},
		{"scope widened", http.StatusOK, token(func(m map[string]any) { m["scope"] = stsScope + " tickets.write" }), "credential_scope_widened"},
		{"other scope", http.StatusOK, token(func(m map[string]any) { m["scope"] = "admin" }), "credential_scope_widened"},
		{"scope with a newline", http.StatusOK, token(func(m map[string]any) { m["scope"] = stsScope + "\n" }), "sts_answer_invalid"},
		{"answer too large", http.StatusOK, padded(token(func(map[string]any) {}), maxTokenAnswerBytes+1), "sts_answer_invalid"},
	}
	// The two rows that are about the timeout run on a harness whose timeout is one second. It is built first: the
	// harness built last owns the process-wide executor registry, and that is the one the answer rows run on.
	timed := newBrokerHarness(t, true, func(c *Config) {
		c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())}
		c.Timeout = time.Second
	})
	h := newBrokerHarness(t, true, func(c *Config) {
		c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())}
		c.Timeout = MaxTimeout // the answer rows are not about time: a starved host must not turn one into sts_unreachable
	})
	// onTimed runs the rest of a subtest on the one-second harness; check follows h.
	onTimed := func(t *testing.T) {
		t.Helper()
		long := h
		h = timed
		if err := toolgw.RegisterExecutor(timed.exec); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			h = long
			_ = toolgw.RegisterExecutor(long.exec)
		})
	}
	check := func(t *testing.T, key, reason string, askedSTS bool) {
		t.Helper()
		effects, asked, logged := h.fake.sideEffects.Load(), len(sts.requests()), len(h.logs.String())
		assertErrorV1(t, h.invoke(t, key), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
		if h.fake.sideEffects.Load() != effects {
			t.Fatalf("%s: the callback was sent", key)
		}
		seen := sts.requests()
		if got := len(seen) - asked; got != map[bool]int{true: 1, false: 0}[askedSTS] {
			t.Fatalf("%s: token service asked %d times", key, got)
		}
		lines := h.logs.String()[logged:]
		leaks := []string{stsToken, stsClientSecret, string(stsSubjectKey), sts.endpoint(), stsMarker}
		if askedSTS {
			leaks = append(leaks, seen[len(seen)-1].form.Get("subject_token"))
		}
		for _, leak := range leaks {
			if strings.Contains(lines, leak) {
				t.Fatalf("%s: a token, a secret, the endpoint, the assertion or the answer reached the log lines", key)
			}
		}
		if !strings.Contains(lines, `"reason":"`+reason+`"`) {
			t.Fatalf("%s: reason %s not logged", key, reason)
		}
		if got := lastRecordOf(t, h); got.Outcome != "failed" || got.Decision.Stage != toolgw.StageExecutor || got.Decision.CredentialMode != decisionlog.CredentialModeTokenExchange {
			t.Fatalf("%s: last row %s stage %s mode %q", key, got.Outcome, got.Decision.Stage, got.Decision.CredentialMode)
		}
	}
	for i, a := range answers {
		t.Run(a.name, func(t *testing.T) {
			sts.set(a.status, a.body)
			check(t, fmt.Sprintf("fail-%02d", i), a.reason, true)
		})
	}
	t.Run("302 to another token service", func(t *testing.T) {
		other := newFakeSTS(t)
		sts.update(func(s *fakeSTS) { s.status, s.body, s.location = http.StatusFound, nil, other.endpoint() })
		defer sts.update(func(s *fakeSTS) { s.location = "" })
		check(t, "fail-redirect", "sts_failed", true)
		if len(other.requests()) != 0 {
			t.Fatal("the redirect was followed")
		}
	})
	t.Run("silent", func(t *testing.T) {
		onTimed(t)
		sts.update(func(s *fakeSTS) { s.delay = true })
		defer sts.update(func(s *fakeSTS) { s.delay = false })
		check(t, "fail-silent", "sts_unreachable", true)
	})
	t.Run("slow body", func(t *testing.T) {
		onTimed(t)
		sts.update(func(s *fakeSTS) { s.status, s.body, s.slow = http.StatusOK, token(nil), true })
		defer sts.update(func(s *fakeSTS) { s.slow = false })
		check(t, "fail-slow", "sts_unreachable", true)
	})
	t.Run("no client secret", func(t *testing.T) {
		h.secrets.Delete(STSClientSecretName(tenantA, readCap))
		defer h.secrets.Set(STSClientSecretName(tenantA, readCap), []byte(stsClientSecret))
		check(t, "fail-cs", "client_secret_unavailable", false)
	})
	t.Run("no subject key", func(t *testing.T) {
		h.secrets.Delete(SubjectKeySecretName(tenantA, readCap))
		defer h.secrets.Set(SubjectKeySecretName(tenantA, readCap), stsSubjectKey)
		check(t, "fail-sk", "subject_key_unavailable", false)
	})
	t.Run("short subject key", func(t *testing.T) {
		h.secrets.Set(SubjectKeySecretName(tenantA, readCap), stsSubjectKey[:MinKeyBytes-1])
		defer h.secrets.Set(SubjectKeySecretName(tenantA, readCap), stsSubjectKey)
		check(t, "fail-short", "subject_key_unavailable", false)
	})
	if n := credentialCount(t, h.metrics, decisionlog.CredentialModeTokenExchange, "failed"); n != float64(len(answers)+4) {
		t.Fatalf("failed token_exchange = %v, want %d", n, len(answers)+4)
	}
	if n := credentialCount(t, timed.metrics, decisionlog.CredentialModeTokenExchange, "failed"); n != 2 {
		t.Fatalf("failed token_exchange on the timed harness = %v, want 2", n)
	}

	// A failed mint has used its idempotency key: the same key again is a conflict, nothing asked or sent; a
	// new key succeeds.
	asked := len(sts.requests())
	assertErrorV1(t, h.invoke(t, "fail-02"), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS")
	if len(sts.requests()) != asked {
		t.Fatal("a resent failed key reached the token service")
	}
	sts.answer(map[string]any{"access_token": stsToken, "issued_token_type": typeAccess, "token_type": "bearer", "expires_in": 60})
	if rec := h.invoke(t, "fail-recovered"); rec.Code != http.StatusOK {
		t.Fatalf("a lower-case bearer with no scope = %d", rec.Code)
	}
	// Every answer at the limits is used.
	for i, body := range [][]byte{
		token(func(m map[string]any) { m["access_token"] = "0123456789abcdef" }),
		token(func(m map[string]any) { m["access_token"] = strings.Repeat("0123456789abcdef", 512) }),
		token(func(m map[string]any) { m["access_token"] = "AZaz09-._~+/0123456789==" }),
		token(func(m map[string]any) { m["expires_in"] = 1 }),
		padded(token(func(map[string]any) {}), maxTokenAnswerBytes),
	} {
		sts.set(http.StatusOK, body)
		if rec := h.invoke(t, fmt.Sprintf("ok-%02d", i)); rec.Code != http.StatusOK {
			t.Fatalf("answer %d at the limits = %d", i, rec.Code)
		}
	}
	sts.answer(map[string]any{"access_token": stsToken, "issued_token_type": typeAccess, "token_type": "Bearer", "expires_in": 60, "scope": "admin"})

	// An entry that asks for no scope accepts no granted one.
	noScope := tokenEntry(sts.endpoint())
	noScope.Scope = ""
	unscoped := newBrokerHarness(t, true, func(c *Config) { c.Credentials = []CredentialEntry{noScope} })
	refusedBeforeTheCallback(t, unscoped, "fail-noscope", "credential_scope_widened")

	// No randomness: no assertion, and the token service is not asked.
	asked = len(sts.requests())
	norandom := newBrokerHarness(t, true, func(c *Config) {
		c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())}
		c.Random = failingRandom{}
	})
	refusedBeforeTheCallback(t, norandom, "fail-random", "assertion_failed")
	if len(sts.requests()) != asked {
		t.Fatal("a call without an assertion reached the token service")
	}

	// agp.identity off: no proven subject, so no exchange at all.
	off := newBrokerHarness(t, false, func(c *Config) { c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())} })
	refusedBeforeTheCallback(t, off, "fail-unproven", "subject_unproven")
	if len(sts.requests()) != asked {
		t.Fatal("an unproven subject reached the token service")
	}

	// A token service that is not listening, and one at a link-local address (the dial guard).
	closed := newFakeSTS(t)
	closed.server.Close()
	down := newBrokerHarness(t, true, func(c *Config) { c.Credentials = []CredentialEntry{tokenEntry(closed.endpoint())} })
	refusedBeforeTheCallback(t, down, "fail-down", "sts_unreachable")
	metadata := newBrokerHarness(t, true, func(c *Config) {
		c.Credentials = []CredentialEntry{tokenEntry("https://169.254.169.254/oauth2/token")}
	})
	refusedBeforeTheCallback(t, metadata, "fail-metadata", "sts_unreachable")
}

// TestTokenExpiryEndsTheRetries (F22): a callback is sent again with the token minted for it only while the
// token outlives the wait and the whole next attempt. A 503 asking for 3 s against a token of 2 s ends the call
// after one callback (credential_expired, the failed row still token_exchange, no wait); the same 503 against a
// token of 60 s is retried after 3 s and delivered.
func TestTokenExpiryEndsTheRetries(t *testing.T) {
	sts := newFakeSTS(t)
	var hits atomic.Int64
	refusing := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"count":0}`))
	}))
	t.Cleanup(refusing.Close)
	h := newBrokerHarness(t, true, func(c *Config) {
		c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())}
		c.AllowedHosts = append(c.AllowedHosts, refusing.Listener.Addr().String())
		c.Timeout = time.Second
		c.Retry.MaxBackoff = 5 * time.Second
	})
	h.secrets.Set(URLSecretName(tenantA, readCap), []byte(refusing.URL+"/agp/execute"))

	sts.set(http.StatusOK, tokenAnswerJSON(stsToken, func(m map[string]any) { m["expires_in"] = 2 }))
	assertErrorV1(t, h.invoke(t, "expiry-short"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if hits.Load() != 1 || len(h.clock.Sleeps()) != 0 || !strings.Contains(h.logs.String(), `"reason":"credential_expired"`) {
		t.Fatalf("a token of 2 s: %d callbacks, waits %v", hits.Load(), h.clock.Sleeps())
	}
	if got := lastRecordOf(t, h); got.Outcome != "failed" || got.Decision.Stage != toolgw.StageExecutor || got.Decision.CredentialMode != decisionlog.CredentialModeTokenExchange {
		t.Fatalf("last row %s stage %s mode %q", got.Outcome, got.Decision.Stage, got.Decision.CredentialMode)
	}

	hits.Store(0)
	sts.set(http.StatusOK, tokenAnswerJSON(stsToken, nil))
	if rec := h.invoke(t, "expiry-long"); rec.Code != http.StatusOK || hits.Load() != 2 {
		t.Fatalf("a token of 60 s: %d after %d callbacks", rec.Code, hits.Load())
	}
	if sleeps := h.clock.Sleeps(); len(sleeps) != 1 || sleeps[0] != 3*time.Second {
		t.Fatalf("waits %v, want one of 3s", sleeps)
	}
}

// TestTokenExchangeConcurrentCalls (F23): eight live calls at once, each with its own arguments, get eight
// exchanges with eight distinct jti, each assertion bound to its own call's arguments, and each callback
// carries the token its own exchange returned; no response holds a token.
func TestTokenExchangeConcurrentCalls(t *testing.T) {
	sts := newFakeSTS(t)
	sts.update(func(s *fakeSTS) { s.distinct = true })
	h := newBrokerHarness(t, true, func(c *Config) { c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())} })
	const calls = 8
	bodies := make([][]byte, calls)
	for i := range bodies {
		raw, err := json.Marshal(map[string]any{"envelope": envelopeDoc(readCap, fmt.Sprintf("parallel-%d", i)), "tool_version": 1,
			"arguments": map[string]any{"dataset": fmt.Sprintf("tickets-%d", i), "limit": i + 1}, "dry_run": false})
		if err != nil {
			t.Fatal(err)
		}
		bodies[i] = raw
	}
	recs := make([]*httptest.ResponseRecorder, calls)
	var wg sync.WaitGroup
	for i := range recs {
		recs[i] = httptest.NewRecorder()
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h.gw.ServeHTTP(recs[i], httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(bodies[i])))
		}(i)
	}
	wg.Wait()
	for i, rec := range recs {
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), stsToken) {
			t.Fatalf("call %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	seen := sts.requests()
	if len(seen) != calls {
		t.Fatalf("token service requests = %d, want %d", len(seen), calls)
	}
	minted, jtis := map[string]string{}, map[string]bool{}
	for _, r := range seen {
		claims := verifyAssertion(t, r.form.Get("subject_token"), stsSubjectKey)
		jti, _ := claims["jti"].(string)
		digest, _ := claims["args_sha256"].(string)
		jtis[jti], minted[digest] = true, r.token
	}
	delivered := map[string]string{}
	for n := 0; n < calls; n++ {
		_, credential, arguments := callbackCredential(t, h, n)
		digest := sha256.Sum256(arguments)
		delivered[hex.EncodeToString(digest[:])] = credential.AccessToken
	}
	tokens := map[string]bool{}
	for digest, token := range delivered {
		if minted[digest] != token {
			t.Fatal("a callback carries a token minted for another call's arguments")
		}
		tokens[token] = true
	}
	if len(jtis) != calls || len(minted) != calls || len(delivered) != calls || len(tokens) != calls {
		t.Fatalf("%d jti, %d assertion digests, %d callback digests, %d tokens; want %d each", len(jtis), len(minted), len(delivered), len(tokens), calls)
	}
	if n := credentialCount(t, h.metrics, decisionlog.CredentialModeTokenExchange, "minted"); n != calls {
		t.Fatalf("minted token_exchange = %v", n)
	}
}

// TestMintedCredentialNeverOverPlainHTTP (F8): in the local plain-HTTP mode a token_exchange tool whose executor
// URL is http:// is refused before anything is minted or sent, and counted as a failed token_exchange
// credential; a static tool still reaches it.
func TestMintedCredentialNeverOverPlainHTTP(t *testing.T) {
	sts := newFakeSTS(t)
	reg := prometheus.NewRegistry()
	h, plain := plainHarness(t, func(c *Config, p *plainExecutor) {
		plainLocal(c, p)
		c.Credentials = []CredentialEntry{tokenEntry(sts.endpoint())}
		c.Registerer = reg
	})
	assertErrorV1(t, h.invoke(t, "plain-exchange"), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if len(sts.requests()) != 0 || plain.raw.Load() != 0 || !strings.Contains(h.logs.String(), `"reason":"credential_needs_https"`) {
		t.Fatalf("a token_exchange call over plain HTTP: token service asked %d times, executor hit %d times", len(sts.requests()), plain.raw.Load())
	}
	if failed, minted := credentialCount(t, reg, decisionlog.CredentialModeTokenExchange, "failed"), credentialCount(t, reg, decisionlog.CredentialModeTokenExchange, "minted"); failed != 1 || minted != 0 {
		t.Fatalf("token_exchange failed %v minted %v, want 1 and 0", failed, minted)
	}
	static, plainStatic := plainHarness(t, plainLocal)
	if rec := static.invoke(t, "plain-static"); rec.Code != http.StatusOK || plainStatic.sideEffects.Load() != 1 {
		t.Fatalf("a static call over plain HTTP = %d", rec.Code)
	}
}

// TestStaticCredentialIsStanding (F9): a tool with no entry, or a static entry, gets the static credential
// {"mode":"static","standing":true} and nothing else (no token service is asked), and its allowed row records
// static; a dry run reaches no executor and records no mode. Another tenant's token_exchange entry makes no
// call of this tenant a token exchange.
func TestStaticCredentialIsStanding(t *testing.T) {
	sts := newFakeSTS(t)
	for name, entries := range map[string][]CredentialEntry{
		"no entry":     nil,
		"static entry": {{TenantID: tenantA, Capability: readCap, Mode: decisionlog.CredentialModeStatic}},
	} {
		h := newBrokerHarness(t, true, func(c *Config) { c.Credentials = entries })
		if rec := h.invoke(t, "static-1"); rec.Code != http.StatusOK {
			t.Fatalf("%s: invoke = %d", name, rec.Code)
		}
		raw, _, _ := callbackCredential(t, h, 0)
		if string(raw) != `{"mode":"static","standing":true}` {
			t.Fatalf("%s: callback credential %s", name, raw)
		}
		if got := lastAllowed(t, h).Decision.CredentialMode; got != decisionlog.CredentialModeStatic {
			t.Fatalf("%s: allowed row credential mode %q", name, got)
		}
		if n := credentialCount(t, h.metrics, decisionlog.CredentialModeStatic, "minted"); n != 1 {
			t.Fatalf("%s: minted static = %v", name, n)
		}
		if rec := invokeGW(t, h.gw, readCap, "static-dry", readArgs, true); rec.Code != http.StatusOK {
			t.Fatalf("%s: dry run = %d", name, rec.Code)
		}
		if got := lastAllowed(t, h); !got.DryRun || got.Decision.CredentialMode != "" {
			t.Fatalf("%s: dry run row dry %v mode %q", name, got.DryRun, got.Decision.CredentialMode)
		}
	}
	b, err := newBroker([]CredentialEntry{tokenEntry(sts.endpoint())}, sts.server.Client(), newFakeClock(time.Now()), bytes.NewReader(nil), time.Minute, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	other := toolgw.Call{TenantID: tenantB, Capability: readCap, ActionID: actionID, IdempotencyKey: "static-b"}
	credential, err := b.Mint(context.Background(), other)
	if mode := b.Mode(other); mode != decisionlog.CredentialModeStatic || err != nil || credentialJSON(t, credential) != `{"mode":"static","standing":true}` {
		t.Fatalf("tenant B with only tenant A's entry: mode %q credential %s (%v)", mode, credentialJSON(t, credential), err)
	}
	if len(sts.requests()) != 0 {
		t.Fatal("a static tool asked the token service")
	}
}

// TestCredentialsConfiguration (F10): the configuration is strict: one object of known members, valid entries,
// each tool once, no dynamic_secret entry with token fields or without its secret_path (
// TestDynamicSecretConfiguration), an https token endpoint with no user, query or fragment; New and the
// environment refuse what ParseCredentials refuses; the mint TTL stays within [1s, 5m].
func TestCredentialsConfiguration(t *testing.T) {
	good := `{"tools":[{"tenant_id":"` + tenantA + `","capability":"dataset.read","mode":"token_exchange","token_endpoint":"https://sts.example.test:8443/oauth2/token",` +
		`"client_id":"tool-gw","audience":"https://tickets.example.test","scope":"tickets.read tickets.list"},` +
		`{"tenant_id":"` + tenantB + `","capability":"dataset.read","mode":"static"}]}`
	entries, err := ParseCredentials([]byte(good))
	if err != nil || len(entries) != 2 || entries[0].Mode != decisionlog.CredentialModeTokenExchange || entries[1].Mode != decisionlog.CredentialModeStatic {
		t.Fatalf("valid configuration: %v %+v", err, entries)
	}
	entry := func(mutate func(map[string]any)) string {
		e := map[string]any{"tenant_id": tenantA, "capability": "dataset.read", "mode": "token_exchange", "token_endpoint": "https://sts.example.test/token",
			"client_id": "tool-gw", "audience": "api://tickets", "scope": "tickets.read"}
		mutate(e)
		raw, _ := json.Marshal(map[string]any{"tools": []any{e}})
		return string(raw)
	}
	bad := map[string]string{
		"not an object":       `[]`,
		"unknown member":      `{"tools":[],"extra":1}`,
		"data after":          `{"tools":[]} {}`,
		"unknown entry field": entry(func(m map[string]any) { m["client_secret"] = "x" }),
		"repeated tool":       `{"tools":[` + strings.TrimSuffix(strings.TrimPrefix(entry(func(map[string]any) {}), `{"tools":[`), `]}`) + `,` + strings.TrimSuffix(strings.TrimPrefix(entry(func(map[string]any) {}), `{"tools":[`), `]}`) + `]}`,
		"dynamic secret":      entry(func(m map[string]any) { m["mode"] = "dynamic_secret" }),
		"unknown mode":        entry(func(m map[string]any) { m["mode"] = "standing" }),
		"bad tenant":          entry(func(m map[string]any) { m["tenant_id"] = "tenant-a" }),
		"bad capability":      entry(func(m map[string]any) { m["capability"] = "../etc" }),
		"http endpoint":       entry(func(m map[string]any) { m["token_endpoint"] = "http://sts.example.test/token" }),
		"endpoint with user":  entry(func(m map[string]any) { m["token_endpoint"] = "https://u:p@sts.example.test/token" }),
		"endpoint with query": entry(func(m map[string]any) { m["token_endpoint"] = "https://sts.example.test/token?x=1" }),
		"endpoint fragment":   entry(func(m map[string]any) { m["token_endpoint"] = "https://sts.example.test/token#f" }),
		"no endpoint":         entry(func(m map[string]any) { delete(m, "token_endpoint") }),
		"bad client id":       entry(func(m map[string]any) { m["client_id"] = "tool gw" }),
		"no client id":        entry(func(m map[string]any) { delete(m, "client_id") }),
		"no audience":         entry(func(m map[string]any) { delete(m, "audience") }),
		"audience with space": entry(func(m map[string]any) { m["audience"] = "api tickets" }),
		"long audience":       entry(func(m map[string]any) { m["audience"] = strings.Repeat("a", maxCredentialField+1) }),
		"scope double space":  entry(func(m map[string]any) { m["scope"] = "a  b" }),
		"scope with quote":    entry(func(m map[string]any) { m["scope"] = `a"b` }),
		"static with fields":  entry(func(m map[string]any) { m["mode"] = "static" }),
	}
	for name, raw := range bad {
		if _, err := ParseCredentials([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	many := make([]CredentialEntry, maxCredentialEntries+1)
	for i := range many {
		many[i] = CredentialEntry{TenantID: tenantA, Capability: fmt.Sprintf("dataset.t%d", i), Mode: decisionlog.CredentialModeStatic}
	}
	if err = checkEntries(many); err == nil {
		t.Error("more than the most entries accepted")
	}
	if err = checkEntries(many[:maxCredentialEntries]); err != nil {
		t.Errorf("the most entries refused: %v", err)
	}
	base := Config{AllowedHosts: []string{"executor.example.com:443"}, Timeout: time.Second,
		Retry:   RetryPolicy{MaxAttempts: 1, BaseBackoff: 10 * time.Millisecond, MaxBackoff: 10 * time.Millisecond, MaxElapsed: time.Second},
		Breaker: BreakerConfig{FailureThreshold: 1, Cooldown: time.Second}}
	for _, ttl := range []time.Duration{500 * time.Millisecond, MaxMintTTL + time.Second, -time.Second} {
		cfg := base
		cfg.MintTTL = ttl
		if _, err = New(cfg); err == nil {
			t.Errorf("mint ttl %v accepted", ttl)
		}
	}
	cfg := base
	cfg.Credentials = []CredentialEntry{{TenantID: tenantA, Capability: readCap, Mode: decisionlog.CredentialModeDynamicSecret}}
	if _, err = New(cfg); err == nil {
		t.Error("New accepted a dynamic_secret entry with no secret_path")
	}

	env := map[string]string{"AGP_TOOLS_ENABLED": "true", EnvAllowedHosts: "executor.example.com:443", EnvBroker: good}
	getenv := func(k string) string { return env[k] }
	if got, ok, err := configFromEnv(getenv); err != nil || !ok || len(got.Credentials) != 2 || got.MintTTL != DefaultMintTTL {
		t.Fatalf("credentials from the environment: %v %v %+v", ok, err, got.Credentials)
	}
	env[EnvBroker] = bad["dynamic secret"]
	if _, _, err = configFromEnv(getenv); err == nil {
		t.Fatal("an invalid credentials value was accepted")
	}
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err = os.WriteFile(path, []byte(good+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	delete(env, EnvBroker)
	env[EnvBroker+"_FILE"] = path
	if got, ok, err := configFromEnv(getenv); err != nil || !ok || len(got.Credentials) != 2 {
		t.Fatalf("credentials from a file: %v %v", ok, err)
	}
	env[EnvBroker] = good
	if _, _, err = configFromEnv(getenv); err == nil {
		t.Fatal("both the value and the file were accepted")
	}
}

// TestCredentialRedacts (F11): a minted credential prints and logs its mode and standing flag only; only its
// JSON encoding (the callback body) holds the token. A CredentialError carries its reason only.
func TestCredentialRedacts(t *testing.T) {
	expires := time.Unix(1790000000, 0).UTC()
	c := Credential{Mode: decisionlog.CredentialModeTokenExchange, AccessToken: stsToken, TokenType: "Bearer", Audience: stsAudience, Scope: stsScope, ExpiresAt: &expires}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("credential", "c", c)
	printed := fmt.Sprintf("%v %+v %#v %s %q %x %d", c, c, c, c, c, c, c) + fmt.Sprint(c) + fmt.Sprintln(&c) + logged.String()
	if strings.Contains(printed, stsToken) || !strings.Contains(printed, "token_exchange") {
		t.Fatalf("credential printed as %s", printed)
	}
	if !strings.Contains(credentialJSON(t, c), stsToken) {
		t.Fatal("the callback encoding lost the token")
	}
	err := credentialFailure("sts_refused", ErrCredentialRefused)
	if err.Error() != "webhook: credential sts_refused" || !errors.Is(err, ErrCredentialRefused) {
		t.Fatalf("credential error %q", err)
	}
}

// TestSubjectAssertionNamesTheActor (F2): the assertion names the actors the delegation check proved as nested
// RFC 8693 act claims, the current actor outermost: an agent acting through another agent names both; a user or
// a service calling for the root user is the one actor; a user acting for themselves has none. The digest
// covers the arguments exactly as the callback body encodes them (compact, HTML escaped).
func TestSubjectAssertionNamesTheActor(t *testing.T) {
	const (
		agent   = "01999999-0000-7000-8000-0000000000e7"
		grantor = "01999999-0000-7000-8000-0000000000e8"
		caller  = "01999999-0000-7000-8000-0000000000ab"
	)
	clock := newFakeClock(time.Unix(1790000000, 0).UTC())
	b, err := newBroker(nil, http.DefaultClient, clock, bytes.NewReader(make([]byte, 3*16)), time.Minute, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	args := json.RawMessage(`{ "dataset": "<support>", "limit": 3 }`)
	entry := tokenEntry("https://sts.example.test/token")
	call := toolgw.Call{TenantID: tenantA, Capability: readCap, ToolVersion: 4, ActionID: actionID, AgentID: agent, Arguments: args}
	token, err := b.subjectAssertion(call, entry, principalA, []string{agent, grantor}, stsSubjectKey, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	claims := verifyAssertion(t, token, stsSubjectKey)
	sent, _ := json.Marshal(callbackBody{Arguments: args})
	var member struct {
		Arguments json.RawMessage `json:"arguments"`
	}
	if err = json.Unmarshal(sent, &member); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(member.Arguments)
	outer, _ := claims["act"].(map[string]any)
	inner, _ := outer["act"].(map[string]any)
	if outer["sub"] != agent || inner["sub"] != grantor || inner["act"] != nil || claims["sub"] != principalA || claims["tool_version"] != json.Number("4") ||
		claims["jti"] != strings.Repeat("0", 32) || claims["args_sha256"] != hex.EncodeToString(digest[:]) {
		t.Fatalf("claims %v", claims)
	}
	// A user or a service calling for the root user (no agent): the caller is the one actor.
	call.AgentID = ""
	if token, err = b.subjectAssertion(call, entry, principalA, []string{caller}, stsSubjectKey, clock.Now()); err != nil {
		t.Fatal(err)
	}
	claims = verifyAssertion(t, token, stsSubjectKey)
	if outer, _ = claims["act"].(map[string]any); outer["sub"] != caller || outer["act"] != nil {
		t.Fatalf("a user or service caller: act %v", claims["act"])
	}
	// A user acting for themselves: no act claim.
	if token, err = b.subjectAssertion(call, entry, principalA, nil, stsSubjectKey, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if claims = verifyAssertion(t, token, stsSubjectKey); claims["act"] != nil {
		t.Fatalf("a user for themselves: act %v", claims["act"])
	}
	if _, err = b.subjectAssertion(call, entry, principalA, nil, stsSubjectKey, clock.Now()); err == nil {
		t.Fatal("an assertion was signed without randomness")
	}
}
