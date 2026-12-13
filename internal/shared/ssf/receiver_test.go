package ssf

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// fakeIssuers is a directory of fixed registrations.
type fakeIssuers struct {
	regs      map[[2]string]wim.TrustedIssuer
	keys      map[string]jwks.Set
	lookupErr error
	keysErr   error
}

func (f *fakeIssuers) Lookup(issuer, audience string) (wim.TrustedIssuer, error) {
	if f.lookupErr != nil {
		return wim.TrustedIssuer{}, f.lookupErr
	}
	reg, ok := f.regs[[2]string{issuer, audience}]
	if !ok {
		return wim.TrustedIssuer{}, wim.ErrWrongIssuer
	}
	return reg, nil
}

// Keys answers as the directory does: the registration's set, whether or not it holds kid.
func (f *fakeIssuers) Keys(reg wim.TrustedIssuer, _ string) (jwks.Set, error) {
	if f.keysErr != nil {
		return jwks.Set{}, f.keysErr
	}
	set, ok := f.keys[reg.ID]
	if !ok {
		return jwks.Set{}, wim.ErrIssuerUnavailable
	}
	return set, nil
}

// engaged is one call of fakeKills.
type engaged struct {
	tenant string
	actor  kill.Actor
	in     kill.EngageInput
}

// fakeKills records engages; a key it has engaged before answers created=false, as the kill service
// does. held maps an agent to its live receiver kill; gate, when set, holds every Engage until closed,
// after a send on entered.
type fakeKills struct {
	mu      sync.Mutex
	calls   []engaged
	seen    map[string]bool
	created bool
	err     error
	scope   kill.Scope
	held    map[string]string
	heldErr error
	gate    chan struct{}
	entered chan struct{}
}

func (f *fakeKills) Engage(_ context.Context, tenantID string, actor kill.Actor, in kill.EngageInput) (kill.KillRecord, bool, error) {
	f.mu.Lock()
	f.calls = append(f.calls, engaged{tenant: tenantID, actor: actor, in: in})
	gate, entered := f.gate, f.entered
	f.mu.Unlock()
	if gate != nil {
		entered <- struct{}{}
		<-gate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return kill.KillRecord{}, false, f.err
	}
	scope := f.scope
	if scope == "" {
		scope = kill.Scope(*in.Scope)
	}
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	created := f.created && !f.seen[actor.IdempotencyKey]
	f.seen[actor.IdempotencyKey] = true
	return kill.KillRecord{TenantID: tenantID, Scope: scope, ScopeID: *in.ScopeID, Reason: *in.Reason}, created, nil
}

func (f *fakeKills) Held(_ context.Context, _, agentID string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.heldErr != nil {
		return "", false, f.heldErr
	}
	id, ok := f.held[agentID]
	return id, ok, nil
}

type receipt struct {
	tenant  string
	payload map[string]string
}

type fakeReceipts struct {
	mu   sync.Mutex
	rows []receipt
	err  error
}

func (f *fakeReceipts) Append(_ context.Context, tenantID string, payload map[string]string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.rows = append(f.rows, receipt{tenant: tenantID, payload: payload})
	return nil
}

type rig struct {
	t        *testing.T
	signer   *signer
	issuers  *fakeIssuers
	kills    *fakeKills
	receipts *fakeReceipts
	reg      *prometheus.Registry
	logs     *bytes.Buffer
	now      time.Time
	clock    func() time.Time
	recv     *Receiver
	handler  http.Handler
}

// newRig: registration A (tenant A, tSub -> agent A) signs with the rig's key; registration B (tenant
// B, another audience, tSub -> agent B) with another key.
func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, signer: newSigner(t, tKid), kills: &fakeKills{created: true}, receipts: &fakeReceipts{},
		reg: prometheus.NewRegistry(), logs: &bytes.Buffer{}, now: time.Now().Truncate(time.Second)}
	other := newSigner(t, tKid)
	r.issuers = &fakeIssuers{
		regs: map[[2]string]wim.TrustedIssuer{
			{tIssuer, tAudience}:       {ID: tRegA, TenantID: tTenantA, Issuer: tIssuer, Audience: tAudience, Subjects: map[string]string{tSub: tAgentA}},
			{tIssuer, "tool-gw:other"}: {ID: tRegB, TenantID: tTenantB, Issuer: tIssuer, Audience: "tool-gw:other", Subjects: map[string]string{tSub: tAgentB}},
		},
		keys: map[string]jwks.Set{tRegA: r.signer.set, tRegB: other.set},
	}
	r.clock = func() time.Time { return r.now }
	recv, err := New(Config{Issuers: r.issuers, Kills: r.kills, Receipts: r.receipts, Registerer: r.reg, Now: r.clock,
		Logger: slog.New(slog.NewJSONHandler(r.logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	r.recv, r.handler = recv, NewHandler(recv)
	return r
}

func (r *rig) post(contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/ssf/events", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)
	return rec
}

func (r *rig) send(claims map[string]any) *httptest.ResponseRecorder {
	return r.post(secEventType, r.signer.sign(r.t, r.signer.header(), claims))
}

func (r *rig) count(result Result) float64 {
	return counterValue(r.t, r.recv.sets.WithLabelValues(string(result)))
}

// lastLog is the last JSON log line.
func (r *rig) lastLog() map[string]any {
	r.t.Helper()
	lines := strings.Split(strings.TrimSpace(r.logs.String()), "\n")
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &line); err != nil {
		r.t.Fatalf("last log line %q: %v", lines[len(lines)-1], err)
	}
	return line
}

// counterValue reads a counter without prometheus/testutil (whose diff dependency is not in go.mod).
func counterValue(t testing.TB, c prometheus.Metric) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

func wantRFC8935(t *testing.T, rec *httptest.ResponseRecorder, code string) {
	t.Helper()
	var body map[string]string
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Content-Type") != "application/json" || json.Unmarshal(rec.Body.Bytes(), &body) != nil ||
		body["err"] != code || body["description"] == "" || len(body) != 2 {
		t.Fatalf("response = %d %q %s, want 400 {err: %s, description}", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String(), code)
	}
}

// signingInputOf is a compact SET's signed part (header.claims).
func signingInputOf(raw string) string { return raw[:strings.LastIndexByte(raw, '.')] }

// reencoded changes the spare low bit of the signature's last base64url character: the same signature
// bytes to a non-strict decoder, another SET text.
func reencoded(raw string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, raw[len(raw)-1])
	return raw[:len(raw)-1] + string(alphabet[i^1])
}

// highS replaces the ECDSA signature (r, s) by (r, n-s), which verifies as well.
func highS(t *testing.T, raw string) string {
	t.Helper()
	cut := strings.LastIndexByte(raw, '.')
	sig, err := base64.RawURLEncoding.DecodeString(raw[cut+1:])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature: %d bytes, %v", len(sig), err)
	}
	s := new(big.Int).Sub(elliptic.P256().Params().N, new(big.Int).SetBytes(sig[32:]))
	out := make([]byte, 64)
	copy(out, sig[:32])
	s.FillBytes(out[32:])
	return raw[:cut+1] + base64.RawURLEncoding.EncodeToString(out)
}

// TestReceiverEngagesAgentKill: a valid session-revoked SET engages an agent kill on the mapped agent of
// the registration's tenant, as ReceiverPrincipal with the SET's key, writes the receipt with its exact
// key set, and answers 202 with no body; a re-encoded or re-signed copy of the SET finds the same key
// (F5, F6, F9, F16).
func TestReceiverEngagesAgentKill(t *testing.T) {
	r := newRig(t)
	claims := with(claimsOf(r.now, "jti-engage"), "tenant_id", tTenantB) // a claim never chooses the tenant
	raw := r.signer.sign(t, r.signer.header(), claims)
	key := Key(tRegA, signingInputOf(raw))
	rec := r.post(secEventType+"; charset=utf-8", raw+"\n")
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("valid SET = %d %q %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	if len(r.kills.calls) != 1 {
		t.Fatalf("engages = %d, want 1", len(r.kills.calls))
	}
	call := r.kills.calls[0]
	if call.tenant != tTenantA || *call.in.Scope != "agent" || *call.in.ScopeID != tAgentA || *call.in.Reason != "ssf:caep.session-revoked" ||
		call.in.ExpiresAt != nil || call.in.TenantID != nil {
		t.Fatalf("engage = tenant %s %s/%s %q expires %v", call.tenant, *call.in.Scope, *call.in.ScopeID, *call.in.Reason, call.in.ExpiresAt)
	}
	if call.actor.PrincipalID != ReceiverPrincipal || call.actor.Role != "operator" || call.actor.IdempotencyKey != key ||
		len(call.actor.TraceID) != 32 || len(call.actor.SpanID) != 16 || strings.Trim(call.actor.TraceID, "0") == "" || call.actor.RequestID == "" {
		t.Fatalf("engage actor = %+v", call.actor)
	}
	if !kill.RoleMayEngage(call.actor.Role) {
		t.Fatal("the receiver's role may not engage")
	}
	if len(r.receipts.rows) != 1 || r.receipts.rows[0].tenant != tTenantA {
		t.Fatalf("receipts = %+v", r.receipts.rows)
	}
	got := r.receipts.rows[0].payload
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if want := []string{"event", "jti_sha256", "kill_id_sha256", "result", "set_sha256", "trusted_issuer_id_sha256"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("receipt keys = %v, want %v", keys, want)
	}
	if got["event"] != "caep.session-revoked" || got["result"] != "engaged" || got["jti_sha256"] != digest("jti-engage") ||
		got["set_sha256"] != digest(signingInputOf(raw)) || got["trusted_issuer_id_sha256"] != digest(tRegA) ||
		got["kill_id_sha256"] != kill.IDDigest(kill.KillID(tTenantA, key)) {
		t.Fatalf("receipt = %v", got)
	}
	if r.count(ResultEngaged) != 1 {
		t.Fatalf("engaged = %v", r.count(ResultEngaged))
	}
	// The signature segment is malleable (spare base64url bits; ECDSA's (r, n-s)): each copy verifies and
	// finds the first kill.
	variants := []string{reencoded(raw), highS(t, raw)}
	for i, variant := range variants {
		if variant == raw {
			t.Fatalf("variant %d is the SET itself", i)
		}
		if rec := r.post(secEventType, variant); rec.Code != http.StatusAccepted || len(r.kills.calls) != 2+i ||
			r.kills.calls[1+i].actor.IdempotencyKey != key || r.receipts.rows[1+i].payload["result"] != "replayed" {
			t.Fatalf("variant %d = %d %s, engages %d", i, rec.Code, rec.Body.String(), len(r.kills.calls))
		}
	}
	if r.count(ResultReplayed) != 2 || r.count(ResultEngaged) != 1 {
		t.Fatalf("replayed = %v, engaged = %v", r.count(ResultReplayed), r.count(ResultEngaged))
	}
	for _, leak := range append(variants, raw, "jti-engage", tSub, tAgentA, tTenantA, tIssuer, key, kill.KillID(tTenantA, key)) {
		if strings.Contains(r.logs.String(), leak) {
			t.Fatalf("a log line carries %q: %s", leak, r.logs.String())
		}
	}
	if !strings.Contains(r.logs.String(), `"msg":"ssf.kill_engaged"`) {
		t.Fatalf("no ssf.kill_engaged line: %s", r.logs.String())
	}
}

// TestReceiverRefusals: what is refused, with which status, code and logged reason, engaging and
// receipting nothing (F1, F2, F7, F8, F21).
func TestReceiverRefusals(t *testing.T) {
	r := newRig(t)
	other := newSigner(t, tKid)
	good := claimsOf(r.now, "jti-refused")
	goodRaw := r.signer.sign(t, r.signer.header(), good)
	cases := []struct {
		name        string
		contentType string
		body        string
		want        *refusal
	}{
		{"content type json", "application/json", goodRaw, errContentType},
		{"no content type", "", goodRaw, errContentType},
		{"empty body", secEventType, "  ", errBody},
		{"valid SET over 16 KiB", secEventType, r.signer.sign(t, r.signer.header(), with(good, "pad", strings.Repeat("p", MaxBody))), errBody},
		{"body of exactly 16 KiB", secEventType, strings.Repeat("x", MaxBody), errMalformed},
		{"not a JWS", secEventType, "not-a-set", errMalformed},
		{"typ JWT", secEventType, r.signer.sign(t, with(r.signer.header(), "typ", "JWT"), good), errType},
		{"alg HS256", secEventType, r.signer.sign(t, with(r.signer.header(), "alg", "HS256"), good), errAlg},
		{"no jti", secEventType, r.signer.sign(t, r.signer.header(), with(good, "jti", nil)), errClaims},
		{"stale", secEventType, r.signer.sign(t, r.signer.header(), with(good, "iat", r.now.Add(-MaxAge-time.Minute).Unix())), errStale},
		{"future", secEventType, r.signer.sign(t, r.signer.header(), with(good, "iat", r.now.Add(2*ClockSkew).Unix())), errStale},
		{"unknown issuer", secEventType, r.signer.sign(t, r.signer.header(), with(good, "iss", "https://idp.example.org/unknown")), errNoRegistration},
		{"unknown audience", secEventType, r.signer.sign(t, r.signer.header(), with(good, "aud", "tool-gw:unknown")), errNoRegistration},
		{"another key, same kid", secEventType, other.sign(t, other.header(), good), errSignature},
		{"B's audience signed by A's key", secEventType, r.signer.sign(t, r.signer.header(), with(good, "aud", "tool-gw:other")), errSignature},
		{"tampered claims", secEventType, tamper(goodRaw), errSignature},
		{"verification event, another key", secEventType, other.sign(t, other.header(), with(with(good, "sub_id", nil), "events", map[string]any{EventVerification: map[string]any{"state": "s1"}})), errSignature},
		{"revoking without subject", secEventType, r.signer.sign(t, r.signer.header(), with(good, "sub_id", nil)), errNoSubject},
	}
	var unknownIssuer, badSignature string
	for _, c := range cases {
		rec := r.post(c.contentType, c.body)
		wantRFC8935(t, rec, string(c.want.result))
		if !strings.Contains(rec.Body.String(), c.want.description) {
			t.Fatalf("%s: body %s, want the description %q", c.name, rec.Body.String(), c.want.description)
		}
		if line := r.lastLog(); line["msg"] != "ssf.set_refused" || line["result"] != string(c.want.result) || line["reason"] != c.want.reason {
			t.Fatalf("%s: log %v, want ssf.set_refused %s %s", c.name, line, c.want.result, c.want.reason)
		}
		switch c.name {
		case "unknown issuer":
			unknownIssuer = rec.Body.String()
		case "another key, same kid":
			badSignature = rec.Body.String()
		}
	}
	if unknownIssuer != badSignature {
		t.Fatalf("an unknown issuer (%s) and a bad signature (%s) answer differently", unknownIssuer, badSignature)
	}
	if len(r.kills.calls) != 0 || len(r.receipts.rows) != 0 {
		t.Fatalf("refusals engaged %d, receipted %d", len(r.kills.calls), len(r.receipts.rows))
	}
	if r.count(ResultInvalidRequest) != 11 || r.count(ResultInvalidKey) != 7 {
		t.Fatalf("invalid_request = %v, invalid_key = %v", r.count(ResultInvalidRequest), r.count(ResultInvalidKey))
	}
	key := Key(tRegA, signingInputOf(goodRaw))
	for _, leak := range []string{goodRaw, "jti-refused", tSub, tAgentA, tTenantA, tIssuer, key, kill.KillID(tTenantA, key)} {
		if strings.Contains(r.logs.String(), leak) {
			t.Fatalf("a refusal log carries %q: %s", leak, r.logs.String())
		}
	}
}

// tamper flips the claims to another jti, keeping the signature.
func tamper(raw string) string {
	parts := strings.Split(raw, ".")
	return parts[0] + "." + b64(claimsOf(time.Now(), "jti-tampered")) + "." + parts[2]
}

// TestReceiverOutcomes: unmapped, ignored, verification, replayed, held and the 503 paths (F3, F4, F7, F9,
// F10, F18, F19).
func TestReceiverOutcomes(t *testing.T) {
	r := newRig(t)
	at := r.now
	send := func(claims map[string]any) int { return r.send(claims).Code }

	// 1. A subject the registration does not map: 202, nothing engaged or receipted (B maps it, A does not).
	unmapped := with(claimsOf(at, "jti-unmapped"), "sub_id", map[string]any{"format": "iss_sub", "iss": tIssuer, "sub": "repo:acme/other"})
	if code := send(unmapped); code != http.StatusAccepted || len(r.kills.calls) != 0 || len(r.receipts.rows) != 0 || r.count(ResultUnmapped) != 1 {
		t.Fatalf("unmapped = %d engages %d receipts %d", code, len(r.kills.calls), len(r.receipts.rows))
	}
	// 2. account-enabled on a mapped agent: 202 ignored, receipted, nothing restored or engaged.
	enabled := with(claimsOf(at, "jti-enabled"), "events", map[string]any{EventAccountEnabled: map[string]any{}})
	if code := send(enabled); code != http.StatusAccepted || len(r.kills.calls) != 0 || len(r.receipts.rows) != 1 ||
		r.receipts.rows[0].payload["result"] != "ignored" || r.receipts.rows[0].payload["event"] != "risc.account-enabled" ||
		r.receipts.rows[0].payload["kill_id_sha256"] != "" {
		t.Fatalf("account-enabled = %d engages %d receipts %+v", code, len(r.kills.calls), r.receipts.rows)
	}
	// 3. credential-change update: ignored; revoke: engaged.
	update := with(claimsOf(at, "jti-update"), "events", map[string]any{EventCredentialChange: map[string]any{"change_type": "update"}})
	if code := send(update); code != http.StatusAccepted || len(r.kills.calls) != 0 {
		t.Fatalf("credential-change update = %d engages %d", code, len(r.kills.calls))
	}
	revoke := with(claimsOf(at, "jti-revoke"), "events", map[string]any{EventCredentialChange: map[string]any{"change_type": "revoke"}})
	if code := send(revoke); code != http.StatusAccepted || len(r.kills.calls) != 1 || *r.kills.calls[0].in.Reason != "ssf:caep.credential-change" {
		t.Fatalf("credential-change revoke = %d engages %+v", code, r.kills.calls)
	}
	// 4. Each RISC revoking event, with the subject in the event's subject member (CAEP/RISC 1.0).
	for i, eventType := range []string{EventAccountDisabled, EventAccountPurged, EventCredentialCompromise, EventSessionsRevoked} {
		claims := with(claimsOf(at, "jti-risc-"+eventType), "sub_id", nil)
		claims["events"] = map[string]any{eventType: map[string]any{"subject": map[string]any{"format": "iss_sub", "iss": tIssuer, "sub": tSub}}}
		if code := send(claims); code != http.StatusAccepted || len(r.kills.calls) != 2+i || *r.kills.calls[1+i].in.ScopeID != tAgentA {
			t.Fatalf("%s = %d engages %d", eventType, code, len(r.kills.calls))
		}
	}
	// 5. Verification: no subject needed, receipted, nothing engaged.
	verify := with(with(claimsOf(at, "jti-verify"), "sub_id", nil), "events", map[string]any{EventVerification: map[string]any{"state": "s1"}})
	before := len(r.kills.calls)
	if code := send(verify); code != http.StatusAccepted || len(r.kills.calls) != before || r.count(ResultVerification) != 1 ||
		r.receipts.rows[len(r.receipts.rows)-1].payload["result"] != "verification" {
		t.Fatalf("verification = %d", code)
	}
	// 6. A replay (the kill service answers created=false) and a conflict are replayed, still receipted.
	r.kills.created = false
	if code := send(claimsOf(at, "jti-replayed")); code != http.StatusAccepted || r.receipts.rows[len(r.receipts.rows)-1].payload["result"] != "replayed" {
		t.Fatalf("replayed = %d", code)
	}
	r.kills.err = kill.ErrConflict
	if code := send(claimsOf(at, "jti-conflict")); code != http.StatusAccepted || r.count(ResultReplayed) != 2 {
		t.Fatalf("conflict = %d replayed %v", code, r.count(ResultReplayed))
	}
	// 7. The agent holds a live receiver kill: held, receipted against that kill, nothing engaged.
	const heldKill = "01999999-0000-7000-8000-0000000000c1"
	r.kills.err, r.kills.created, r.kills.held = nil, true, map[string]string{tAgentA: heldKill}
	before = len(r.kills.calls)
	if code := send(claimsOf(at, "jti-held")); code != http.StatusAccepted || len(r.kills.calls) != before || r.count(ResultHeld) != 1 ||
		r.receipts.rows[len(r.receipts.rows)-1].payload["result"] != "held" ||
		r.receipts.rows[len(r.receipts.rows)-1].payload["kill_id_sha256"] != kill.IDDigest(heldKill) {
		t.Fatalf("held = %d engages %d receipt %v", code, len(r.kills.calls)-before, r.receipts.rows[len(r.receipts.rows)-1].payload)
	}
	r.kills.held = nil
	// 8. Unavailable: the engage, the receipt, a kill of another scope, the directory, the keys, an unknown
	// kid of a registered pair and the held read.
	rows := len(r.receipts.rows)
	r.kills.err = kill.ErrUnavailable
	wantRetry := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" || rec.Body.Len() != 0 {
			t.Fatalf("%s = %d %q %s, want 503 Retry-After 5", name, rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
		}
	}
	wantRetry("engage unavailable", r.send(claimsOf(at, "jti-u1")))
	if len(r.receipts.rows) != rows {
		t.Fatal("a failed engage was receipted")
	}
	r.kills.err, r.kills.scope = nil, kill.ScopeTenant
	wantRetry("another scope engaged", r.send(claimsOf(at, "jti-u2")))
	r.kills.scope = ""
	r.receipts.err = errors.New("audit down")
	wantRetry("receipt failed", r.send(claimsOf(at, "jti-u3")))
	r.receipts.err = nil
	r.issuers.lookupErr = wim.ErrIssuerUnavailable
	wantRetry("directory unavailable", r.send(claimsOf(at, "jti-u4")))
	r.issuers.lookupErr, r.issuers.keysErr = nil, wim.ErrIssuerUnavailable
	wantRetry("keys unavailable", r.send(claimsOf(at, "jti-u5")))
	r.issuers.keysErr = nil
	rotated := newSigner(t, "ssf-key-rotated") // a key the registration's set does not hold yet
	wantRetry("unknown kid", r.post(secEventType, rotated.sign(t, rotated.header(), claimsOf(at, "jti-u6"))))
	r.kills.heldErr = kill.ErrUnavailable
	wantRetry("held read unavailable", r.send(claimsOf(at, "jti-u7")))
	r.kills.heldErr = nil
	for _, stage := range []string{"engage", "engaged_scope", "receipt", "directory", "keys", "kid", "held_read"} {
		if !strings.Contains(r.logs.String(), `"stage":"`+stage+`"`) {
			t.Fatalf("no ssf.receiver_unavailable line of stage %s: %s", stage, r.logs.String())
		}
	}
	if r.count(ResultUnavailable) != 7 {
		t.Fatalf("unavailable = %v", r.count(ResultUnavailable))
	}
}

// TestReceiverTenancy: (iss, aud) selects the registration and so the tenant; the same sub under
// registration B engages B's agent in tenant B only (F6).
func TestReceiverTenancy(t *testing.T) {
	r := newRig(t)
	b := newSigner(t, tKid)
	r.issuers.keys[tRegB] = b.set
	raw := b.sign(t, b.header(), with(claimsOf(r.now, "jti-b"), "aud", "tool-gw:other"))
	if rec := r.post(secEventType, raw); rec.Code != http.StatusAccepted {
		t.Fatalf("B's SET = %d %s", rec.Code, rec.Body.String())
	}
	if len(r.kills.calls) != 1 || r.kills.calls[0].tenant != tTenantB || *r.kills.calls[0].in.ScopeID != tAgentB ||
		r.kills.calls[0].actor.IdempotencyKey != Key(tRegB, signingInputOf(raw)) || r.receipts.rows[0].tenant != tTenantB {
		t.Fatalf("B's SET engaged %+v receipted %+v", r.kills.calls, r.receipts.rows)
	}
}

// TestReceiverRateLimits: no bucket gates a request before its signature, so junk never delays a signed
// SET; the global bucket budgets the refusal log (GlobalBurst lines, the rest counted only); each
// registration's bucket meters its verified SETs (IssuerBurst, then 429, while another registration still
// passes), refilled by the clock (F11).
func TestReceiverRateLimits(t *testing.T) {
	r := newRig(t)
	const junk = GlobalBurst + 50
	for i := 0; i < junk; i++ {
		if rec := r.post("text/plain", "x"); rec.Code != http.StatusBadRequest {
			t.Fatalf("junk request %d = %d", i, rec.Code)
		}
	}
	if n := strings.Count(r.logs.String(), `"msg":"ssf.set_refused"`); n != GlobalBurst || r.count(ResultInvalidRequest) != junk {
		t.Fatalf("ssf.set_refused lines = %d (want %d), invalid_request = %v (want %d)", n, GlobalBurst, r.count(ResultInvalidRequest), junk)
	}
	// Badly signed SETs naming registration A (its iss, aud and kid, another key) are refused before A's
	// bucket: the IssuerBurst verified SETs below all still pass.
	forged := newSigner(t, tKid)
	for i := 0; i < IssuerBurst+50; i++ {
		rec := r.post(secEventType, forged.sign(t, forged.header(), claimsOf(r.now, fmt.Sprintf("jti-forged-%d", i))))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), string(ResultInvalidKey)) {
			t.Fatalf("badly signed SET %d of A = %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if r.count(ResultInvalidKey) != IssuerBurst+50 || len(r.kills.calls) != 0 {
		t.Fatalf("invalid_key = %v (want %d), engages %d", r.count(ResultInvalidKey), IssuerBurst+50, len(r.kills.calls))
	}
	b := newSigner(t, tKid)
	r.issuers.keys[tRegB] = b.set
	signedB := func(jti string) string {
		return b.sign(t, b.header(), with(claimsOf(r.now, jti), "aud", "tool-gw:other"))
	}
	for i := 0; i < IssuerBurst; i++ {
		if rec := r.send(claimsOf(r.now, "jti-a")); rec.Code != http.StatusAccepted {
			t.Fatalf("verified SET %d of A after the junk = %d", i, rec.Code)
		}
	}
	if rec := r.post(secEventType, signedB("jti-b1")); rec.Code != http.StatusAccepted {
		t.Fatalf("B's SET after the junk = %d", rec.Code)
	}
	rec := r.send(claimsOf(r.now, "jti-a"))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" || len(r.kills.calls) != IssuerBurst+1 {
		t.Fatalf("over A's burst = %d %q, engages %d", rec.Code, rec.Header().Get("Retry-After"), len(r.kills.calls))
	}
	if rec = r.post(secEventType, signedB("jti-b2")); rec.Code != http.StatusAccepted {
		t.Fatalf("registration B while A is limited = %d", rec.Code)
	}
	r.now = r.now.Add(time.Second)
	for i := 0; i < IssuerRate; i++ {
		if rec = r.send(claimsOf(r.now, "jti-a")); rec.Code != http.StatusAccepted {
			t.Fatalf("refilled SET %d = %d", i, rec.Code)
		}
	}
	if rec = r.send(claimsOf(r.now, "jti-a")); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the refill = %d", rec.Code)
	}
	if r.count(ResultRateLimited) != 2 {
		t.Fatalf("rate_limited = %v", r.count(ResultRateLimited))
	}
}

// TestReceiverInFlightBound: with MaxInFlight verified SETs held in the kill service, one more answers 503
// (stage busy) without reaching it; the held ones then complete (F20).
func TestReceiverInFlightBound(t *testing.T) {
	r := newRig(t)
	gate := make(chan struct{})
	r.kills.gate, r.kills.entered = gate, make(chan struct{}, MaxInFlight+1)
	release := sync.OnceFunc(func() { close(gate) })
	defer release()
	codes := make(chan int, MaxInFlight)
	for i := 0; i < MaxInFlight; i++ {
		raw := r.signer.sign(t, r.signer.header(), claimsOf(r.now, fmt.Sprintf("jti-busy-%d", i)))
		go func() { codes <- r.post(secEventType, raw).Code }()
	}
	for i := 0; i < MaxInFlight; i++ {
		select {
		case <-r.kills.entered:
		case <-time.After(10 * time.Second):
			t.Fatalf("%d SETs in the kill service, want %d", i, MaxInFlight)
		}
	}
	over := make(chan *httptest.ResponseRecorder, 1)
	raw := r.signer.sign(t, r.signer.header(), claimsOf(r.now, "jti-busy-over"))
	go func() { over <- r.post(secEventType, raw) }()
	select {
	case rec := <-over:
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" {
			t.Fatalf("SET %d = %d %q, want 503 Retry-After 5", MaxInFlight+1, rec.Code, rec.Header().Get("Retry-After"))
		}
	case <-r.kills.entered:
		t.Fatalf("SET %d reached the kill service past MaxInFlight", MaxInFlight+1)
	case <-time.After(10 * time.Second):
		t.Fatalf("SET %d neither answered nor reached the kill service", MaxInFlight+1)
	}
	release()
	for i := 0; i < MaxInFlight; i++ {
		if code := <-codes; code != http.StatusAccepted {
			t.Fatalf("held SET = %d, want 202", code)
		}
	}
	if !strings.Contains(r.logs.String(), `"stage":"busy"`) || r.count(ResultEngaged) != MaxInFlight {
		t.Fatalf("engaged = %v, logs %s", r.count(ResultEngaged), r.logs.String())
	}
}

// TestNewRefusesMissingDependencies and the pre-registered series (F12).
func TestNewRefusesMissingDependencies(t *testing.T) {
	for _, cfg := range []Config{{Kills: &fakeKills{}, Receipts: &fakeReceipts{}}, {Issuers: &fakeIssuers{}, Receipts: &fakeReceipts{}},
		{Issuers: &fakeIssuers{}, Kills: &fakeKills{}}} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("New(%+v) accepted a missing dependency", cfg)
		}
	}
	reg := prometheus.NewRegistry()
	if _, err := New(Config{Issuers: &fakeIssuers{}, Kills: &fakeKills{}, Receipts: &fakeReceipts{}, Registerer: reg}); err != nil {
		t.Fatal(err)
	}
	families, err := reg.Gather()
	if err != nil || len(families) != 1 || families[0].GetName() != "ssf_receiver_sets_total" || len(families[0].GetMetric()) != len(Results) {
		t.Fatalf("pre-registered series = %v %v, want ssf_receiver_sets_total with %d", families, err, len(Results))
	}
	if _, _, err := (KillService{}).Engage(context.Background(), tTenantA, kill.Actor{}, kill.EngageInput{}); !errors.Is(err, kill.ErrUnavailable) {
		t.Fatalf("KillService without a service = %v", err)
	}
	if _, _, err := (KillService{}).Held(context.Background(), tTenantA, tAgentA); !errors.Is(err, kill.ErrUnavailable) {
		t.Fatalf("KillService.Held without a database = %v", err)
	}
	if err := (PostgresReceipts{}).Append(context.Background(), tTenantA, map[string]string{}, time.Now()); err == nil {
		t.Fatal("PostgresReceipts without a database accepted a row")
	}
}

// TestReceiverUnavailableLogBudget: the ERROR line of the stages reached before the signature (directory,
// keys, kid) draws on the global log budget, so a caller who knows a registered (iss, aud) pair but holds
// no key cannot flood the log: GlobalBurst+50 SETs under a kid the registration's keys do not hold all
// answer 503 and are all counted, and at most GlobalBurst of them are logged. A stage after the signature
// is logged whatever the budget (F11).
func TestReceiverUnavailableLogBudget(t *testing.T) {
	r := newRig(t)
	unknown := newSigner(t, "ssf-key-unknown")
	const probes = GlobalBurst + 50
	for i := 0; i < probes; i++ {
		rec := r.post(secEventType, unknown.sign(t, unknown.header(), claimsOf(r.now, fmt.Sprintf("jti-probe-%d", i))))
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "5" {
			t.Fatalf("unknown-kid SET %d = %d %q, want 503 Retry-After 5", i, rec.Code, rec.Header().Get("Retry-After"))
		}
	}
	logged := strings.Count(r.logs.String(), `"msg":"ssf.receiver_unavailable"`)
	if logged != GlobalBurst || strings.Count(r.logs.String(), `"stage":"kid"`) != logged || r.count(ResultUnavailable) != probes {
		t.Fatalf("ssf.receiver_unavailable lines = %d (want at most %d, the budget), unavailable = %v (want %d)", logged, GlobalBurst,
			r.count(ResultUnavailable), probes)
	}
	if len(r.kills.calls) != 0 || len(r.receipts.rows) != 0 {
		t.Fatalf("unknown-kid SETs engaged %d, receipted %d", len(r.kills.calls), len(r.receipts.rows))
	}
	r.kills.heldErr = kill.ErrUnavailable
	if rec := r.send(claimsOf(r.now, "jti-after-budget")); rec.Code != http.StatusServiceUnavailable ||
		strings.Count(r.logs.String(), `"msg":"ssf.receiver_unavailable"`) != logged+1 || r.lastLog()["stage"] != "held_read" {
		t.Fatalf("a held-read failure with the budget spent = %d, logged %v", rec.Code, r.lastLog())
	}
}
