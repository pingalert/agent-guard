package hitl

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

const (
	tokTenant    = "01999999-0000-7000-8000-000000000001"
	tokOther     = "01999999-0000-7000-8000-000000000002"
	tokApproval  = "01999999-0000-7000-8000-00000000a001"
	tokPrincipal = "01999999-0000-7000-8000-0000000000f7"
	tokAction    = "01999999-0000-7000-8000-00000000c001"
	tokResource  = "01999999-0000-7000-8000-0000000000d1"
)

var tokClock = time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)

// memoryTokens is the unit-test TokenStore: the same atomic compare-and-set contract as
// ValkeyTokenStore (value "0:<sha256>" -> "1:<sha256>"), under one mutex.
type memoryTokens struct {
	mu     sync.Mutex
	values map[string]string
	ttls   map[string]time.Duration
}

func newMemoryTokens() *memoryTokens {
	return &memoryTokens{values: map[string]string{}, ttls: map[string]time.Duration{}}
}

func (m *memoryTokens) Put(_ context.Context, jti, digest string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.values[jti]; exists {
		return errors.New("jti exists")
	}
	m.values[jti], m.ttls[jti] = "0:"+digest, ttl
	return nil
}

func (m *memoryTokens) Consume(_ context.Context, jti, digest string) (ConsumeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.values[jti] {
	case "0:" + digest:
		m.values[jti] = "1:" + digest
		return Consumed, nil
	case "1:" + digest:
		return Reused, nil
	}
	return Unknown, nil
}

func (m *memoryTokens) Revoke(_ context.Context, jti string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, jti)
	return nil
}

func tokenKey() secrets.SecretProvider {
	return secrets.NewLocalStub(map[string][]byte{TokenKeySecretName: []byte("0123456789abcdef0123456789abcdef-hitl-test-key")})
}

func refundBinding() Binding {
	return Binding{
		TenantID: tokTenant, PrincipalID: tokPrincipal, ActionID: tokAction, Capability: "payments.refund.execute", ToolVersion: 1,
		ResourceType: "refund", ResourceID: tokResource, Environment: "staging",
		Arguments: json.RawMessage(`{"refund_id":"rf_1001","amount_minor":4200}`),
	}
}

type tokenRig struct {
	tokens *Tokens
	store  *memoryTokens
	now    time.Time
}

func newTokenRig(t *testing.T) *tokenRig {
	t.Helper()
	rig := &tokenRig{store: newMemoryTokens(), now: tokClock}
	tokens, err := NewTokens(tokenKey(), rig.store, WithTokenClock(func() time.Time { return rig.now }))
	if err != nil {
		t.Fatal(err)
	}
	rig.tokens = tokens
	return rig
}

func (r *tokenRig) mint(t *testing.T, b Binding) (string, CapabilityTokenV1) {
	t.Helper()
	token, claims, err := r.tokens.Mint(context.Background(), tokApproval, b)
	if err != nil {
		t.Fatal(err)
	}
	return token, claims
}

func (r *tokenRig) redeem(t *testing.T, token string, b Binding) string {
	t.Helper()
	reason, err := r.tokens.Redeem(context.Background(), token, b)
	if err != nil {
		t.Fatalf("redeem error: %v", err)
	}
	return reason
}

// TestOneShotTokenReuseDenied (plan command 1, unit requirement): the first redemption of
// a minted token for exactly the approved action succeeds; every later one is
// approval_reused and never allowed.
func TestOneShotTokenReuseDenied(t *testing.T) {
	rig := newTokenRig(t)
	token, claims := rig.mint(t, refundBinding())
	if claims.JTI == "" || claims.ApprovalID != tokApproval || claims.Exp != tokClock.Add(DefaultTokenTTL).Unix() {
		t.Fatalf("claims %+v", claims)
	}
	if got := rig.redeem(t, token, refundBinding()); got != "" {
		t.Fatalf("first redemption = %q, want allowed", got)
	}
	for i := 0; i < 3; i++ {
		if got := rig.redeem(t, token, refundBinding()); got != ReasonReused {
			t.Fatalf("reuse %d = %q, want %s", i, got, ReasonReused)
		}
	}
	if rig.store.values[claims.JTI] != "1:"+tokenDigest(token) {
		t.Fatalf("stored state %q, want use_count 1", rig.store.values[claims.JTI])
	}
}

// blockingTokens holds every Consume at a barrier until all callers arrived, so the
// concurrent redemptions really overlap (a blocking hook, not a sleep).
type blockingTokens struct {
	*memoryTokens
	arrived sync.WaitGroup
	release chan struct{}
}

func (b *blockingTokens) Consume(ctx context.Context, jti, digest string) (ConsumeResult, error) {
	b.arrived.Done()
	<-b.release
	return b.memoryTokens.Consume(ctx, jti, digest)
}

// TestTokenConsumeOnce (plan command 1): N concurrent redemptions of one token all reach
// the store at once; exactly one wins and the rest are approval_reused.
func TestTokenConsumeOnce(t *testing.T) {
	const callers = 16
	store := &blockingTokens{memoryTokens: newMemoryTokens(), release: make(chan struct{})}
	minter, err := NewTokens(tokenKey(), store.memoryTokens, WithTokenClock(func() time.Time { return tokClock }))
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := minter.Mint(context.Background(), tokApproval, refundBinding())
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := NewTokens(tokenKey(), store, WithTokenClock(func() time.Time { return tokClock }))
	if err != nil {
		t.Fatal(err)
	}
	store.arrived.Add(callers)
	results := make(chan string, callers)
	for i := 0; i < callers; i++ {
		go func() {
			reason, err := tokens.Redeem(context.Background(), token, refundBinding())
			if err != nil {
				reason = "error:" + err.Error()
			}
			results <- reason
		}()
	}
	store.arrived.Wait()
	close(store.release)
	allowed, reused := 0, 0
	for i := 0; i < callers; i++ {
		switch got := <-results; got {
		case "":
			allowed++
		case ReasonReused:
			reused++
		default:
			t.Fatalf("unexpected outcome %q", got)
		}
	}
	if allowed != 1 || reused != callers-1 {
		t.Fatalf("allowed=%d reused=%d, want exactly one winner", allowed, reused)
	}
}

// TestTokenBindingMismatchDenied: the token authorizes exactly the approved action; any
// other tenant, principal, action, capability, tool version, resource, environment or
// argument is approval_mismatch and the token stays unused.
func TestTokenBindingMismatchDenied(t *testing.T) {
	cases := map[string]func(*Binding){
		"tenant":        func(b *Binding) { b.TenantID = tokOther },
		"principal":     func(b *Binding) { b.PrincipalID = "01999999-0000-7000-8000-0000000000f8" },
		"action":        func(b *Binding) { b.ActionID = "01999999-0000-7000-8000-00000000c002" },
		"capability":    func(b *Binding) { b.Capability = "payments.refund.approve" },
		"tool version":  func(b *Binding) { b.ToolVersion = 2 },
		"resource type": func(b *Binding) { b.ResourceType = "payment" },
		"resource id":   func(b *Binding) { b.ResourceID = "01999999-0000-7000-8000-0000000000d2" },
		"environment":   func(b *Binding) { b.Environment = "prod-saas" },
		"arguments":     func(b *Binding) { b.Arguments = json.RawMessage(`{"refund_id":"rf_1001","amount_minor":4201}`) },
		"extra arg": func(b *Binding) {
			b.Arguments = json.RawMessage(`{"refund_id":"rf_1001","amount_minor":4200,"note":"x"}`)
		},
		"bad args json": func(b *Binding) { b.Arguments = json.RawMessage(`{"refund_id":`) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			rig := newTokenRig(t)
			token, _ := rig.mint(t, refundBinding())
			b := refundBinding()
			mutate(&b)
			if got := rig.redeem(t, token, b); got != ReasonMismatch {
				t.Fatalf("redeem = %q, want %s", got, ReasonMismatch)
			}
			if got := rig.redeem(t, token, refundBinding()); got != "" {
				t.Fatalf("mismatch consumed the token: exact redemption = %q", got)
			}
		})
	}
	t.Run("argument key order is not a mismatch", func(t *testing.T) {
		rig := newTokenRig(t)
		token, _ := rig.mint(t, refundBinding())
		b := refundBinding()
		b.Arguments = json.RawMessage(`{ "amount_minor": 4200, "refund_id": "rf_1001" }`)
		if got := rig.redeem(t, token, b); got != "" {
			t.Fatalf("canonical arguments = %q, want allowed", got)
		}
	})
}

// TestTokenForgeryDenied: anything not minted with the SecretProvider key is
// approval_invalid (constant-time MAC check), and a forged token never consumes the
// real one.
func TestTokenForgeryDenied(t *testing.T) {
	rig := newTokenRig(t)
	token, claims := rig.mint(t, refundBinding())
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	widened := strings.Replace(string(raw), `"tool_version":1`, `"tool_version":2`, 1)
	otherKey, err := NewTokens(secrets.NewLocalStub(map[string][]byte{TokenKeySecretName: []byte("another-key-another-key-another-key!!")}), newMemoryTokens(),
		WithTokenClock(func() time.Time { return tokClock }))
	if err != nil {
		t.Fatal(err)
	}
	foreign, _, err := otherKey.Mint(context.Background(), tokApproval, refundBinding())
	if err != nil {
		t.Fatal(err)
	}
	flippedMAC := []byte(parts[2])
	flippedMAC[0] ^= 1
	cases := map[string]string{
		"empty":            "",
		"prefix":           "hitl2." + parts[1] + "." + parts[2],
		"two parts":        parts[0] + "." + parts[1],
		"four parts":       token + ".x",
		"claims edited":    parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(widened)) + "." + parts[2],
		"mac flipped":      parts[0] + "." + parts[1] + "." + string(flippedMAC),
		"mac truncated":    parts[0] + "." + parts[1] + "." + parts[2][:10],
		"mac missing":      parts[0] + "." + parts[1] + ".",
		"other key":        foreign,
		"not base64":       parts[0] + ".!!!." + parts[2],
		"oversized":        token + strings.Repeat("A", maxTokenBytes),
		"whitespace":       " " + token,
		"unknown claim":    signedWith(t, rig, strings.Replace(string(raw), `"v":"1"`, `"v":"1","scope":"*"`, 1)),
		"wrong version":    signedWith(t, rig, strings.Replace(string(raw), `"v":"1"`, `"v":"2"`, 1)),
		"trailing claims":  signedWith(t, rig, string(raw)+"{}"),
		"claims not json":  signedWith(t, rig, "not-json"),
		"negative version": signedWith(t, rig, strings.Replace(string(raw), `"tool_version":1`, `"tool_version":-1`, 1)),
	}
	for name, forged := range cases {
		t.Run(name, func(t *testing.T) {
			if got := rig.redeem(t, forged, refundBinding()); got != ReasonInvalid {
				t.Fatalf("redeem = %q, want %s", got, ReasonInvalid)
			}
		})
	}
	if rig.store.values[claims.JTI] != "0:"+tokenDigest(token) {
		t.Fatalf("a forged token touched the real one: %q", rig.store.values[claims.JTI])
	}
	if got := rig.redeem(t, token, refundBinding()); got != "" {
		t.Fatalf("genuine token after forgeries = %q", got)
	}
}

// signedWith re-signs arbitrary claims with the real key under a fresh jti whose digest
// is stored as unused: only the claim parser can reject it, so the parser's fail-closed
// rules are proven independently of the MAC check and of the store.
func signedWith(t *testing.T, rig *tokenRig, claims string) string {
	t.Helper()
	key, err := rig.tokens.key(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	jti, err := rig.tokens.ids()
	if err != nil {
		t.Fatal(err)
	}
	var probe struct {
		JTI string `json:"jti"`
	}
	if json.Unmarshal([]byte(claims), &probe) == nil && probe.JTI != "" {
		claims = strings.ReplaceAll(claims, probe.JTI, jti)
	}
	head := TokenPrefix + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	token := head + "." + base64.RawURLEncoding.EncodeToString(sign(key, head))
	if err = rig.store.Put(context.Background(), jti, tokenDigest(token), DefaultTokenTTL); err != nil {
		t.Fatal(err)
	}
	return token
}

// TestTokenExpiredDenied: at or after exp the token is approval_expired and is not
// consumed; a token claiming to be issued in the future is invalid.
func TestTokenExpiredDenied(t *testing.T) {
	rig := newTokenRig(t)
	token, claims := rig.mint(t, refundBinding())
	rig.now = tokClock.Add(DefaultTokenTTL)
	if got := rig.redeem(t, token, refundBinding()); got != ReasonExpired {
		t.Fatalf("at exp = %q, want %s", got, ReasonExpired)
	}
	if rig.store.values[claims.JTI] != "0:"+tokenDigest(token) {
		t.Fatal("an expired redemption consumed the token")
	}
	rig.now = tokClock.Add(-2 * time.Minute)
	if got := rig.redeem(t, token, refundBinding()); got != ReasonInvalid {
		t.Fatalf("issued in the future = %q, want %s", got, ReasonInvalid)
	}
	if rig.store.ttls[claims.JTI] != DefaultTokenTTL {
		t.Fatalf("store TTL %v, want the token lifetime %v", rig.store.ttls[claims.JTI], DefaultTokenTTL)
	}
}

// TestTokenRevokedDenied: a revoked (or never stored) token is approval_invalid.
func TestTokenRevokedDenied(t *testing.T) {
	rig := newTokenRig(t)
	token, claims := rig.mint(t, refundBinding())
	if err := rig.tokens.Revoke(context.Background(), claims.JTI); err != nil {
		t.Fatal(err)
	}
	if got := rig.redeem(t, token, refundBinding()); got != ReasonInvalid {
		t.Fatalf("revoked = %q, want %s", got, ReasonInvalid)
	}
	if err := rig.tokens.Revoke(context.Background(), "not-a-jti"); err == nil {
		t.Fatal("revoking a malformed jti must fail")
	}
}

type failingSecrets struct{}

func (failingSecrets) Get(context.Context, string) ([]byte, error) {
	return nil, errors.New("vault down")
}

type failingStore struct{ *memoryTokens }

func (failingStore) Consume(context.Context, string, string) (ConsumeResult, error) {
	return Unknown, errors.New("valkey down")
}

// TestTokenDependenciesFailClosed: no key, a short key or an unreachable store is an
// error (the gateway maps it to 503), never an allow; construction refuses nil inputs.
func TestTokenDependenciesFailClosed(t *testing.T) {
	if _, err := NewTokens(nil, newMemoryTokens()); err == nil {
		t.Fatal("nil SecretProvider accepted")
	}
	if _, err := NewTokens(tokenKey(), nil); err == nil {
		t.Fatal("nil store accepted")
	}
	if _, err := NewTokens(tokenKey(), newMemoryTokens(), WithTokenTTL(MaxTokenTTL+time.Second)); err == nil {
		t.Fatal("over-long TTL accepted")
	}
	rig := newTokenRig(t)
	token, _ := rig.mint(t, refundBinding())
	for name, provider := range map[string]secrets.SecretProvider{
		"unavailable": failingSecrets{},
		"short key":   secrets.NewLocalStub(map[string][]byte{TokenKeySecretName: []byte("short")}),
	} {
		tokens, err := NewTokens(provider, rig.store, WithTokenClock(func() time.Time { return tokClock }))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = tokens.Mint(context.Background(), tokApproval, refundBinding()); !errors.Is(err, ErrTokenUnavailable) {
			t.Fatalf("%s: mint err = %v", name, err)
		}
		if reason, err := tokens.Redeem(context.Background(), token, refundBinding()); !errors.Is(err, ErrTokenUnavailable) || reason != "" {
			t.Fatalf("%s: redeem = %q %v", name, reason, err)
		}
	}
	down, err := NewTokens(tokenKey(), failingStore{rig.store}, WithTokenClock(func() time.Time { return tokClock }))
	if err != nil {
		t.Fatal(err)
	}
	if reason, err := down.Redeem(context.Background(), token, refundBinding()); !errors.Is(err, ErrTokenUnavailable) || reason != "" {
		t.Fatalf("store down: redeem = %q %v", reason, err)
	}
	if _, _, err := rig.tokens.Mint(context.Background(), "not-a-uuid", refundBinding()); !errors.Is(err, ErrTokenInvalidBinding) {
		t.Fatalf("mint with malformed approval id: %v", err)
	}
	bad := refundBinding()
	bad.Arguments = json.RawMessage(`[1,2]`)
	if _, _, err := rig.tokens.Mint(context.Background(), tokApproval, bad); !errors.Is(err, ErrTokenInvalidBinding) {
		t.Fatalf("mint with non-object arguments: %v", err)
	}
}

// TestTokenNeverStoredInPlaintext: the store only ever sees the jti and the SHA-256 of
// the token; neither the token nor its MAC is persisted, and the claims carry no MAC.
func TestTokenNeverStoredInPlaintext(t *testing.T) {
	rig := newTokenRig(t)
	token, claims := rig.mint(t, refundBinding())
	mac := strings.Split(token, ".")[2]
	for jti, value := range rig.store.values {
		if strings.Contains(value, token) || strings.Contains(value, mac) || jti != claims.JTI || len(value) != 2+64 {
			t.Fatalf("store holds %q=%q", jti, value)
		}
	}
	raw, _ := json.Marshal(claims)
	if strings.Contains(string(raw), mac) || strings.Contains(string(raw), "rf_1001") {
		t.Fatalf("claims leak MAC or arguments: %s", raw)
	}
	if !strings.HasPrefix(token, TokenPrefix+".") || len(token) > maxTokenBytes {
		t.Fatalf("token shape %q", token)
	}
}

// TestArgumentsDigestCanonical: key order and insignificant whitespace do not change the
// digest; numbers keep their exact text; anything but one JSON object is rejected.
func TestArgumentsDigestCanonical(t *testing.T) {
	a, errA := ArgumentsDigest(json.RawMessage(`{"b":1,"a":{"y":[1,2],"x":"s"}}`))
	b, errB := ArgumentsDigest(json.RawMessage(" {\"a\": {\"x\":\"s\",\"y\":[1, 2]}, \"b\": 1}\n"))
	if errA != nil || errB != nil || a != b || len(a) != 64 {
		t.Fatalf("digests %q %q %v %v", a, b, errA, errB)
	}
	c, _ := ArgumentsDigest(json.RawMessage(`{"b":1.0,"a":{"y":[1,2],"x":"s"}}`))
	if c == a {
		t.Fatal("1.0 and 1 must not collide (exact number text)")
	}
	for _, bad := range []string{``, `null`, `[]`, `"s"`, `{"a":1}{}`, `{"a":1,"a":2}`, `{`} {
		if _, err := ArgumentsDigest(json.RawMessage(bad)); err == nil {
			t.Fatalf("ArgumentsDigest(%q) accepted", bad)
		}
	}
}
