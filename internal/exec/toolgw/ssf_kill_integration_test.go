//go:build integration

package toolgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc/jwks"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/ssf"
	"github.com/pingalert/agent-guard/internal/shared/wim"
)

// ssfStaticIssuers is one registration and its keys (the directory itself is proven in
// internal/shared/ssf TestReceiverOverPostgres).
type ssfStaticIssuers struct {
	reg  wim.TrustedIssuer
	keys jwks.Set
}

func (s ssfStaticIssuers) Lookup(issuer, audience string) (wim.TrustedIssuer, error) {
	if issuer != s.reg.Issuer || audience != s.reg.Audience {
		return wim.TrustedIssuer{}, wim.ErrWrongIssuer
	}
	return s.reg, nil
}

func (s ssfStaticIssuers) Keys(wim.TrustedIssuer, string) (jwks.Set, error) { return s.keys, nil }

// ssfIdP is a per-test P-256 IdP key (generated per test; never committed) and its JWKS.
func ssfIdP(t *testing.T) (*ecdsa.PrivateKey, jwks.Set) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pad := func(n *big.Int) string {
		out := make([]byte, 32)
		n.FillBytes(out)
		return base64.RawURLEncoding.EncodeToString(out)
	}
	doc, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
		"kid": "ssf-e2e", "x": pad(key.X), "y": pad(key.Y)}}})
	set, err := jwks.Parse(doc, 32)
	if err != nil {
		t.Fatal(err)
	}
	return key, set
}

// ssfSET signs a session-revoked SET for sub (ES256, typ secevent+jwt).
func ssfSET(t *testing.T, key *ecdsa.PrivateKey, issuer, audience, sub string) string {
	t.Helper()
	enc := func(v any) string { raw, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(raw) }
	now := time.Now().Unix()
	input := enc(map[string]any{"alg": "ES256", "kid": "ssf-e2e", "typ": "secevent+jwt"}) + "." + enc(map[string]any{
		"iss": issuer, "aud": audience, "iat": now, "jti": "ssf-e2e-1", "sub_id": map[string]any{"format": "iss_sub", "iss": issuer, "sub": sub},
		"events": map[string]any{ssf.EventSessionRevoked: map[string]any{"event_timestamp": now}}})
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// TestSSFRevocationRefusesToolCall: "within seconds" made measurable. The gateway reads
// signed kill snapshots exactly as in production (kill.Poller, the production TTL of 30 s, the background
// refresher). A session-revoked SET for the calling agent, posted to the receiver over the real kill
// service on Postgres, is answered 202 only after the kill is committed and its snapshot published; from
// then on the agent's next tool call is refused 403 kill_switch, with the receiver's kill, within TTL/2
// (15 s), the bound kill.Poller guarantees: a call is answered only from a snapshot whose poll started
// less than TTL/2 ago. No call is refused before the SET.
func TestSSFRevocationRefusesToolCall(t *testing.T) {
	const (
		ttl     = 30 * time.Second
		bound   = ttl / 2
		sub     = "repo:acme/payments:ref:refs/heads/main"
		issuer  = "https://idp.example.com/tenant-ci"
		regID   = "01999999-0000-7000-8000-0000000051e1"
		version = 1
	)
	fx := startPostgres(t)
	h := newP4Harness(t, trustedAgent(tenantA, agentB), false)
	if err := RegisterLimiter(&allowLimiter{}); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // generated per test; never committed
	if err != nil {
		t.Fatal(err)
	}
	signer, err := kill.NewSigner("ssf-e2e-snap", priv)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{"ssf-e2e-snap": &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	primary := &memSnapshots{items: map[string][]byte{}}
	files, err := kill.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kill.NewPublisher(kill.PublisherConfig{Records: kill.PostgresRecords{DB: fx.app}, Primary: primary, Fallback: files,
		Signer: signer, Verifier: verifier, TTL: ttl})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pub.Bootstrap(context.Background(), tenantA); err != nil {
		t.Fatal(err)
	}
	poller, err := kill.NewPoller(kill.PollerConfig{Primary: primary, Fallback: files, Verifier: verifier, TTL: ttl, Refresh: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(poller.Close)
	if err = InstallKillPoller(poller); err != nil {
		t.Fatal(err)
	}
	idpKey, idpKeys := ssfIdP(t)
	reg := wim.TrustedIssuer{ID: regID, TenantID: tenantA, Issuer: issuer, Audience: "tool-gw:" + tenantA, Subjects: map[string]string{sub: agentB}}
	receiver, err := ssf.New(ssf.Config{Issuers: ssfStaticIssuers{reg: reg, keys: idpKeys}, Kills: ssf.KillService{Service: kill.NewService(fx.app, pub), DB: fx.app},
		Receipts: ssf.PostgresReceipts{DB: fx.app}})
	if err != nil {
		t.Fatal(err)
	}
	receive := ssf.NewHandler(receiver)
	n := 0
	call := func() int {
		n++
		return post(t, h.gw, invocation(delegatedEnvelope(agentB, "dataset.read", "staging", fmt.Sprintf("ssf-e2e-%d", n), aliceP), version, readArgs, true)).Code
	}

	// 1. Before the SET the agent's call is admitted (and the tenant's refresher starts).
	if code := call(); code != http.StatusOK {
		t.Fatalf("before the SET = %d %s", code, lastRecord(t, h).Reason)
	}

	// 2. The SET: 202 after the kill is committed and published.
	raw := ssfSET(t, idpKey, issuer, reg.Audience, sub)
	req := httptest.NewRequest(http.MethodPost, ssf.Route[len("POST "):], strings.NewReader(raw))
	req.Header.Set("Content-Type", "application/secevent+jwt")
	rec := httptest.NewRecorder()
	receive.ServeHTTP(rec, req)
	accepted := time.Now()
	if rec.Code != http.StatusAccepted {
		t.Fatalf("SET = %d %s", rec.Code, rec.Body.String())
	}

	// 3. Refused within TTL/2 of the 202, by the receiver's kill.
	for {
		if code := call(); code == http.StatusForbidden {
			break
		}
		if time.Since(accepted) > bound {
			t.Fatalf("the agent's tool call is still admitted %v after the SET's 202 (bound %v)", time.Since(accepted), bound)
		}
		time.Sleep(100 * time.Millisecond)
	}
	elapsed := time.Since(accepted)
	got := lastRecord(t, h)
	if got.Reason != kill.ReasonKillSwitch || got.Decision.Stage != StageKill || got.Decision.KillID != kill.KillID(tenantA, ssf.Key(regID, raw[:strings.LastIndexByte(raw, '.')])) {
		t.Fatalf("refusal = %s at %s by %s", got.Reason, got.Decision.Stage, got.Decision.KillID)
	}
	t.Logf("refused %v after the SET's 202 (bound %v)", elapsed.Round(time.Millisecond), bound)
}
