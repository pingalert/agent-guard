//go:build integration

package main

// a token of a tenant's approved trusted issuer invokes as the mapped agent through the
// composed gateway. The registration is in Postgres (governance 0041), the JWKS is served by an httptest TLS
// server reached through the identityOptions dial seam, and the issuer is a local fake (no real IdP).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
)

// tiIssuer is a local fake OIDC issuer: one P-256 key, its JWKS on an httptest TLS server.
type tiIssuer struct {
	key   *ecdsa.PrivateKey
	kid   string
	srv   *httptest.Server
	hits  atomic.Int64
	roots *x509.CertPool
}

func newTIIssuer(t *testing.T) *tiIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // generated per test; never committed
	if err != nil {
		t.Fatal(err)
	}
	iss := &tiIssuer{key: key, kid: "ti-key-1"}
	doc, err := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
		"kid": iss.kid, "x": tiB64(tiPad(key.X, 32)), "y": tiB64(tiPad(key.Y, 32))}}})
	if err != nil {
		t.Fatal(err)
	}
	iss.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		iss.hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	t.Cleanup(iss.srv.Close)
	iss.roots = x509.NewCertPool()
	iss.roots.AddCert(iss.srv.Certificate())
	return iss
}

func tiB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func tiPad(n *big.Int, size int) []byte {
	out := make([]byte, size)
	n.FillBytes(out)
	return out
}

// mint signs claims with the issuer's key (ES256, kid set).
func (i *tiIssuer) mint(t *testing.T, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": i.kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	input := tiB64(header) + "." + tiB64(body)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, i.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + tiB64(append(tiPad(r, 32), tiPad(s, 32)...))
}

// dial sends every trusted-issuer fetch to the httptest listener (its certificate names example.com).
func (i *tiIssuer) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, i.srv.Listener.Addr().String())
}

const (
	tiIssuerURL = "https://idp.example.com/tenant-ci"
	tiJWKSURL   = "https://example.com/keys"
	tiSubject   = "repo:acme/payments:ref:refs/heads/main"
)

// seedTITenant writes the tenant as an active tenant: the directory function returns only active tenants'
// registrations, and the C2 fixtures seed agents without a tenants row.
func seedTITenant(t *testing.T, admin *sql.DB, tenant string) {
	t.Helper()
	if _, err := admin.Exec(`INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1) ON CONFLICT (id) DO NOTHING`, tenant, "ti-"+tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, 'active', $1)
		ON CONFLICT (id) DO NOTHING`, tenant, "ti-"+tenant); err != nil {
		t.Fatal(err)
	}
}

// seedTrustedIssuer writes an approved trusted_issuer change request and its registration as the owner, as
// the sod execute step would (the guard requires exactly that request).
func seedTrustedIssuer(t *testing.T, admin *sql.DB, tenant, name, audience string, subjects map[string]string) string {
	t.Helper()
	change, id := itNewUUID(t), itNewUUID(t)
	subjectJSON, _ := json.Marshal(subjects)
	payload, _ := json.Marshal(map[string]any{"action": "put", "name": name, "issuer": tiIssuerURL, "audience": audience,
		"jwks_uri": tiJWKSURL, "agent_claim": "sub", "max_lifetime_seconds": 900, "subjects": subjects})
	now := time.Now().UTC()
	if _, err := admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id,
		maker_role, checker_principal_id, checker_role, state, execution_state, created_at, expires_at, decided_at, evidence_ref,
		evidence_sha256, idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'trusted_issuer', $3, $4::jsonb, repeat('a', 64), $5, 'admin', $6, 'change-approver', 'approved', 'waiting',
		$7, $8, $7, 'tenants/' || $2::text || '/sod/' || $2::text || '/' || $1::text || '.json', repeat('b', 64), $1::text, repeat('c', 64))`,
		change, tenant, "trusted-issuer:"+name, string(payload), c2Alice, c2Sponsor, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`INSERT INTO trusted_issuers (id, tenant_id, name, issuer, audience, jwks_uri, agent_claim,
		max_lifetime_seconds, subjects, revision, change_request_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'sub', 900, $7::jsonb, 1, $8, $9, $9)`,
		id, tenant, name, tiIssuerURL, audience, tiJWKSURL, string(subjectJSON), change, now); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`UPDATE sod_change_requests SET execution_state = 'executed', executed_at = $2 WHERE id = $1`, change, now); err != nil {
		t.Fatal(err)
	}
	return name
}

// removeTrustedIssuer deletes a registration under an approved remove request.
func removeTrustedIssuer(t *testing.T, admin *sql.DB, tenant, name string) {
	t.Helper()
	change := itNewUUID(t)
	payload, _ := json.Marshal(map[string]any{"action": "remove", "name": name})
	now := time.Now().UTC()
	if _, err := admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id,
		maker_role, checker_principal_id, checker_role, state, execution_state, created_at, expires_at, decided_at, evidence_ref,
		evidence_sha256, idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'trusted_issuer', $3, $4::jsonb, repeat('a', 64), $5, 'admin', $6, 'change-approver', 'approved', 'waiting',
		$7, $8, $7, 'tenants/' || $2::text || '/sod/' || $2::text || '/' || $1::text || '.json', repeat('b', 64), $1::text, repeat('c', 64))`,
		change, tenant, "trusted-issuer:"+name, string(payload), c2Alice, c2Sponsor, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tx, err := admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec(`SELECT set_config('agp.trusted_issuer_change', $1, true)`, change); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`DELETE FROM trusted_issuers WHERE tenant_id = $1 AND name = $2`, tenant, name); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// bootTrusted boots the C2 process with the trusted issuers on (or off) and the dial and roots seams.
func bootTrusted(t *testing.T, fx *toolGWITFixture, iss *tiIssuer, on bool) *c2Harness {
	t.Helper()
	localFakeEnv(t)
	policyPath := filepath.Join(t.TempDir(), "authz.rego")
	if err := os.WriteFile(policyPath, []byte(c2Policy), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TOOLGW_DATABASE_URL", fx.dsn)
	t.Setenv("TOOLGW_POLICY_FILE", policyPath)
	if on {
		t.Setenv("TOOLGW_TRUSTED_ISSUERS", "true")
	}
	h := &c2Harness{fx: fx, issuer: newLocalFakeIssuer(t)}
	h.proc = mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: h.issuer, TrustedIssuerRefresh: 200 * time.Millisecond,
		TrustedIssuerRootCAs: iss.roots, TrustedIssuerDial: iss.dial},
		Gates: gateOptions{Registrars: toolgwRegistrars(), RiskContext: staticRiskContext{BlastRadius: 0, TrustScore: 100}}})
	t.Cleanup(func() {
		_ = toolgw.RegisterA2APack(func(context.Context) bool { return false })
		_ = toolgw.RegisterHybridPack(func(context.Context) bool { return false })
	})
	h.listener = newITSideEffectListener(t)
	h.executor = &itListenerExecutor{url: h.listener.server.URL}
	if err := toolgw.RegisterExecutor(h.executor); err != nil {
		t.Fatal(err)
	}
	if err := toolgw.RegisterLimiter(itAllowLimiter{}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.proc.Handler)
	t.Cleanup(server.Close)
	h.url = server.URL
	return h
}

// TestInvokeTrustedIssuer: an approved registration maps the token's sub to the agent, which invokes; an
// unmapped sub, an unregistered issuer, another tenant's audience, a removed registration and the switch
// off are each refused before any side effect.
func TestInvokeTrustedIssuer(t *testing.T) {
	fx := startToolGWPostgres(t)
	seedC2Tools(t, fx.app, c2Tenant)
	agent := seedC2Agent(t, fx.app, c2Tenant)
	seedC2Grant(t, fx.app, c2Tenant, c2Alice, agent, "", 1, []string{"dataset.read", "dataset.purge"})
	otherTenant := "01999999-0000-7000-8000-000000000c2f"
	otherAgent := seedC2Agent(t, fx.app, otherTenant)
	audience := "tool-gw:" + c2Tenant
	seedTITenant(t, fx.admin, c2Tenant)
	seedTITenant(t, fx.admin, otherTenant)
	seedTrustedIssuer(t, fx.admin, c2Tenant, "ci", audience, map[string]string{tiSubject: agent})
	seedTrustedIssuer(t, fx.admin, otherTenant, "ci", "tool-gw:"+otherTenant, map[string]string{tiSubject: otherAgent})
	iss := newTIIssuer(t)
	now := time.Now()
	claims := func(aud, sub string) map[string]any {
		return map[string]any{"iss": tiIssuerURL, "aud": aud, "sub": sub, "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()}
	}
	env := func(key string) map[string]any { return c2Envelope(c2Tenant, agent, "dataset.read", key, nil, c2Alice) }

	t.Run("off", func(t *testing.T) {
		h := bootTrusted(t, fx, iss, false)
		code, body := h.invoke(t, env("ti-off"), bearer(iss.mint(t, claims(audience, tiSubject))))
		if code != http.StatusUnauthorized || h.effects() != 0 {
			t.Fatalf("switch off = %d %s effects=%d, want 401", code, body, h.effects())
		}
	})

	h := bootTrusted(t, fx, iss, true)
	code, body := h.invoke(t, env("ti-ok"), bearer(iss.mint(t, claims(audience, tiSubject))))
	if code != http.StatusOK || h.effects() != 2 {
		t.Fatalf("trusted issuer token = %d effects=%d %s, want 200 and one execution", code, h.effects(), body)
	}
	if got := h.lastAudit(t, c2Tenant); got != "agp.tool.execute:success:executed" {
		t.Fatalf("audit after execute = %s", got)
	}
	before := h.effects()
	for name, token := range map[string]string{
		"unmapped_subject": iss.mint(t, claims(audience, "repo:acme/other:ref:refs/heads/main")),
		"unknown_audience": iss.mint(t, claims("https://github.com/unregistered", tiSubject)),
		"long_lived":       iss.mint(t, map[string]any{"iss": tiIssuerURL, "aud": audience, "sub": tiSubject, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}),
	} {
		if code, body := h.invoke(t, env("ti-"+name), bearer(token)); code != http.StatusUnauthorized {
			t.Fatalf("%s = %d %s, want 401", name, code, body)
		}
	}
	// Another tenant's registration maps the same sub to its own agent: the envelope of this tenant is 404.
	if code, body := h.invoke(t, env("ti-other-tenant"), bearer(iss.mint(t, claims("tool-gw:"+otherTenant, tiSubject)))); code != http.StatusNotFound {
		t.Fatalf("another tenant's registration = %d %s, want 404", code, body)
	}
	if h.effects() != before {
		t.Fatalf("a refused token reached execute: %d -> %d", before, h.effects())
	}
	// One fetch per registration (this tenant's and the other's); every later token of either is served from the cache.
	if hits := iss.hits.Load(); hits != 2 {
		t.Fatalf("JWKS fetched %d times, want 2 (one per registration, then cached)", hits)
	}
	removeTrustedIssuer(t, fx.admin, c2Tenant, "ci")
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, _ = h.invoke(t, env("ti-removed-"+itRandomHex(t, 4)), bearer(iss.mint(t, claims(audience, tiSubject))))
		if code == http.StatusUnauthorized {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("removed registration still verifies: %d", code)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
