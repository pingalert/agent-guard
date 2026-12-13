//go:build integration

// the SSF/CAEP receiver composed by control-api's boot against PostgreSQL and Valkey
// (Testcontainers): the trusted-issuer directory over the application pool, the kill service of the
// kill composition, and the refusal of a boot that enables the receiver without kill.

package main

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
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/ssf"
	"github.com/pingalert/agent-guard/internal/shared/wim/trustedissuers"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	ssfBootIssuer = "https://idp.example.com/tenant-ci"
	ssfBootJWKS   = "https://example.com/keys"
	ssfBootSub    = "repo:acme/payments:ref:refs/heads/main"
	ssfBootSub2   = "repo:acme/payments:ref:refs/heads/release"
	ssfBootAgent  = "01900000-0000-7000-8000-0000000051a1"
	ssfBootAgent2 = "01900000-0000-7000-8000-0000000051a2"
	ssfBootChange = "01900000-0000-7000-8000-0000000051c1"
	ssfBootReg    = "01900000-0000-7000-8000-0000000051d1"
)

// ssfBootIdP is a per-test P-256 IdP key (generated per test; never committed) whose JWKS an httptest
// TLS server serves; it returns the key and sets ssfDirectorySeams to reach that server.
func ssfBootIdP(t *testing.T) *ecdsa.PrivateKey {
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
		"kid": "ssf-boot", "x": pad(key.X), "y": pad(key.Y)}}})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	old := ssfDirectorySeams
	ssfDirectorySeams = trustedissuers.Config{RootCAs: roots, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}
	t.Cleanup(func() { ssfDirectorySeams = old })
	return key
}

// ssfBootSET signs a session-revoked SET for sub (ES256).
func ssfBootSET(t *testing.T, key *ecdsa.PrivateKey, audience, sub, jti string) string {
	t.Helper()
	enc := func(v any) string { raw, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(raw) }
	now := time.Now().Unix()
	input := enc(map[string]any{"alg": "ES256", "kid": "ssf-boot", "typ": "secevent+jwt"}) + "." + enc(map[string]any{
		"iss": ssfBootIssuer, "aud": audience, "iat": now, "jti": jti,
		"sub_id": map[string]any{"format": "iss_sub", "iss": ssfBootIssuer, "sub": sub},
		"events": map[string]any{ssf.EventSessionRevoked: map[string]any{}}})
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

// ssfBootRegister writes tenant A's two agents and its registration of ssfBootIssuer (audience
// tool-gw:<tenant A>, mapping ssfBootSub and ssfBootSub2) under an approved, executed trusted_issuer change
// request, as the owner.
func ssfBootRegister(t *testing.T, admin *sql.DB) {
	t.Helper()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	for i, agent := range []string{ssfBootAgent, ssfBootAgent2} {
		exec(`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
			qualify_eligible, created_at, updated_at, idempotency_key) VALUES ($1, $2, $4, 'hosted', 'hosted', 'enforce', 'optional', $3, true,
			now(), now(), $4)`, agent, tenantA, principalA, fmt.Sprintf("ssf-boot-agent-%d", i))
	}
	subjects := map[string]string{ssfBootSub: ssfBootAgent, ssfBootSub2: ssfBootAgent2}
	payload, _ := json.Marshal(map[string]any{"action": "put", "name": "idp", "issuer": ssfBootIssuer, "audience": "tool-gw:" + tenantA,
		"jwks_uri": ssfBootJWKS, "agent_claim": "sub", "max_lifetime_seconds": 900, "subjects": subjects})
	now := time.Now().UTC()
	exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, created_at, expires_at, decided_at, evidence_ref, evidence_sha256,
		idempotency_key, request_sha256)
		VALUES ($1, $2, 'trusted_issuer', 'trusted-issuer:idp', $3::jsonb, repeat('a', 64), $4, 'admin', $5, 'change-approver', 'approved', 'waiting',
		$6, $7, $6, $8, repeat('b', 64), 'ssf-boot-change', repeat('c', 64))`,
		ssfBootChange, tenantA, string(payload), principalA, itAdminB, now, now.Add(time.Hour), "tenants/"+tenantA+"/sod/"+tenantA+"/"+ssfBootChange+".json")
	raw, _ := json.Marshal(subjects)
	exec(`INSERT INTO trusted_issuers (id, tenant_id, name, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects,
		revision, change_request_id, created_at, updated_at) VALUES ($1, $2, 'idp', $3, $4, $5, 'sub', 900, $6::jsonb, 1, $7, now(), now())`,
		ssfBootReg, tenantA, ssfBootIssuer, "tool-gw:"+tenantA, ssfBootJWKS, string(raw), ssfBootChange)
	exec(`UPDATE sod_change_requests SET execution_state = 'executed', executed_at = now() WHERE id = $1`, ssfBootChange)
}

func ssfGauge(t *testing.T, reg *prometheus.Registry, name, label string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			if label == "" || (len(m.GetLabel()) == 1 && m.GetLabel()[0].GetValue() == label) {
				if m.GetCounter() != nil {
					return m.GetCounter().GetValue()
				}
				return m.GetGauge().GetValue()
			}
		}
	}
	t.Fatalf("%s{%s} is not registered", name, label)
	return 0
}

// TestSSFReceiverAtBoot (F12, F14): with CONTROL_API_SSF_RECEIVER=enabled and kill configured, the boot
// composes the receiver over its own directory (read with Signals) and kill service: tenant A's
// session-revoked SET is 202 and leaves an agent kill by the receiver's principal under ssf.Key; the
// metrics are on control-api's registry; with tenant A suspended, its SET still engages a kill. Enabled
// without the kill configuration, the boot is refused and names the variable.
func TestSSFReceiverAtBoot(t *testing.T) {
	old := processKillRecovery
	processKillRecovery = &killRecoveryGuard{register: func(*kill.Service) error { return nil }}
	t.Cleanup(func() { processKillRecovery = old })
	admin, appDSN, _ := cxPostgres(t)
	seedKillTenants(t, admin, tenantA, tenantB)
	ssfBootRegister(t, admin)
	idp := ssfBootIdP(t)
	addr, password := startValkey(t)
	dir := t.TempDir()
	_, keyPEM := killITKey(t)
	fallback := filepath.Join(dir, "kill-fallback")
	if err := os.MkdirAll(fallback, 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"CONTROL_API_ENVIRONMENT":          "ci",
		"CONTROL_API_DATABASE_URL_FILE":    writeFile(t, dir, "database-url", appDSN),
		"CONTROL_API_VALKEY_ADDR":          addr,
		"CONTROL_API_VALKEY_PASSWORD_FILE": writeFile(t, dir, "valkey-password", password),
		"PLATFORM_ENTITLEMENTS_FILE":       writeFile(t, dir, "entitlements.json", `{"agp.tools":"enabled"}`),
		"CONTROL_API_ROLE_MAP_FILE":        writeFile(t, dir, "role-map.json", `{"groups":{"admins":"admin","readers":"reviewer"}}`),
		"CONTROL_API_SSF_RECEIVER":         "enabled",
	}

	// 1. Enabled without the kill configuration: refused, naming the variable.
	if b, err := newBoot(context.Background(), envMap(env)); err == nil || !strings.Contains(err.Error(), "CONTROL_API_SSF_RECEIVER") {
		if b != nil {
			b.close()
		}
		t.Fatalf("boot with the receiver and no kill = %v", err)
	}

	// 2. With kill configured: composed, and a SET engages the agent kill.
	env["CONTROL_API_KILL_SIGNING_KEY_FILE"] = writeFile(t, dir, "private-key.pem", string(keyPEM))
	env["CONTROL_API_KILL_KEY_ID"] = killITKeyID
	env["CONTROL_API_KILL_FALLBACK_DIR"] = fallback
	b, err := newBoot(context.Background(), envMap(env))
	if err != nil {
		t.Fatalf("boot with the receiver and kill refused: %v", err)
	}
	t.Cleanup(sync.OnceFunc(b.close))
	if b.deps.ssf == nil {
		t.Fatal("the receiver was not composed")
	}
	reg := b.deps.metrics.registry
	if n := ssfGauge(t, reg, "wim_trusted_issuer_directory_registrations", ""); n != 1 {
		t.Fatalf("directory registrations at boot = %v, want 1", n)
	}
	post := func(raw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/ssf/events", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/secevent+jwt")
		rec := httptest.NewRecorder()
		b.comp.handler.ServeHTTP(rec, req)
		return rec
	}
	killOf := func(raw, agent string) {
		t.Helper()
		var scope, scopeID, actor string
		if err := admin.QueryRow(`SELECT scope, scope_id, actor_principal_id::text FROM kill_records WHERE tenant_id = $1 AND idempotency_key = $2`,
			tenantA, ssf.Key(ssfBootReg, raw[:strings.LastIndexByte(raw, '.')])).Scan(&scope, &scopeID, &actor); err != nil {
			t.Fatalf("the receiver's kill: %v", err)
		}
		if scope != "agent" || scopeID != agent || actor != ssf.ReceiverPrincipal {
			t.Fatalf("the receiver's kill = %s/%s by %s", scope, scopeID, actor)
		}
	}
	raw := ssfBootSET(t, idp, "tool-gw:"+tenantA, ssfBootSub, "ssf-boot-1")
	if rec := post(raw); rec.Code != http.StatusAccepted {
		t.Fatalf("SET through the composed listener = %d %s", rec.Code, rec.Body.String())
	}
	killOf(raw, ssfBootAgent)
	if n := ssfGauge(t, reg, "ssf_receiver_sets_total", "engaged"); n != 1 {
		t.Fatalf("ssf_receiver_sets_total{engaged} = %v", n)
	}

	// 3. Tenant A suspended: the composed directory still holds its registration, so its
	// revoking SET engages the other agent's kill.
	if _, err = admin.Exec(`UPDATE tenants SET state = 'suspended' WHERE id = $1`, tenantA); err != nil {
		t.Fatal(err)
	}
	if err = b.deps.ssf.directory.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw = ssfBootSET(t, idp, "tool-gw:"+tenantA, ssfBootSub2, "ssf-boot-suspended")
	if rec := post(raw); rec.Code != http.StatusAccepted {
		t.Fatalf("a suspended tenant's SET = %d %s", rec.Code, rec.Body.String())
	}
	killOf(raw, ssfBootAgent2)
	if n := ssfGauge(t, reg, "ssf_receiver_sets_total", "engaged"); n != 2 {
		t.Fatalf("ssf_receiver_sets_total{engaged} = %v", n)
	}
}
