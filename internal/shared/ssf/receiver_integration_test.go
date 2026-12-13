//go:build integration

package ssf

// the receiver over Postgres 18.6 with every migration: the real trusted-issuer directory
// (governance 0041 and 0046 read with Signals, its JWKS on an httptest TLS server), the real kill service
// and publisher (file stores), and the receipt rows. One IdP issuer is registered by two tenants under
// their own audiences, as a shared issuer would be.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/wim/trustedissuers"

	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	ssfITImage   = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	ssfITJWKS    = "https://example.com/keys"
	ssfITMaker   = "01999999-0000-7000-8000-0000000000d1"
	ssfITChecker = "01999999-0000-7000-8000-0000000000d2"
)

func ssfITHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

var ssfITSeq int

func ssfITID() string {
	ssfITSeq++
	return fmt.Sprintf("01999999-0000-7000-8000-%012x", 0x300000+ssfITSeq)
}

func ssfITExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// ssfITPostgres starts Postgres 18.6 (a randomly named container), applies every migration as the owner
// and returns the owner pool and a tenancy_app pool.
func ssfITPostgres(t *testing.T) (owner, app *sql.DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword := ssfITHex(t, 18), ssfITHex(t, 18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "ah0178-ssf-pg-" + ssfITHex(t, 4), Image: ssfITImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "ssf"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatalf("postgres fixture failed (detail withheld): %T", err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	dsn := func(user, pass string) string {
		u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: net.JoinHostPort(host, port.Port()), Path: "/ssf"}
		u.RawQuery = "sslmode=disable"
		return u.String()
	}
	if owner, err = sql.Open("postgres", dsn("postgres", password)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for err = owner.PingContext(ctx); err != nil && time.Now().Before(deadline); err = owner.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = (migrate.Runner{DB: owner, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE ssf TO tenancy_app"} {
		ssfITExec(t, owner, stmt)
	}
	if app, err = sql.Open("postgres", dsn("tenancy_app", appPassword)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return owner, app
}

// ssfITSeed writes an active tenant, a live agent per subject and its registration of tIssuer under
// audience mapping those subjects (an approved trusted_issuer change request, executed as the sod execute
// step would), and returns the registration id.
func ssfITSeed(t *testing.T, owner *sql.DB, tenant, audience string, subjects map[string]string) string {
	t.Helper()
	ssfITExec(t, owner, `INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "ssf-"+tenant)
	ssfITExec(t, owner, `INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, 'active', $1)`, tenant, "ssf-"+tenant[len(tenant)-4:])
	for _, agent := range subjects {
		ssfITExec(t, owner, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
			qualify_eligible, created_at, updated_at, idempotency_key) VALUES ($1, $2, $3, 'hosted', 'hosted', 'enforce', 'optional', $4, true,
			now(), now(), $3)`, agent, tenant, "ssf-"+agent, ssfITMaker)
	}
	payload, _ := json.Marshal(map[string]any{"action": "put", "name": "idp", "issuer": tIssuer, "audience": audience,
		"jwks_uri": ssfITJWKS, "agent_claim": "sub", "max_lifetime_seconds": 900, "subjects": subjects})
	change, id, now := ssfITID(), ssfITID(), time.Now().UTC()
	ssfITExec(t, owner, `INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, created_at, expires_at, decided_at, evidence_ref, evidence_sha256,
		idempotency_key, request_sha256)
		VALUES ($1, $2, 'trusted_issuer', 'trusted-issuer:idp', $3::jsonb, repeat('a', 64), $4, 'admin', $5, 'change-approver', 'approved', 'waiting',
		$6, $7, $6, $8, repeat('b', 64), $9, repeat('c', 64))`,
		change, tenant, string(payload), ssfITMaker, ssfITChecker, now, now.Add(time.Hour), "tenants/"+tenant+"/sod/"+tenant+"/"+change+".json", "it-"+change)
	raw, _ := json.Marshal(subjects)
	ssfITExec(t, owner, `INSERT INTO trusted_issuers (id, tenant_id, name, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects,
		revision, change_request_id, created_at, updated_at) VALUES ($1, $2, 'idp', $3, $4, $5, 'sub', 900, $6::jsonb, 1, $7, now(), now())`,
		id, tenant, tIssuer, audience, ssfITJWKS, string(raw), change)
	ssfITExec(t, owner, `UPDATE sod_change_requests SET execution_state = 'executed', executed_at = now() WHERE id = $1`, change)
	return id
}

// ssfITJWKSServer serves s's JWKS over TLS and returns the directory seams that reach it.
func ssfITJWKSServer(t *testing.T, s *signer) (*x509.CertPool, func(ctx context.Context, network, addr string) (net.Conn, error)) {
	t.Helper()
	pad := func(n *big.Int) string {
		out := make([]byte, 32)
		n.FillBytes(out)
		return base64.RawURLEncoding.EncodeToString(out)
	}
	doc, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
		"kid": s.kid, "x": pad(s.key.X), "y": pad(s.key.Y)}}})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return roots, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
}

// TestReceiverOverPostgres (F6, F9, F14, F18): a session-revoked SET from tenant A's registration
// engages one agent kill in tenant A as ReceiverPrincipal under Key, which the database read the
// control-api points use denies at once, and leaves its receipt in A only; the same SET again while that
// kill is live is held; after a re-enable the same SET, a re-encoded and a re-signed copy engage nothing
// new; one IdP disable's second event is held, and after that kill's re-enable a further event kills
// again; tenant B's registration of the same issuer and sub kills only B's agent; an unmapped sub writes
// nothing; a suspended or offboarding tenant's SETs still act (governance 0046) and an offboarded tenant's
// answer invalid_key.
func TestReceiverOverPostgres(t *testing.T) {
	const (
		tAgentA2      = "01999999-0000-7000-8000-00000000aa02"
		tAgentA3      = "01999999-0000-7000-8000-00000000aa03"
		tSubSuspended = "repo:acme/payments:ref:refs/heads/suspended"
		tSubOffboard  = "repo:acme/payments:ref:refs/heads/offboarding"
	)
	owner, app := ssfITPostgres(t)
	tenantBAudience := "tool-gw:" + tTenantB
	regA := ssfITSeed(t, owner, tTenantA, tAudience, map[string]string{tSub: tAgentA, tSubSuspended: tAgentA2, tSubOffboard: tAgentA3})
	regB := ssfITSeed(t, owner, tTenantB, tenantBAudience, map[string]string{tSub: tAgentB})
	idp := newSigner(t, tKid) // the one IdP key both tenants' registrations fetch
	roots, dial := ssfITJWKSServer(t, idp)
	dir, err := trustedissuers.New(trustedissuers.Config{DB: app, RootCAs: roots, Dial: dial, Signals: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = dir.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // generated per test; never committed
	if err != nil {
		t.Fatal(err)
	}
	snapSigner, err := kill.NewSigner("ssf-it", priv)
	if err != nil {
		t.Fatal(err)
	}
	snapVerifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{"ssf-it": &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := kill.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := kill.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kill.NewPublisher(kill.PublisherConfig{Records: kill.PostgresRecords{DB: app}, Primary: primary, Fallback: fallback,
		Signer: snapSigner, Verifier: snapVerifier, TTL: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	kills := kill.NewService(app, pub)
	recv, err := New(Config{Issuers: dir, Kills: KillService{Service: kills, DB: app}, Receipts: PostgresReceipts{DB: app}})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(recv)
	post := func(raw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/ssf/events", strings.NewReader(raw))
		req.Header.Set("Content-Type", secEventType)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := owner.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	killsIn := func(tenant string) int {
		return count(`SELECT count(*) FROM kill_records WHERE tenant_id = $1`, tenant)
	}
	liveIn := func(tenant string) int {
		return count(`SELECT count(*) FROM kill_records WHERE tenant_id = $1 AND reenabled_at IS NULL`, tenant)
	}
	receipts := func(tenant, result string) int { // result "" counts every ssf.receive row
		return count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'ssf.receive'
			AND ($2 = '' OR payload_redacted->>'result' = $2)`, tenant, result)
	}
	denied := func(tenant, agent string) bool {
		t.Helper()
		tctx, err := tenancy.WithTenant(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		d, err := (kill.PostgresChecker{DB: app}).Check(tctx, kill.Subject{TenantID: tenant, AgentID: agent, Tool: "dataset.read", Purpose: "evaluate"})
		if err != nil {
			t.Fatal(err)
		}
		return d.Denied
	}
	operator := func(key string) context.Context {
		tctx, err := tenancy.WithTenant(ctx, tTenantA)
		if err != nil {
			t.Fatal(err)
		}
		return kill.WithActor(tctx, kill.Actor{PrincipalID: ssfITMaker, Role: "operator", RequestID: ssfITID(),
			TraceID: "4bf92f3577b34da6a3ce929d0e0e4736", SpanID: "00f067aa0ba902b7", IdempotencyKey: key})
	}
	reenable := func(killID, agentID, n string) { // an operator acknowledges, then re-enables
		t.Helper()
		if _, err := kills.Acknowledge(operator("ssf-it-ack-"+n), killID); err != nil {
			t.Fatal(err)
		}
		agentScope := "agent"
		if _, _, err := kills.Reenable(operator("ssf-it-reenable-"+n), killID, kill.ReenableInput{Scope: &agentScope, ScopeID: &agentID}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	rawA := idp.sign(t, idp.header(), claimsOf(now, "jti-it-a"))
	keyA := Key(regA, signingInputOf(rawA))
	killA := kill.KillID(tTenantA, keyA)

	// 1. Engaged in tenant A, denied at once by the database read; the receipt is A's only.
	if rec := post(rawA); rec.Code != http.StatusAccepted {
		t.Fatalf("A's SET = %d %s", rec.Code, rec.Body.String())
	}
	var scope, scopeID, reason, actor string
	var expires sql.NullTime
	if err = owner.QueryRow(`SELECT scope, scope_id, reason, actor_principal_id::text, expires_at FROM kill_records WHERE tenant_id = $1 AND idempotency_key = $2`,
		tTenantA, keyA).Scan(&scope, &scopeID, &reason, &actor, &expires); err != nil {
		t.Fatalf("A's kill row: %v", err)
	}
	if scope != "agent" || scopeID != tAgentA || reason != "ssf:caep.session-revoked" || actor != ReceiverPrincipal || expires.Valid {
		t.Fatalf("A's kill = %s/%s %q by %s expires %v", scope, scopeID, reason, actor, expires)
	}
	if !denied(tTenantA, tAgentA) || denied(tTenantB, tAgentB) {
		t.Fatalf("after A's SET: A denied %v, B denied %v", denied(tTenantA, tAgentA), denied(tTenantB, tAgentB))
	}
	if n := killsIn(tTenantB); n != 0 {
		t.Fatalf("tenant B has %d kills after A's SET", n)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'kill.engage' AND actor = $2`, tTenantA,
		"principal:"+digest("ent-harness/actor/v1:"+tTenantA+":"+ReceiverPrincipal)); n != 1 {
		t.Fatalf("A's kill.engage rows by the receiver = %d", n)
	}
	if a, b := receipts(tTenantA, ""), receipts(tTenantB, ""); a != 1 || b != 0 {
		t.Fatalf("ssf.receive rows after A's SET: A %d, B %d", a, b)
	}
	var payload []byte
	if err = owner.QueryRow(`SELECT payload_redacted FROM audit_events WHERE tenant_id = $1 AND action = 'ssf.receive' AND actor = 'service:ssf-receiver'
		AND resource = 'trusted_issuer' AND outcome = 'success'`, tTenantA).Scan(&payload); err != nil {
		t.Fatalf("A's receipt: %v", err)
	}
	var got map[string]string
	if err = json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if want := []string{"event", "jti_sha256", "kill_id_sha256", "result", "set_sha256", "trusted_issuer_id_sha256"}; !reflect.DeepEqual(keys, want) ||
		got["result"] != "engaged" || got["kill_id_sha256"] != kill.IDDigest(killA) {
		t.Fatalf("A's receipt = %v", got)
	}

	// 2. The same SET again while its kill is live: held against that kill, no second kill.
	if rec := post(rawA); rec.Code != http.StatusAccepted || killsIn(tTenantA) != 1 {
		t.Fatalf("A's SET again = %d %s, kills %d", rec.Code, rec.Body.String(), killsIn(tTenantA))
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'ssf.receive' AND payload_redacted->>'result' = 'held'
		AND payload_redacted->>'kill_id_sha256' = $2`, tTenantA, kill.IDDigest(killA)); n != 1 {
		t.Fatalf("held receipts on A's kill = %d", n)
	}

	// 3. The kill is re-enabled; the same SET, a re-encoded and a re-signed copy find it (replayed) and
	// engage nothing.
	reenable(killA, tAgentA, "1")
	for i, raw := range []string{rawA, reencoded(rawA), highS(t, rawA)} {
		if rec := post(raw); rec.Code != http.StatusAccepted || denied(tTenantA, tAgentA) || killsIn(tTenantA) != 1 {
			t.Fatalf("copy %d of A's SET after the re-enable = %d %s, denied %v, kills %d", i, rec.Code, rec.Body.String(),
				denied(tTenantA, tAgentA), killsIn(tTenantA))
		}
	}
	if n := receipts(tTenantA, "replayed"); n != 3 {
		t.Fatalf("replayed receipts = %d", n)
	}

	// 4. One IdP disable sends several events: the first kills, the next is held against that kill; after
	// its re-enable a further event kills again.
	rawA2 := idp.sign(t, idp.header(), claimsOf(now, "jti-it-a2"))
	rawA3 := idp.sign(t, idp.header(), with(claimsOf(now, "jti-it-a3"), "events", map[string]any{EventAccountDisabled: map[string]any{}}))
	killA2 := kill.KillID(tTenantA, Key(regA, signingInputOf(rawA2)))
	for _, raw := range []string{rawA2, rawA3} {
		if rec := post(raw); rec.Code != http.StatusAccepted {
			t.Fatalf("disable event = %d %s", rec.Code, rec.Body.String())
		}
	}
	if killsIn(tTenantA) != 2 || liveIn(tTenantA) != 1 || !denied(tTenantA, tAgentA) ||
		count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'ssf.receive' AND payload_redacted->>'result' = 'held'
			AND payload_redacted->>'kill_id_sha256' = $2`, tTenantA, kill.IDDigest(killA2)) != 1 {
		t.Fatalf("two disable events: kills %d, live %d, denied %v", killsIn(tTenantA), liveIn(tTenantA), denied(tTenantA, tAgentA))
	}
	reenable(killA2, tAgentA, "2")
	if rec := post(idp.sign(t, idp.header(), claimsOf(now, "jti-it-a4"))); rec.Code != http.StatusAccepted ||
		killsIn(tTenantA) != 3 || liveIn(tTenantA) != 1 || !denied(tTenantA, tAgentA) {
		t.Fatalf("an event after the re-enable = %d, kills %d, live %d", rec.Code, killsIn(tTenantA), liveIn(tTenantA))
	}

	// 5. Tenant B's registration of the same issuer and sub: B's agent and B's receipt only.
	receiptsA := receipts(tTenantA, "")
	rawB := idp.sign(t, idp.header(), with(claimsOf(now, "jti-it-b"), "aud", tenantBAudience))
	if rec := post(rawB); rec.Code != http.StatusAccepted {
		t.Fatalf("B's SET = %d %s", rec.Code, rec.Body.String())
	}
	if n := count(`SELECT count(*) FROM kill_records WHERE tenant_id = $1 AND scope_id = $2 AND idempotency_key = $3`, tTenantB, tAgentB,
		Key(regB, signingInputOf(rawB))); n != 1 || !denied(tTenantB, tAgentB) || killsIn(tTenantA) != 3 {
		t.Fatalf("B's SET: B kills %d, B denied %v, A kills %d", n, denied(tTenantB, tAgentB), killsIn(tTenantA))
	}
	if a, b := receipts(tTenantA, ""), receipts(tTenantB, ""); a != receiptsA || b != 1 {
		t.Fatalf("ssf.receive rows after B's SET: A %d (was %d), B %d", a, receiptsA, b)
	}

	// 6. A sub A's registration does not map: nothing written.
	before := count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tTenantA)
	unmapped := idp.sign(t, idp.header(), with(claimsOf(now, "jti-it-unmapped"), "sub_id", map[string]any{"format": "iss_sub", "iss": tIssuer, "sub": "repo:acme/other"}))
	if rec := post(unmapped); rec.Code != http.StatusAccepted || count(`SELECT count(*) FROM audit_events WHERE tenant_id = $1`, tTenantA) != before ||
		killsIn(tTenantA) != 3 {
		t.Fatalf("unmapped SET = %d", rec.Code)
	}

	// 7. Suspended, then offboarding: the registration still answers SETs (governance 0046),
	// so each revoking SET engages its agent's kill in A as the receiver and is receipted. An operator's
	// live kill on the suspended tenant's agent does not hold the SET: only the receiver's own kill does.
	// Offboarded: the registration drops out and a SET answers invalid_key.
	agentScope, manualAgent, manualReason := "agent", tAgentA2, "operator stop"
	if _, created, err := kills.Engage(operator("ssf-it-manual"), kill.EngageInput{Scope: &agentScope, ScopeID: &manualAgent,
		Reason: &manualReason}); err != nil || !created || !denied(tTenantA, tAgentA2) {
		t.Fatalf("the operator's kill on agent A2: created %v, err %v", created, err)
	}
	for _, c := range []struct{ state, sub, agent, jti string }{
		{"suspended", tSubSuspended, tAgentA2, "jti-it-suspended"},
		{"offboarding", tSubOffboard, tAgentA3, "jti-it-offboarding"},
	} {
		ssfITExec(t, owner, `UPDATE tenants SET state = $2 WHERE id = $1`, tTenantA, c.state)
		if err = dir.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		kills0, engaged0 := killsIn(tTenantA), receipts(tTenantA, "engaged")
		raw := idp.sign(t, idp.header(), with(claimsOf(now, c.jti), "sub_id", map[string]any{"format": "iss_sub", "iss": tIssuer, "sub": c.sub}))
		rec := post(raw)
		if rec.Code != http.StatusAccepted || killsIn(tTenantA) != kills0+1 || receipts(tTenantA, "engaged") != engaged0+1 ||
			count(`SELECT count(*) FROM kill_records WHERE tenant_id = $1 AND scope = 'agent' AND scope_id = $2 AND actor_principal_id = $3
				AND idempotency_key = $4`, tTenantA, c.agent, ReceiverPrincipal, Key(regA, signingInputOf(raw))) != 1 {
			t.Fatalf("a %s tenant's SET = %d %s, kills %d (was %d), engaged receipts %d (was %d)", c.state, rec.Code, rec.Body.String(),
				killsIn(tTenantA), kills0, receipts(tTenantA, "engaged"), engaged0)
		}
	}
	ssfITExec(t, owner, `UPDATE tenants SET state = 'offboarded' WHERE id = $1`, tTenantA)
	if err = dir.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if rec := post(idp.sign(t, idp.header(), claimsOf(now, "jti-it-offboarded"))); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), `"invalid_key"`) {
		t.Fatalf("an offboarded tenant's SET = %d %s", rec.Code, rec.Body.String())
	}
}
