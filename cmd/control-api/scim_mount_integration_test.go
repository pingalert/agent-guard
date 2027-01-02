//go:build integration

// SCIM mount integration (plan command 7): the composed control API with
// CONTROL_API_SCIM enabled over PostgreSQL 18.6 (every embedded migration, principals included)
// and Valkey 9.1.2 (a second Valkey holds the sessions the revoker and the gate act on).

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const (
	scimDeprovisioned = "identity.principal.deprovisioned"
	scimLoginOne      = "01900000-0000-7000-8000-0000000000e1" // login-minted principal ids
	scimLoginTwo      = "01900000-0000-7000-8000-0000000000e2"
	scimLoginThree    = "01900000-0000-7000-8000-0000000000e3"
)

// scimFx is a SCIM-enabled composition with its own Valkey session store.
type scimFx struct {
	*compFx
	sessions *identity.ValkeyStore
	mu       sync.Mutex
	now      time.Time
}

func (s *scimFx) clock() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func (s *scimFx) advance(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = s.now.Add(d)
}

func newSCIMFx(t *testing.T, configure ...func(*deps)) *scimFx {
	t.Helper()
	tokens := filepath.Join(t.TempDir(), "scim-tokens")
	if err := os.MkdirAll(tokens, 0o700); err != nil {
		t.Fatal(err)
	}
	for token, tenant := range map[string]string{scimTokenA: tenantA, scimTokenB: tenantB} {
		writeFile(t, tokens, strings.TrimPrefix(scim.BearerSecretName(token), scimTokenPrefix), tenant)
	}
	addr, password := startValkey(t)
	sessions, err := identity.NewValkeyStore(addr, password, "session:")
	if err != nil {
		t.Fatal(err)
	}
	fx := &scimFx{sessions: sessions, now: time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)}
	fx.compFx = newCompFx(t, false, append([]func(*deps){func(d *deps) {
		d.cfg.scimEnabled, d.cfg.scimTokensDir, d.cfg.scimIssuerName = true, tokens, "agent-guard"
		d.cfg.valkeyAddr, d.cfg.valkeyPassword = addr, password
		d.sessions = sessions
		d.scimClock = fx.clock
	}}, configure...)...)
	return fx
}

func (s *scimFx) scim(t *testing.T, method, path, body, token string) itResp {
	t.Helper()
	r, err := http.NewRequest(method, s.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/scim+json")
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return itResp{resp.StatusCode, string(raw)}
}

func scimUserBody(externalID, userName string) string {
	return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"` + externalID + `","userName":"` + userName + `","active":true}`
}

func (s *scimFx) createUser(t *testing.T, externalID, userName string) string {
	t.Helper()
	r := s.scim(t, http.MethodPost, "/scim/v2/Users", scimUserBody(externalID, userName), scimTokenA)
	if r.code != http.StatusCreated {
		t.Fatalf("create user = %d %s", r.code, r.body)
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(r.body), &out); err != nil || !uuidV7.MatchString(out.ID) {
		t.Fatalf("created = %s %v", r.body, err)
	}
	return out.ID
}

// deprovisionKey is the outbox key of the principal's latest deactivation (scimOutboxKey over
// the recorded deactivated_at, read as the owner).
func (s *scimFx) deprovisionKey(t *testing.T, id string) string {
	t.Helper()
	var at time.Time
	if err := s.admin.QueryRow(`SELECT deactivated_at FROM principals WHERE id = $1 AND deactivated_at IS NOT NULL`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return scimOutboxKey(tenantA, id, at)
}

func (s *scimFx) principalRow(t *testing.T, id string) (active, audited bool, userName string) {
	t.Helper()
	if err := s.admin.QueryRow(`SELECT active, audited, user_name FROM principals WHERE id = $1`, id).Scan(&active, &audited, &userName); err != nil {
		t.Fatal(err)
	}
	return active, audited, userName
}

// auditRows are tenant A's audit rows of action (as the owner, bypassing RLS).
func (s *scimFx) auditRows(t *testing.T, action string) []map[string]string {
	t.Helper()
	rows, err := s.admin.Query(`SELECT actor, resource, outcome, payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY sequence`, tenantA, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]string
	for rows.Next() {
		var actor, resource, outcome, payload string
		if err := rows.Scan(&actor, &resource, &outcome, &payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, map[string]string{"actor": actor, "resource": resource, "outcome": outcome, "payload": payload})
	}
	return out
}

func (s *scimFx) outboxKeys(t *testing.T) []string {
	t.Helper()
	rows, err := s.admin.Query(`SELECT idempotency_key FROM outbox_events WHERE tenant_id = $1 AND event_type = $2 ORDER BY idempotency_key`, tenantA, scimDeprovisioned)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		keys = append(keys, k)
	}
	return keys
}

func (s *scimFx) putSession(t *testing.T, session identity.Session) {
	t.Helper()
	if err := s.sessions.PutSession(context.Background(), session, time.Hour); err != nil {
		t.Fatal(err)
	}
}

// TestSCIMMountIntegration (F5, F12, F13): the mounted SCIM API creates and reads a user;
// another tenant's bearer gets 404 on read, replace and delete and A's row is unchanged; the
// deprovision disables and audits the principal, revokes the sessions stored under its SCIM id
// (through the "session:" namespace of the login store), writes exactly one audit row (digests
// and counts only) and one outbox event under the derived key; a replay is 204 with no new row.
func TestSCIMMountIntegration(t *testing.T) {
	fx := newSCIMFx(t)
	id := fx.createUser(t, "okta|00u1", "Alice@Example.com")
	if r := fx.scim(t, http.MethodGet, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusOK || !strings.Contains(r.body, `"active":true`) {
		t.Fatalf("read = %d %s", r.code, r.body)
	}
	for _, r := range []itResp{
		fx.scim(t, http.MethodGet, "/scim/v2/Users/"+id, "", scimTokenB),
		fx.scim(t, http.MethodPut, "/scim/v2/Users/"+id, scimUserBody("okta|evil", "evil"), scimTokenB),
		fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`, scimTokenB),
		fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenB),
	} {
		if r.code != http.StatusNotFound {
			t.Fatalf("tenant B on A's principal = %d %s", r.code, r.body)
		}
	}
	if active, audited, name := fx.principalRow(t, id); !active || audited || name != "Alice@Example.com" {
		t.Fatalf("A's row changed by B: active=%v audited=%v name=%q", active, audited, name)
	}
	// A session stored under the SCIM principal id (what the revoker can reach).
	fx.putSession(t, liveSession("scim-indexed-session", tenantA, id, "csrf-x", "admins"))
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("deprovision = %d %s", r.code, r.body)
	}
	if _, err := fx.sessions.GetSession(context.Background(), "scim-indexed-session"); err == nil {
		t.Fatal("session under the SCIM principal id not revoked")
	}
	if active, audited, _ := fx.principalRow(t, id); active || !audited {
		t.Fatalf("after deprovision active=%v audited=%v", active, audited)
	}
	assertOneDeprovision := func() {
		t.Helper()
		rows := fx.auditRows(t, scimDeprovisioned)
		if len(rows) != 1 {
			t.Fatalf("deprovision audit rows = %v", rows)
		}
		var payload map[string]string
		if err := json.Unmarshal([]byte(rows[0]["payload"]), &payload); err != nil {
			t.Fatal(err)
		}
		if rows[0]["actor"] != scimAuditActor || rows[0]["resource"] != "principal" || rows[0]["outcome"] != "disabled" ||
			payload["revoked_sessions"] != "1" || payload["principal_sha256"] != scimDigest(id) || len(payload["envelope_sha256"]) != 64 ||
			payload["logins"] != "0" || payload["logins_unclear"] != "0" || len(payload) != 5 {
			t.Fatalf("audit row = %v payload = %v", rows[0], payload)
		}
		if strings.Contains(rows[0]["payload"], id) || strings.Contains(rows[0]["payload"], "alice") {
			t.Fatalf("audit payload carries the principal: %s", rows[0]["payload"])
		}
		if keys := fx.outboxKeys(t); fmt.Sprint(keys) != fmt.Sprint([]string{fx.deprovisionKey(t, id)}) {
			t.Fatalf("outbox keys = %v", keys)
		}
	}
	assertOneDeprovision()
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("replay = %d %s", r.code, r.body)
	}
	assertOneDeprovision()
	if r := fx.scim(t, http.MethodGet, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusOK || !strings.Contains(r.body, `"active":false`) {
		t.Fatalf("read after deprovision = %d %s", r.code, r.body)
	}
	// Groups: create, read, member round trip, and B cannot read A's group.
	group := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"entra-g1","displayName":"Engineers","members":[{"value":"` + id + `"}]}`
	r := fx.scim(t, http.MethodPost, "/scim/v2/Groups", group, scimTokenA)
	if r.code != http.StatusCreated {
		t.Fatalf("group = %d %s", r.code, r.body)
	}
	var g struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(r.body), &g)
	if r := fx.scim(t, http.MethodGet, "/scim/v2/Groups/"+g.ID, "", scimTokenA); r.code != http.StatusOK || !strings.Contains(r.body, id) {
		t.Fatalf("group read = %d %s", r.code, r.body)
	}
	if r := fx.scim(t, http.MethodGet, "/scim/v2/Groups/"+g.ID, "", scimTokenB); r.code != http.StatusNotFound {
		t.Fatalf("foreign group read = %d", r.code)
	}
	// A duplicate of an active user's external id is 409 (a deprovisioned holder is provisioned
	// again instead: TestSCIMPostAfterDeleteAndPatchReactivate).
	fx.createUser(t, "okta|00u2", "Dana@Example.com")
	if r := fx.scim(t, http.MethodPost, "/scim/v2/Users", scimUserBody("okta|00u2", "dup"), scimTokenA); r.code != http.StatusConflict {
		t.Fatalf("duplicate external id = %d %s", r.code, r.body)
	}
}

// markAuditedFails fails MarkAudited a set number of times (a crash between the audit commit
// and the store update).
type markAuditedFails struct {
	scim.PrincipalStore
	mu       sync.Mutex
	failures int
	disable  error
}

func (m *markAuditedFails) MarkAudited(ctx context.Context, tenantID, id string) error {
	m.mu.Lock()
	if m.failures > 0 {
		m.failures--
		m.mu.Unlock()
		return scim.ErrUnavailable
	}
	m.mu.Unlock()
	return m.PrincipalStore.MarkAudited(ctx, tenantID, id)
}

func (m *markAuditedFails) Disable(ctx context.Context, tenantID, id string) error {
	if m.disable != nil {
		return m.disable
	}
	return m.PrincipalStore.Disable(ctx, tenantID, id)
}

// TestSCIMAuditSinkReplay (F13): a retry after the audit committed but MarkAudited failed is
// 204 with still one audit row and one outbox event. The sink directly: recording the same
// deactivation again writes nothing whatever the client key; an active principal is refused;
// a new deactivation after a reactivation writes once more, and its replay writes nothing.
func TestSCIMAuditSinkReplay(t *testing.T) {
	var store *markAuditedFails
	fx := newSCIMFx(t, func(d *deps) {
		store = &markAuditedFails{PrincipalStore: scim.NewPostgresStore(d.db), failures: 1}
		d.scimStore = store
	})
	id := fx.createUser(t, "okta|replay", "replay@example.com")
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusServiceUnavailable {
		t.Fatalf("first delete (MarkAudited fails) = %d %s", r.code, r.body)
	}
	if active, audited, _ := fx.principalRow(t, id); active || audited {
		t.Fatalf("after the failed mark active=%v audited=%v", active, audited)
	}
	if n, k := len(fx.auditRows(t, scimDeprovisioned)), len(fx.outboxKeys(t)); n != 1 || k != 1 {
		t.Fatalf("after the first delete audit=%d outbox=%d", n, k)
	}
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("retry = %d %s", r.code, r.body)
	}
	if _, audited, _ := fx.principalRow(t, id); !audited {
		t.Fatal("retry did not mark the principal audited")
	}
	if n, k := len(fx.auditRows(t, scimDeprovisioned)), len(fx.outboxKeys(t)); n != 1 || k != 1 {
		t.Fatalf("after the retry audit=%d outbox=%d", n, k)
	}

	// The sink directly (the key is the principal's deactivation, not the client key).
	sink := scimAuditSink{db: fx.app}
	rec := func(key string) scim.AuditRecord {
		event := fmt.Sprintf(`{"specversion":"1.0","id":"%s","source":"urn:pingalert:agentguard:identity","type":%q,"subject":"principal",`+
			`"time":"2026-10-07T12:00:00Z","datacontenttype":"application/json","dataschema":"https://schemas.agentguard.pingalert.io/v1/identity-principal-v1.json",`+
			`"tenantid":%q,"idempotencykey":%q,"traceparent":"00-0123456789abcdef0123456789abcdef-0123456789abcdef-01","data":{"result":"disabled","revoked_sessions":"0"}}`,
			randomUUIDv7(), scimDeprovisioned, tenantA, key)
		return scim.AuditRecord{Action: scimDeprovisioned, Result: "disabled", TenantID: tenantA, PrincipalID: id, ActionID: randomUUIDv7(),
			EventID: randomUUIDv7(), IdempotencyKey: key, Envelope: []byte(`{"version":"1"}`), Event: []byte(event)}
	}
	for _, key := range []string{"direct-key-1", "direct-key-2"} {
		if err := sink.Record(context.Background(), rec(key)); err != nil {
			t.Fatalf("record %s: %v", key, err)
		}
	}
	if n, k := len(fx.auditRows(t, scimDeprovisioned)), len(fx.outboxKeys(t)); n != 1 || k != 1 {
		t.Fatalf("same deactivation under other client keys: audit=%d outbox=%d, want 1 and 1", n, k)
	}
	if r := fx.scim(t, http.MethodPut, "/scim/v2/Users/"+id, scimUserBody("okta|replay", "replay@example.com"), scimTokenA); r.code != http.StatusOK {
		t.Fatalf("reactivate = %d %s", r.code, r.body)
	}
	if err := sink.Record(context.Background(), rec("direct-key-1")); !errors.Is(err, scim.ErrUnavailable) {
		t.Fatalf("record for an active principal = %v", err)
	}
	if err := scim.NewPostgresStore(fx.app).Disable(context.Background(), tenantA, id); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"direct-key-1", "direct-key-1"} {
		if err := sink.Record(context.Background(), rec(key)); err != nil {
			t.Fatal(err)
		}
	}
	if n, k := len(fx.auditRows(t, scimDeprovisioned)), len(fx.outboxKeys(t)); n != 2 || k != 2 {
		t.Fatalf("new deactivation: audit=%d outbox=%d, want 2 and 2", n, k)
	}
	if err := sink.Record(context.Background(), scim.AuditRecord{TenantID: tenantA, Event: []byte(`{}`)}); !errors.Is(err, scim.ErrUnavailable) {
		t.Fatalf("invalid record = %v", err)
	}
}

// TestSCIMMountStoreUnavailable (F14, F16): Valkey down during a deprovision is 503 with the
// principal inactive (so the login gate refuses it), unaudited and no audit row; a Postgres failure while disabling is 503,
// and never marks the principal audited; a login gate whose store is down answers 503 and
// keeps the session.
func TestSCIMMountStoreUnavailable(t *testing.T) {
	unreachable, err := sql.Open("postgres", "postgres://nobody:nothing@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unreachable.Close() })
	t.Run("valkey down", func(t *testing.T) {
		fx := newSCIMFx(t, func(d *deps) {
			revoker, err := scim.NewValkeyRevoker(freeAddr(t), "nothing", "session:")
			if err != nil {
				t.Fatal(err)
			}
			d.scimRevoker = revoker
		})
		id := fx.createUser(t, "okta|vk", "vk@example.com")
		if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusServiceUnavailable {
			t.Fatalf("delete with Valkey down = %d %s", r.code, r.body)
		}
		if active, audited, _ := fx.principalRow(t, id); active || audited {
			t.Fatalf("active=%v audited=%v", active, audited)
		}
		if n := len(fx.auditRows(t, scimDeprovisioned)); n != 0 {
			t.Fatalf("audit rows = %d", n)
		}
	})
	t.Run("postgres failure", func(t *testing.T) {
		fx := newSCIMFx(t, func(d *deps) {
			d.scimStore = &markAuditedFails{PrincipalStore: scim.NewPostgresStore(d.db), disable: scim.ErrUnavailable}
		})
		id := fx.createUser(t, "okta|pg", "pg@example.com")
		if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusServiceUnavailable {
			t.Fatalf("delete with the store failing = %d %s", r.code, r.body)
		}
		if _, audited, _ := fx.principalRow(t, id); audited {
			t.Fatal("principal marked audited after a store failure")
		}
		if n := len(fx.auditRows(t, scimDeprovisioned)); n != 0 {
			t.Fatalf("audit rows = %d", n)
		}
	})
	t.Run("gate store down", func(t *testing.T) {
		fx := newSCIMFx(t, func(d *deps) {
			d.scimGate = newSCIMLoginGate(scim.NewPostgresStore(unreachable), unreachable, nil)
		})
		fx.putSession(t, liveSession(sessionA, tenantA, principalA, csrfA, "admins"))
		r := fx.call(t, http.MethodGet, "/v1/tools", "", sessionA, "", "")
		if r.code != http.StatusServiceUnavailable || !strings.Contains(r.body, "ERROR_CODE_V1_UNAVAILABLE") {
			t.Fatalf("gate store down = %d %s", r.code, r.body)
		}
		if _, err := fx.sessions.GetSession(context.Background(), sessionA); err != nil {
			t.Fatal("session deleted while the gate store was down")
		}
	})
}

// gateRequest sends a session request and returns the response with its cookies.
func (s *scimFx) gateRequest(t *testing.T, session string) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, s.srv.URL+"/v1/tools", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

// TestSCIMDeprovisionRefusesLiveSession (F15, F23): login-shaped sessions (minted principal id,
// never the SCIM id) are admitted while their principals are active; after SCIM deprovisions
// one by external_id (DELETE) and one by user name (PATCH active false) both are still
// admitted from the cache until 60 seconds after their lookup and refused at the first request
// at or after it: 401, both cookies cleared, the session deleted and one
// identity.session.refused audit row each (digest actor, match kind only). A session created
// after the deprovision is refused at its first request. The revoker finds no session here, so that the gate alone is
// tested (TestSCIMPatchWithoutPathEndsAccess has the real one).
func TestSCIMDeprovisionRefusesLiveSession(t *testing.T) {
	fx := newSCIMFx(t, func(d *deps) { d.scimRevoker = noRevoker{} })
	byExternal := fx.createUser(t, "okta|00uA", "carol@example.com")
	byName := fx.createUser(t, "okta|00uB", "Bob@Example.com")
	one := liveSession("login-session-one", tenantA, scimLoginOne, "csrf-1", "admins")
	one.Subject = "okta|00uA"
	two := liveSession("login-session-two", tenantA, scimLoginTwo, "csrf-2", "admins")
	two.Subject, two.UserName = "oidc-subject-without-scim-row", "bob@example.com"
	for _, s := range []identity.Session{one, two} {
		fx.putSession(t, s)
		if resp, body := fx.gateRequest(t, s.ID); resp.StatusCode != http.StatusOK {
			t.Fatalf("active principal's session %s = %d %s", s.ID, resp.StatusCode, body)
		}
	}
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+byExternal, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("deprovision = %d %s", r.code, r.body)
	}
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	if r := fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+byName, patch, scimTokenA); r.code != http.StatusOK {
		t.Fatalf("patch deprovision = %d %s", r.code, r.body)
	}
	for _, s := range []identity.Session{one, two} {
		if _, err := fx.sessions.GetSession(context.Background(), s.ID); err != nil {
			t.Fatalf("login session %s unexpectedly revoked", s.ID)
		}
	}
	fx.advance(59 * time.Second)
	for _, s := range []identity.Session{one, two} {
		if resp, _ := fx.gateRequest(t, s.ID); resp.StatusCode != http.StatusOK {
			t.Fatalf("cached admission at +59s for %s = %d", s.ID, resp.StatusCode)
		}
	}
	fx.advance(time.Second)
	for _, s := range []identity.Session{one, two} {
		resp, body := fx.gateRequest(t, s.ID)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "ERROR_CODE_V1_UNAUTHENTICATED") {
			t.Fatalf("deprovisioned session %s at +60s = %d %s", s.ID, resp.StatusCode, body)
		}
		cleared := map[string]bool{}
		for _, c := range resp.Cookies() {
			if c.MaxAge == -1 && c.Value == "" && c.Secure && c.Path == "/" {
				cleared[c.Name] = true
			}
		}
		if !cleared[sessionCookie] || !cleared[csrfCookie] {
			t.Fatalf("cookies not cleared: %v", resp.Cookies())
		}
		if _, err := fx.sessions.GetSession(context.Background(), s.ID); err == nil {
			t.Fatalf("refused session %s not deleted", s.ID)
		}
	}
	// A session created after the deprovision (a new login of the same subject).
	three := liveSession("login-session-three", tenantA, scimLoginThree, "csrf-3", "admins")
	three.Subject = "okta|00uA"
	fx.putSession(t, three)
	if resp, _ := fx.gateRequest(t, three.ID); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("new session of a deprovisioned principal = %d", resp.StatusCode)
	}
	rows := fx.auditRows(t, sessionRefusedAction)
	want := []string{"principal:" + scimDigest(scimLoginOne) + ` {"match":"external_id"}`, "principal:" + scimDigest(scimLoginTwo) + ` {"match":"user_name"}`,
		"principal:" + scimDigest(scimLoginThree) + ` {"match":"external_id"}`}
	var got []string
	for _, r := range rows {
		if r["resource"] != "session" || r["outcome"] != "deprovisioned" {
			t.Fatalf("refusal row = %v", r)
		}
		got = append(got, r["actor"]+" "+r["payload"])
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("refusal audit rows = %v, want %v", got, want)
	}
	var refusalEvents int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE event_type = $1`, sessionRefusedAction).Scan(&refusalEvents); err != nil || refusalEvents != 0 {
		t.Fatalf("refusal outbox events = %d %v", refusalEvents, err)
	}
}

// TestSCIMReprovisionAudited (F12, F13): a user
// deactivated (PATCH active false), reactivated (PUT active true) and deactivated again is
// audited twice: one audit row and one outbox event per deactivation, each event keyed by its
// own deactivation instant; a resend of the second deactivation is a replay (no new row).
func TestSCIMReprovisionAudited(t *testing.T) {
	fx := newSCIMFx(t)
	id := fx.createUser(t, "okta|again", "again@example.com")
	off := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	if r := fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, off, scimTokenA); r.code != http.StatusOK {
		t.Fatalf("first deactivate = %d %s", r.code, r.body)
	}
	first := fx.deprovisionKey(t, id)
	if n, keys := len(fx.auditRows(t, scimDeprovisioned)), fx.outboxKeys(t); n != 1 || fmt.Sprint(keys) != fmt.Sprint([]string{first}) {
		t.Fatalf("after the first deactivate audit=%d outbox=%v", n, keys)
	}
	if r := fx.scim(t, http.MethodPut, "/scim/v2/Users/"+id, scimUserBody("okta|again", "again@example.com"), scimTokenA); r.code != http.StatusOK {
		t.Fatalf("reactivate = %d %s", r.code, r.body)
	}
	if active, audited, _ := fx.principalRow(t, id); !active || !audited {
		t.Fatalf("after reactivation active=%v audited=%v", active, audited)
	}
	if r := fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, off, scimTokenA); r.code != http.StatusOK {
		t.Fatalf("second deactivate = %d %s", r.code, r.body)
	}
	if active, audited, _ := fx.principalRow(t, id); active || !audited {
		t.Fatalf("after the second deactivate active=%v audited=%v", active, audited)
	}
	second := fx.deprovisionKey(t, id)
	if second == first {
		t.Fatal("the second deactivation kept the first deactivation's key")
	}
	want := []string{first, second}
	sort.Strings(want)
	assertTwo := func(stage string) {
		t.Helper()
		if n, keys := len(fx.auditRows(t, scimDeprovisioned)), fx.outboxKeys(t); n != 2 || fmt.Sprint(keys) != fmt.Sprint(want) {
			t.Fatalf("%s: audit=%d outbox=%v, want 2 rows and keys %v", stage, n, keys, want)
		}
	}
	assertTwo("after the second deactivate")
	if r := fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, off, scimTokenA); r.code != http.StatusOK {
		t.Fatalf("resend = %d %s", r.code, r.body)
	}
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("delete of the inactive user = %d %s", r.code, r.body)
	}
	assertTwo("after the resends")
}

// TestSCIMRedeleteAfterReactivation (F12): a
// DELETE is never answered from the handler's replay cache, so a second DELETE after a
// reactivation deprovisions again (principal inactive, one more audit row), also when it resends
// the client's Idempotency-Key.
func TestSCIMRedeleteAfterReactivation(t *testing.T) {
	fx := newSCIMFx(t)
	id := fx.createUser(t, "okta|redel", "redel@example.com")
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("first delete = %d %s", r.code, r.body)
	}
	reactivate := func() {
		t.Helper()
		if r := fx.scim(t, http.MethodPut, "/scim/v2/Users/"+id, scimUserBody("okta|redel", "redel@example.com"), scimTokenA); r.code != http.StatusOK {
			t.Fatalf("reactivate = %d %s", r.code, r.body)
		}
		if active, _, _ := fx.principalRow(t, id); !active {
			t.Fatal("PUT active true did not reactivate")
		}
	}
	reactivate()
	r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA)
	if active, audited, _ := fx.principalRow(t, id); r.code != http.StatusNoContent || active || !audited {
		t.Fatalf("second delete = %d, active=%v audited=%v (answered from the replay cache?)", r.code, active, audited)
	}
	if n, k := len(fx.auditRows(t, scimDeprovisioned)), len(fx.outboxKeys(t)); n != 2 || k != 2 {
		t.Fatalf("second delete audit=%d outbox=%d, want 2 and 2", n, k)
	}
	// The same with a client's key: the resend is carried out too.
	keyed := func() itResp {
		t.Helper()
		req, err := http.NewRequest(http.MethodDelete, fx.srv.URL+"/scim/v2/Users/"+id, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+scimTokenA)
		req.Header.Set("Idempotency-Key", "client-delete-1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return itResp{resp.StatusCode, string(raw)}
	}
	reactivate()
	if r := keyed(); r.code != http.StatusNoContent {
		t.Fatalf("keyed delete = %d %s", r.code, r.body)
	}
	reactivate()
	if r := keyed(); r.code != http.StatusNoContent {
		t.Fatalf("keyed resend = %d %s", r.code, r.body)
	}
	if active, audited, _ := fx.principalRow(t, id); active || !audited {
		t.Fatalf("after a resent client key active=%v audited=%v", active, audited)
	}
	if n := len(fx.auditRows(t, scimDeprovisioned)); n != 4 {
		t.Fatalf("audit rows after the keyed delete and its resend = %d, want 4", n)
	}
}

// sessionEndpoint sends GET /auth/session with the session cookie.
func (s *scimFx) sessionEndpoint(t *testing.T, session string) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, s.srv.URL+"/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

// TestSCIMSessionEndpointRefusesDeprovisioned: GET /auth/session passes the SCIM login
// gate, so it stops reporting a deprovisioned principal's session without waiting for a gated
// request: within the gate's 60-second cache it still answers 200, at the cache expiry it is 401
// with both cookies cleared, the session deleted and one identity.session.refused row; a new
// session of the deprovisioned subject is refused at its first /auth/session. The revoker finds no session here, so that
// the gate alone is tested.
func TestSCIMSessionEndpointRefusesDeprovisioned(t *testing.T) {
	fx := newSCIMFx(t, func(d *deps) { d.scimRevoker = noRevoker{} })
	id := fx.createUser(t, "okta|00uS", "sess@example.com")
	one := liveSession("login-session-endpoint-one", tenantA, scimLoginOne, "csrf-1", "admins")
	one.Subject = "okta|00uS"
	fx.putSession(t, one)
	if resp, body := fx.sessionEndpoint(t, one.ID); resp.StatusCode != http.StatusOK || !strings.Contains(body, scimLoginOne) {
		t.Fatalf("active principal's /auth/session = %d %s", resp.StatusCode, body)
	}
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("deprovision = %d %s", r.code, r.body)
	}
	fx.advance(59 * time.Second)
	if resp, _ := fx.sessionEndpoint(t, one.ID); resp.StatusCode != http.StatusOK {
		t.Fatalf("cached admission at +59s = %d", resp.StatusCode)
	}
	fx.advance(time.Second)
	resp, body := fx.sessionEndpoint(t, one.ID)
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "ERROR_CODE_V1_UNAUTHENTICATED") || strings.Contains(body, scimLoginOne) {
		t.Fatalf("deprovisioned /auth/session at +60s = %d %s", resp.StatusCode, body)
	}
	cleared := map[string]bool{}
	for _, c := range resp.Cookies() {
		if c.MaxAge == -1 && c.Value == "" && c.Secure && c.Path == "/" {
			cleared[c.Name] = true
		}
	}
	if !cleared[sessionCookie] || !cleared[csrfCookie] {
		t.Fatalf("cookies not cleared: %v", resp.Cookies())
	}
	if _, err := fx.sessions.GetSession(context.Background(), one.ID); err == nil {
		t.Fatal("refused session not deleted")
	}
	two := liveSession("login-session-endpoint-two", tenantA, scimLoginTwo, "csrf-2", "admins")
	two.Subject = "okta|00uS"
	fx.putSession(t, two)
	if resp, _ := fx.sessionEndpoint(t, two.ID); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("new session of a deprovisioned principal at /auth/session = %d", resp.StatusCode)
	}
	if rows := fx.auditRows(t, sessionRefusedAction); len(rows) != 2 {
		t.Fatalf("refusal audit rows = %v, want 2", rows)
	}
}

// TestSCIMPostAfterDeleteAndPatchReactivate: a POST of a deleted user's externalId
// provisions the same principal again (201, same id, active) instead of 409; a POST of an
// active holder is still 409; PATCH active=true reactivates a deactivated user; and each later
// deactivation is a new audited deprovision (one audit row and one outbox event each).
func TestSCIMPostAfterDeleteAndPatchReactivate(t *testing.T) {
	fx := newSCIMFx(t)
	id := fx.createUser(t, "okta|repost", "repost@example.com")
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", r.code, r.body)
	}
	r := fx.scim(t, http.MethodPost, "/scim/v2/Users", scimUserBody("okta|repost", "repost.renamed@example.com"), scimTokenA)
	var again struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	if r.code != http.StatusCreated || json.Unmarshal([]byte(r.body), &again) != nil || again.ID != id || !again.Active {
		t.Fatalf("post after delete = %d %s", r.code, r.body)
	}
	if active, audited, name := fx.principalRow(t, id); !active || !audited || name != "repost.renamed@example.com" {
		t.Fatalf("after re-provision active=%v audited=%v name=%q", active, audited, name)
	}
	if r := fx.scim(t, http.MethodPost, "/scim/v2/Users", scimUserBody("okta|repost", "repost@example.com"), scimTokenA); r.code != http.StatusConflict {
		t.Fatalf("post of an active holder = %d %s", r.code, r.body)
	}
	off := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	on := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`
	if r := fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, off, scimTokenA); r.code != http.StatusOK {
		t.Fatalf("deactivate = %d %s", r.code, r.body)
	}
	if r := fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, on, scimTokenA); r.code != http.StatusOK || !strings.Contains(r.body, `"active":true`) {
		t.Fatalf("patch active true = %d %s", r.code, r.body)
	}
	if active, _, _ := fx.principalRow(t, id); !active {
		t.Fatal("PATCH active=true did not reactivate")
	}
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("delete after reactivation = %d %s", r.code, r.body)
	}
	if n, k := len(fx.auditRows(t, scimDeprovisioned)), len(fx.outboxKeys(t)); n != 3 || k != 3 {
		t.Fatalf("deprovisions audited = %d, outbox = %d, want 3 and 3", n, k)
	}
}
