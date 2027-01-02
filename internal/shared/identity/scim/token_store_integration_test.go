//go:build integration

// the SCIM token API and store against PostgreSQL 18.6 with every embedded migration applied (the
// principalsDB fixture), called as tenancy_app with a tenant and a verified admin identity bound, as the human chain
// binds them.

package scim_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	itAdminA    = "01900000-0000-7000-8000-00000000a301"
	itAdminB    = "01900000-0000-7000-8000-00000000b301"
	itAbsentTok = "01900000-0000-7000-8000-00000000a4ff"
	itBaseURL   = "https://scim.example.invalid/scim/v2"
	tokensPath  = "/v1/identity/scim-tokens"
)

type tokenAPI struct {
	t *testing.T
	h http.Handler
}

func newTokenAPI(t *testing.T, app *sql.DB, base string) tokenAPI {
	return tokenAPI{t: t, h: scim.NewTokenHandler(scim.NewTokenService(app, scim.TokenConfig{BaseURL: base}))}
}

func (a tokenAPI) call(tenant, principal, method, path, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		a.t.Fatal(err)
	}
	ctx = audit.WithVerifiedIdentity(ctx, "admin", principal)
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx))
	if w.Header().Get("Cache-Control") != "no-store" {
		a.t.Fatalf("no-store missing on %s %s", method, path)
	}
	return w
}

// create mints a token for tenant; want is the expected status.
func (a tokenAPI) create(tenant, principal, body string, want int) scim.CreatedToken {
	a.t.Helper()
	w := a.call(tenant, principal, http.MethodPost, tokensPath, body)
	if w.Code != want {
		a.t.Fatalf("create %s = %d %s, want %d", body, w.Code, w.Body.String(), want)
	}
	var out scim.CreatedToken
	if want == http.StatusCreated {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			a.t.Fatal(err)
		}
	}
	return out
}

func (a tokenAPI) list(tenant, principal string) scim.TokenList {
	a.t.Helper()
	w := a.call(tenant, principal, http.MethodGet, tokensPath, "")
	if w.Code != http.StatusOK {
		a.t.Fatalf("list = %d %s", w.Code, w.Body.String())
	}
	var out scim.TokenList
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		a.t.Fatal(err)
	}
	return out
}

func liveIDs(l scim.TokenList) map[string]bool {
	out := map[string]bool{}
	for _, it := range l.Items {
		if it.RevokedAt == nil {
			out[it.ID] = true
		}
	}
	return out
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func digestOf(token string) string {
	return strings.TrimPrefix(scim.BearerSecretName(token), "scim/token/")
}

func tokenRows(t *testing.T, admin *sql.DB) int {
	t.Helper()
	var n int
	if err := admin.QueryRow(`SELECT count(*) FROM scim_tokens`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func ownerExec(t *testing.T, admin *sql.DB, stmt string) {
	t.Helper()
	if _, err := admin.Exec(stmt); err != nil {
		t.Fatal(err)
	}
}

// TestCreateScimTokenReturnsTokenOnceAndStoresHash : the token is in the 201 only; the row holds its SHA-256.
func TestCreateScimTokenReturnsTokenOnceAndStoresHash(t *testing.T) {
	admin, app := principalsDB(t)
	api := newTokenAPI(t, app, itBaseURL)
	w := api.call(itTenA, itAdminA, http.MethodPost, tokensPath, `{"label":"Okta production"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	var created scim.CreatedToken
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Token == "" || !uuidV7Re.MatchString(created.ID) || created.CreatedAt.IsZero() || created.SCIMBaseURL != itBaseURL {
		t.Fatalf("created = %s", w.Body.String())
	}
	var stored string
	if err := admin.QueryRow(`SELECT token_sha256 FROM scim_tokens WHERE id = $1`, created.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != sha256Hex(created.Token) {
		t.Fatal("stored digest is not sha256(token)")
	}
	var rowText string
	if err := admin.QueryRow(`SELECT string_agg(row_to_json(s)::text, '') FROM scim_tokens s`).Scan(&rowText); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rowText, created.Token) {
		t.Fatal("a scim_tokens row holds the token")
	}
	lw := api.call(itTenA, itAdminA, http.MethodGet, tokensPath, "")
	if lw.Code != http.StatusOK || strings.Contains(lw.Body.String(), created.Token) || strings.Contains(lw.Body.String(), `"token"`) ||
		strings.Contains(lw.Body.String(), stored) {
		t.Fatalf("list = %d %s", lw.Code, lw.Body.String())
	}
	list := api.list(itTenA, itAdminA)
	if len(list.Items) != 1 || list.Items[0].ID != created.ID || list.Items[0].Label != "Okta production" ||
		list.Items[0].CreatedBy != itAdminA || list.Items[0].LastUsedAt != nil || list.Items[0].RevokedAt != nil {
		t.Fatalf("list = %+v", list)
	}
	// Without a base URL the answer omits scim_base_url.
	bare := newTokenAPI(t, app, "")
	if w := bare.call(itTenA, itAdminA, http.MethodPost, tokensPath, `{"label":"no base"}`); w.Code != http.StatusCreated ||
		strings.Contains(w.Body.String(), "scim_base_url") {
		t.Fatalf("create without a base URL = %d %s", w.Code, w.Body.String())
	}
	// Boundaries: a 64-rune multibyte label and a 4096-byte body are accepted.
	api.create(itTenA, itAdminA, `{"label":"`+strings.Repeat("é", 64)+`"}`, http.StatusCreated)
	body := `{"label":"padded"}`
	api.create(itTenA, itAdminA, body+strings.Repeat(" ", 4096-len(body)), http.StatusCreated)
}

// TestReplacesRevokesOldAtomically : a rotation revokes the old row and mints the new one in one commit; an
// unknown, foreign or revoked replaces is 404 and adds nothing. A rotation whose answer was lost is recovered by a
// create without replaces.
func TestReplacesRevokesOldAtomically(t *testing.T) {
	admin, app := principalsDB(t)
	api := newTokenAPI(t, app, "")
	old := api.create(itTenA, itAdminA, `{"label":"first"}`, http.StatusCreated)
	foreign := api.create(itTenB, itAdminB, `{"label":"tenant b"}`, http.StatusCreated)
	rotated := api.create(itTenA, itAdminA, `{"label":"second","replaces":"`+old.ID+`"}`, http.StatusCreated)
	var revokedBy sql.NullString
	var oldRevoked, newLive bool
	if err := admin.QueryRow(`SELECT revoked_at IS NOT NULL, revoked_by::text FROM scim_tokens WHERE id = $1`, old.ID).Scan(&oldRevoked, &revokedBy); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(`SELECT revoked_at IS NULL FROM scim_tokens WHERE id = $1`, rotated.ID).Scan(&newLive); err != nil {
		t.Fatal(err)
	}
	if !oldRevoked || revokedBy.String != itAdminA || !newLive {
		t.Fatalf("rotation: old revoked %v by %q, new live %v", oldRevoked, revokedBy.String, newLive)
	}
	before := tokenRows(t, admin)
	for name, replaces := range map[string]string{"unknown": itAbsentTok, "foreign": foreign.ID, "revoked": old.ID} {
		w := api.call(itTenA, itAdminA, http.MethodPost, tokensPath, `{"label":"x","replaces":"`+replaces+`"}`)
		if n := tokenRows(t, admin); w.Code != http.StatusNotFound || n != before {
			t.Fatalf("unknown replaces created a token (%s): %d, %d rows, want 404 and %d", name, w.Code, n, before)
		}
	}
	// The lost-answer recovery: the same replaces again is 404; a plain create is 201; both new tokens are live.
	api.create(itTenA, itAdminA, `{"label":"retry","replaces":"`+old.ID+`"}`, http.StatusNotFound)
	recovered := api.create(itTenA, itAdminA, `{"label":"recovered"}`, http.StatusCreated)
	live := liveIDs(api.list(itTenA, itAdminA))
	if !live[rotated.ID] || !live[recovered.ID] || live[old.ID] {
		t.Fatalf("after recovery live = %v", live)
	}
}

// TestScimTokenOtherTenantIs404 : tenant B can neither see, revoke nor replace tenant A's token.
func TestScimTokenOtherTenantIs404(t *testing.T) {
	admin, app := principalsDB(t)
	api := newTokenAPI(t, app, "")
	a := api.create(itTenA, itAdminA, `{"label":"tenant a"}`, http.StatusCreated)
	if w := api.call(itTenB, itAdminB, http.MethodDelete, tokensPath+"/"+a.ID, ""); w.Code != http.StatusNotFound {
		t.Fatalf("other tenant's token revoked: %d", w.Code)
	}
	api.create(itTenB, itAdminB, `{"label":"b","replaces":"`+a.ID+`"}`, http.StatusNotFound)
	if live := liveIDs(api.list(itTenB, itAdminB)); live[a.ID] || len(live) != 0 {
		t.Fatalf("other tenant's token listed: %v", live)
	}
	var revoked bool
	if err := admin.QueryRow(`SELECT revoked_at IS NOT NULL FROM scim_tokens WHERE id = $1`, a.ID).Scan(&revoked); err != nil || revoked {
		t.Fatalf("other tenant's token changed: revoked %v %v", revoked, err)
	}
}

func lastUsed(t *testing.T, admin *sql.DB, id string) sql.NullTime {
	t.Helper()
	var at sql.NullTime
	if err := admin.QueryRow(`SELECT last_used_at FROM scim_tokens WHERE id = $1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// TestScimTokenResolve : the store's bearer lookup.
func TestScimTokenResolve(t *testing.T) {
	admin, app := principalsDB(t)
	api := newTokenAPI(t, app, "")
	store := scim.NewTokenStore(app)
	ctx := context.Background()
	for _, digest := range []string{sha256Hex("placeholder-scim-token-unknown"), "not-a-digest", strings.ToUpper(sha256Hex("x"))} {
		if _, err := store.Resolve(ctx, digest); !errors.Is(err, scim.ErrTokenUnknown) {
			t.Fatalf("unknown digest = %v", err)
		}
	}
	a := api.create(itTenA, itAdminA, `{"label":"a"}`, http.StatusCreated)
	b := api.create(itTenB, itAdminB, `{"label":"b"}`, http.StatusCreated)
	for token, tenant := range map[string]string{a.Token: itTenA, b.Token: itTenB} {
		if got, err := store.Resolve(ctx, digestOf(token)); err != nil || got != tenant {
			t.Fatalf("digest resolved to another tenant: %q %v, want %s", got, err, tenant)
		}
	}
	first := lastUsed(t, admin, a.ID)
	if !first.Valid {
		t.Fatal("last_used_at not set by a resolve")
	}
	if _, err := store.Resolve(ctx, digestOf(a.Token)); err != nil {
		t.Fatal(err)
	}
	if again := lastUsed(t, admin, a.ID); !again.Time.Equal(first.Time) {
		t.Fatal("last_used_at moved within a minute (second call)")
	}
	ownerExec(t, admin, `UPDATE scim_tokens SET last_used_at = now() - interval '59 seconds' WHERE id = '`+a.ID+`'`)
	at59 := lastUsed(t, admin, a.ID)
	if _, err := store.Resolve(ctx, digestOf(a.Token)); err != nil {
		t.Fatal(err)
	}
	if got := lastUsed(t, admin, a.ID); !got.Time.Equal(at59.Time) {
		t.Fatal("last_used_at moved within a minute (59 s)")
	}
	ownerExec(t, admin, `UPDATE scim_tokens SET last_used_at = now() - interval '61 seconds' WHERE id = '`+a.ID+`'`)
	at61 := lastUsed(t, admin, a.ID)
	if _, err := store.Resolve(ctx, digestOf(a.Token)); err != nil {
		t.Fatal(err)
	}
	if got := lastUsed(t, admin, a.ID); !got.Time.After(at61.Time) {
		t.Fatal("last_used_at not refreshed after a minute (61 s)")
	}
	// A usage write that fails never refuses a live token (the revoked read decided).
	ownerExec(t, admin, `UPDATE scim_tokens SET last_used_at = NULL WHERE id = '`+a.ID+`'`)
	ownerExec(t, admin, `REVOKE UPDATE (last_used_at) ON scim_tokens FROM tenancy_app`)
	got, err := store.Resolve(ctx, digestOf(a.Token))
	ownerExec(t, admin, `GRANT UPDATE (last_used_at) ON scim_tokens TO tenancy_app`)
	if err != nil || got != itTenA {
		t.Fatalf("usage write refused the token: %q %v", got, err)
	}
	if w := api.call(itTenA, itAdminA, http.MethodDelete, tokensPath+"/"+a.ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d", w.Code)
	}
	switch _, err := store.Resolve(ctx, digestOf(a.Token)); {
	case err == nil:
		t.Fatal("revoked digest admitted")
	case errors.Is(err, scim.ErrTokenUnknown):
		t.Fatal("revoked digest read as unknown")
	case !errors.Is(err, scim.ErrTokenRevoked):
		t.Fatalf("revoked digest = %v", err)
	}
}

// TestScimTokenLimit : ten live tokens per tenant; a rotation and a revoke make room; the cap is per tenant.
func TestScimTokenLimit(t *testing.T) {
	_, app := principalsDB(t)
	api := newTokenAPI(t, app, "")
	var first scim.CreatedToken
	for i := 0; i < scim.MaxLiveTokens; i++ {
		c := api.create(itTenA, itAdminA, `{"label":"t"}`, http.StatusCreated)
		if i == 0 {
			first = c
		}
	}
	if w := api.call(itTenA, itAdminA, http.MethodPost, tokensPath, `{"label":"eleventh"}`); w.Code != http.StatusTooManyRequests ||
		!strings.Contains(w.Body.String(), "ERROR_CODE_V1_RESOURCE_EXHAUSTED") {
		t.Fatalf("token beyond the limit: %d %s", w.Code, w.Body.String())
	}
	if w := api.call(itTenB, itAdminB, http.MethodPost, tokensPath, `{"label":"b"}`); w.Code != http.StatusCreated {
		t.Fatalf("limit shared across tenants: tenant B create = %d", w.Code)
	}
	if w := api.call(itTenA, itAdminA, http.MethodPost, tokensPath, `{"label":"eleventh"}`); w.Code != http.StatusTooManyRequests {
		t.Fatalf("limit shared across tenants: tenant A create after B = %d", w.Code)
	}
	rotated := api.create(itTenA, itAdminA, `{"label":"rotated","replaces":"`+first.ID+`"}`, http.StatusCreated)
	if w := api.call(itTenA, itAdminA, http.MethodDelete, tokensPath+"/"+rotated.ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d", w.Code)
	}
	api.create(itTenA, itAdminA, `{"label":"room again"}`, http.StatusCreated)
}

// TestScimTokenCreateTakesTenantLock : a create waits for the tenant's token lock, so concurrent creates cannot
// both pass the live-token count.
func TestScimTokenCreateTakesTenantLock(t *testing.T) {
	_, app := principalsDB(t)
	api := newTokenAPI(t, app, "")
	tx, err := app.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, itTenA+":scim-tokens"); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		ctx, err := tenancy.WithTenant(context.Background(), itTenA)
		if err != nil {
			done <- 0
			return
		}
		ctx = audit.WithVerifiedIdentity(ctx, "admin", itAdminA)
		w := httptest.NewRecorder()
		api.h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, tokensPath, strings.NewReader(`{"label":"waits"}`)).WithContext(ctx))
		done <- w.Code
	}()
	select {
	case code := <-done:
		t.Fatalf("create did not take the tenant lock: answered %d while the lock was held", code)
	case <-time.After(500 * time.Millisecond):
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != http.StatusCreated {
			t.Fatalf("create after the lock = %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("create still blocked 10 s after the lock was released")
	}
}

type auditRow struct{ actor, action, resource, outcome, payload string }

func auditRows(t *testing.T, admin *sql.DB, tenant string) []auditRow {
	t.Helper()
	rows, err := admin.Query(`SELECT actor, action, resource, outcome, payload_redacted::text FROM audit_events
		WHERE tenant_id = $1 AND resource = 'scim_token' ORDER BY sequence`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		if err := rows.Scan(&r.actor, &r.action, &r.resource, &r.outcome, &r.payload); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// TestScimTokenAuditRows : a token write whose audit row cannot be written changes nothing; a create, a
// rotation and a revoke write 1, 2 and 1 rows of the Observability shape, recomputed here from the literal domain
// strings (never by calling the package); a repeated DELETE is 204 and writes nothing.
func TestScimTokenAuditRows(t *testing.T) {
	admin, app := principalsDB(t)
	api := newTokenAPI(t, app, "")
	seed := api.create(itTenA, itAdminA, `{"label":"seed"}`, http.StatusCreated)
	before := tokenRows(t, admin)
	ownerExec(t, admin, `REVOKE INSERT ON audit_events FROM tenancy_app`)
	create := api.call(itTenA, itAdminA, http.MethodPost, tokensPath, `{"label":"unaudited"}`)
	rotate := api.call(itTenA, itAdminA, http.MethodPost, tokensPath, `{"label":"unaudited","replaces":"`+seed.ID+`"}`)
	ownerExec(t, admin, `GRANT INSERT ON audit_events TO tenancy_app`)
	if create.Code != http.StatusServiceUnavailable || rotate.Code != http.StatusServiceUnavailable || tokenRows(t, admin) != before ||
		!liveIDs(api.list(itTenA, itAdminA))[seed.ID] {
		t.Fatalf("unaudited token write: create %d, rotation %d, rows %d (want %d), seed live %v", create.Code, rotate.Code,
			tokenRows(t, admin), before, liveIDs(api.list(itTenA, itAdminA))[seed.ID])
	}
	base := len(auditRows(t, admin, itTenA))
	label := "audit-label-words"
	c := api.create(itTenA, itAdminA, `{"label":"`+label+`"}`, http.StatusCreated)
	r := api.create(itTenA, itAdminA, `{"label":"`+label+`","replaces":"`+c.ID+`"}`, http.StatusCreated)
	if w := api.call(itTenA, itAdminA, http.MethodDelete, tokensPath+"/"+r.ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d", w.Code)
	}
	rows := auditRows(t, admin, itTenA)[base:]
	if len(rows) != 4 {
		t.Fatalf("audit rows = %d, want 1 + 2 + 1", len(rows))
	}
	actor := "principal:" + sha256Hex("ent-harness/actor/v1:"+itTenA+":"+itAdminA)
	ref := func(id string) string { return sha256Hex("ent-harness/scim-token/v1:" + id) }
	want := []struct {
		action  string
		payload map[string]string
	}{
		{"identity.scim_token.create", map[string]string{"ref_sha256": ref(c.ID), "rotation": "false"}},
		{"identity.scim_token.revoke", map[string]string{"ref_sha256": ref(c.ID), "reason": "replaced"}},
		{"identity.scim_token.create", map[string]string{"ref_sha256": ref(r.ID), "rotation": "true"}},
		{"identity.scim_token.revoke", map[string]string{"ref_sha256": ref(r.ID), "reason": "revoked"}},
	}
	for i, row := range rows {
		if row.actor != actor || row.action != want[i].action || row.resource != "scim_token" || row.outcome != "success" {
			t.Fatalf("audit row %d = %+v", i, row)
		}
		var got map[string]string
		if err := json.Unmarshal([]byte(row.payload), &got); err != nil || len(got) != len(want[i].payload) {
			t.Fatalf("audit payload keys: row %d = %s", i, row.payload)
		}
		for k, v := range want[i].payload {
			if got[k] != v {
				t.Fatalf("audit payload keys: row %d %s = %q, want %q", i, k, got[k], v)
			}
		}
		for _, secret := range []string{c.Token, r.Token, digestOf(c.Token), digestOf(r.Token), label} {
			if strings.Contains(row.actor+row.payload, secret) {
				t.Fatalf("audit row %d carries a token, digest or label", i)
			}
		}
	}
	if w := api.call(itTenA, itAdminA, http.MethodDelete, tokensPath+"/"+r.ID, ""); w.Code != http.StatusNoContent {
		t.Fatalf("repeated DELETE = %d, want 204", w.Code)
	}
	if n := len(auditRows(t, admin, itTenA)); n != base+4 {
		t.Fatalf("repeated DELETE wrote %d audit rows", n-base-4)
	}
	if w := api.call(itTenA, itAdminA, http.MethodDelete, tokensPath+"/"+itAbsentTok, ""); w.Code != http.StatusNotFound {
		t.Fatalf("absent DELETE = %d", w.Code)
	}
}
