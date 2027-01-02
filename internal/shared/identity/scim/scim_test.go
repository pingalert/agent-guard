package scim_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const (
	tenantA = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
	tenantB = "018f6b2a-7c3e-7a11-ab4d-9e0f1a2b3c4f"
	tokenA  = "recorded-bearer-a"
	tokenB  = "recorded-bearer-b"
	emailA  = "ada.recorded@example.invalid"
)

type spyLog struct {
	mu    sync.Mutex
	lines []string
}

func (s *spyLog) Sync(kind, result string, revoked int) {
	s.mu.Lock()
	s.lines = append(s.lines, kind+" "+result)
	s.mu.Unlock()
	_ = revoked
}

func (s *spyLog) joined() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

type spyMetrics struct {
	mu      sync.Mutex
	lines   []string
	revoked []int
}

// counts is every observation with its number of ended sessions.
func (s *spyMetrics) counts() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for i, line := range s.lines {
		out = append(out, fmt.Sprint(line, " ", s.revoked[i]))
	}
	return strings.Join(out, "\n")
}

func (s *spyMetrics) Observe(kind, result string, revoked int) {
	s.mu.Lock()
	s.lines = append(s.lines, kind+" "+result)
	s.revoked = append(s.revoked, revoked)
	s.mu.Unlock()
}

func (s *spyMetrics) joined() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

// fakeRevoker is a session store that is a list.
type fakeRevoker struct {
	mu     sync.Mutex
	fail   bool
	live   []scim.LiveSession
	signed int
}

func (f *fakeRevoker) Find(_ context.Context, tenantID string, match func(scim.LiveSession) bool) ([]scim.LiveSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, errors.New("session store unavailable")
	}
	var found []scim.LiveSession
	for _, s := range f.live {
		if s.TenantID == tenantID && match(s) {
			found = append(found, s)
		}
	}
	return found, nil
}

func (f *fakeRevoker) End(_ context.Context, tenantID string, sessions []scim.LiveSession) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return 0, errors.New("session store unavailable")
	}
	before := len(f.live)
	f.live = slices.DeleteFunc(f.live, func(s scim.LiveSession) bool { return s.TenantID == tenantID && slices.Contains(sessions, s) })
	return before - len(f.live), nil
}

// signIn adds a session that holds subject and userName, kept under the principal id.
func (f *fakeRevoker) signIn(tenantID, principalID, subject, userName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signed++
	f.live = append(f.live, scim.LiveSession{ID: fmt.Sprint("session-", f.signed), TenantID: tenantID, PrincipalID: principalID, Subject: subject, UserName: userName})
}

// plant adds n sessions that hold no more than the principal id.
func (f *fakeRevoker) plant(tenantID, principalID string, n int) {
	for range n {
		f.signIn(tenantID, principalID, "", "")
	}
}

func (f *fakeRevoker) count(tenantID, principalID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, s := range f.live {
		if s.TenantID == tenantID && s.PrincipalID == principalID {
			n++
		}
	}
	return n
}

type auditLog struct {
	blind bool // which logins are covered cannot be read
	mu    sync.Mutex
	recs  []scim.AuditRecord
	// ended is what RecordSessionsEnded was told: tenant, principal and count.
	ended []string
	fail  bool
}

func (a *auditLog) RecordSessionsEnded(_ context.Context, tenantID, principalID string, sessions int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return errors.New("audit sink unavailable")
	}
	a.ended = append(a.ended, fmt.Sprint(tenantID, " ", principalID, " ", sessions))
	return nil
}

func (a *auditLog) setFail(v bool) {
	a.mu.Lock()
	a.fail = v
	a.mu.Unlock()
}

func (a *auditLog) Record(_ context.Context, rec scim.AuditRecord) error {
	a.mu.Lock()
	if a.fail {
		a.mu.Unlock()
		return errors.New("audit sink unavailable")
	}
	a.recs = append(a.recs, rec)
	a.mu.Unlock()
	return nil
}

// Uncovered compares logins with those of the principal's records, which are one deactivation's in every test here.
func (a *auditLog) Uncovered(_ context.Context, tenantID, principalID string, logins []string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.blind {
		return nil, errors.New("audit sink unavailable")
	}
	var left []string
	for _, login := range logins {
		if !slices.ContainsFunc(a.recs, func(rec scim.AuditRecord) bool {
			return rec.TenantID == tenantID && rec.PrincipalID == principalID && slices.Contains(rec.Logins.Theirs, login)
		}) {
			left = append(left, login)
		}
	}
	return left, nil
}

func (a *auditLog) has(action string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, rec := range a.recs {
		if rec.Action == action {
			return true
		}
	}
	return false
}

type countingSecrets struct {
	inner secrets.SecretProvider
	mu    sync.Mutex
	names []string
}

func (c *countingSecrets) Get(ctx context.Context, name string) ([]byte, error) {
	c.mu.Lock()
	c.names = append(c.names, name)
	c.mu.Unlock()
	return c.inner.Get(ctx, name)
}

func (c *countingSecrets) calls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.names...)
}

type harness struct {
	handler http.Handler
	store   *scim.MemoryStore
	revoker *fakeRevoker
	audit   *auditLog
	logs    *spyLog
	metrics *spyMetrics
	secrets *countingSecrets
}

func newHarness(t *testing.T, enabled bool) *harness {
	t.Helper()
	store := scim.NewMemoryStore()
	revoker := &fakeRevoker{}
	audit := &auditLog{}
	logs := &spyLog{}
	metrics := &spyMetrics{}
	provider := &countingSecrets{inner: secrets.NewLocalStub(map[string][]byte{
		scim.BearerSecretName(tokenA): []byte(tenantA),
		scim.BearerSecretName(tokenB): []byte(tenantB),
	})}
	handler := scim.NewHandler(scim.Config{Enabled: enabled, Environment: "staging", IssuerName: "staging"}, scim.Deps{
		Secrets: provider, Store: store, Sessions: revoker, Audit: audit, Metrics: metrics, Log: logs,
	})
	return &harness{handler: handler, store: store, revoker: revoker, audit: audit, logs: logs, metrics: metrics, secrets: provider}
}

func (h *harness) do(t *testing.T, method, path, token string, body []byte, idem string) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec.Result()
}

func userBody(externalID, userName string, active bool) string {
	return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"` + externalID + `","userName":"` + userName + `","active":` + boolText(active) + `,"tenant_id":"` + tenantB + `"}`
}

func boolText(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func assertError(t *testing.T, resp *http.Response, status int) {
	t.Helper()
	body := readBody(t, resp)
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d, body %s", resp.StatusCode, status, body)
	}
	if _, err := contracts.ParseErrorJSON(body); err != nil {
		t.Fatalf("error body: %v %s", err, body)
	}
	if strings.Contains(string(body), tokenA) || strings.Contains(string(body), tokenB) || strings.Contains(string(body), emailA) {
		t.Fatalf("error leaked material: %s", body)
	}
}

func assertNoMaterial(t *testing.T, h *harness) {
	t.Helper()
	for _, text := range []string{h.logs.joined(), h.metrics.joined()} {
		if strings.Contains(text, tokenA) || strings.Contains(text, tokenB) || strings.Contains(text, emailA) || strings.Contains(text, "00u1recordeddelete01") {
			t.Fatalf("telemetry leaked material: %s", text)
		}
	}
}

func createUser(t *testing.T, h *harness, token, externalID string, active bool) string {
	t.Helper()
	resp := h.do(t, http.MethodPost, "/scim/v2/Users", token, []byte(userBody(externalID, emailA, active)), "")
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d body %s", resp.StatusCode, body)
	}
	var doc struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.ID == "" {
		t.Fatalf("create id: %v %s", err, body)
	}
	return doc.ID
}

func rejectLiveIDP(t *testing.T) {
	t.Helper()
	prev := http.DefaultTransport
	http.DefaultTransport = roundTripper(func(r *http.Request) (*http.Response, error) {
		t.Errorf("live IdP call %s", r.URL)
		return nil, errors.New("live idp forbidden")
	})
	t.Cleanup(func() { http.DefaultTransport = prev })
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParseOktaUser(t *testing.T) {
	rejectLiveIDP(t)
	raw, err := os.ReadFile("testdata/okta-user-delete.json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "okta.com") || strings.Contains(string(raw), "login.microsoftonline.com") {
		t.Fatal("fixture must be recorded, not a live IdP URL")
	}
	user, err := scim.ParseUser(raw)
	if err != nil {
		t.Fatal(err)
	}
	if user.ExternalID != "00u1recordeddelete01" || user.UserName != emailA || user.Active {
		t.Fatalf("parsed user = %+v", user)
	}
	if !contains(user.Schemas, "urn:ietf:params:scim:schemas:core:2.0:User") {
		t.Fatalf("schemas = %v", user.Schemas)
	}
	if _, err := scim.ParseUser([]byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"userName":"x"}`)); !errors.Is(err, scim.ErrMalformed) {
		t.Fatal("wrong schema accepted")
	}
	if _, err := scim.ParseUser([]byte("{")); !errors.Is(err, scim.ErrMalformed) {
		t.Fatal("malformed json accepted")
	}
	h := newHarness(t, true)
	resp := h.do(t, http.MethodPost, "/scim/v2/Users", tokenA, []byte(`{"schemas":[]}`), "")
	assertError(t, resp, http.StatusBadRequest)
	for _, name := range []string{"handler.go", "parser.go", "service.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), `"log"`) || strings.Contains(string(src), emailA) || strings.Contains(string(src), tokenA) {
			t.Fatalf("%s logs or embeds a SCIM payload or token", name)
		}
	}
}

func TestParseEntraGroup(t *testing.T) {
	rejectLiveIDP(t)
	raw, err := os.ReadFile("testdata/entra-group.json")
	if err != nil {
		t.Fatal(err)
	}
	group, err := scim.ParseGroup(raw)
	if err != nil {
		t.Fatal(err)
	}
	if group.DisplayName != "Recorded Engineering" || group.ExternalID != "8c601452-959b-4a95-a1c2-3b5c7e8d9f0a" {
		t.Fatalf("parsed group = %+v", group)
	}
	if len(group.Members) != 1 || group.Members[0].Value != "00u1recordeddelete01" {
		t.Fatalf("members = %+v", group.Members)
	}
	if !contains(group.Schemas, "urn:ietf:params:scim:schemas:core:2.0:Group") {
		t.Fatalf("schemas = %v", group.Schemas)
	}
	if _, err := scim.ParseGroup([]byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"members":[{"value":"x"}]}`)); !errors.Is(err, scim.ErrMalformed) {
		t.Fatal("group without displayName accepted")
	}
	h := newHarness(t, true)
	resp := h.do(t, http.MethodPost, "/scim/v2/Groups", tokenA, []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]}`), "")
	assertError(t, resp, http.StatusBadRequest)
}

func TestDeleteDisablesPrincipal(t *testing.T) {
	h := newHarness(t, true)
	id := createUser(t, h, tokenA, "00u1recordeddelete01", true)
	principal, err := h.store.Get(context.Background(), tenantA, id)
	if err != nil || !principal.Active || principal.TenantID != tenantA {
		t.Fatalf("created principal = %+v %v", principal, err)
	}
	if principal.TenantID == tenantB {
		t.Fatal("body tenant_id overrode bearer tenant")
	}
	h.revoker.plant(tenantA, id, 2)
	h.revoker.plant(tenantA, "other-principal", 1)
	resp := h.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
	if resp.StatusCode != http.StatusNoContent {
		body := readBody(t, resp)
		t.Fatalf("delete status = %d %s", resp.StatusCode, body)
	}
	resp.Body.Close()
	disabled, err := h.store.Get(context.Background(), tenantA, id)
	if err != nil || disabled.Active {
		t.Fatalf("principal after delete = %+v %v", disabled, err)
	}
	if h.revoker.count(tenantA, id) != 0 {
		t.Fatal("principal sessions still live")
	}
	if h.revoker.count(tenantA, "other-principal") != 1 {
		t.Fatal("unrelated session revoked")
	}
	if !h.audit.has("identity.principal.deprovisioned") {
		t.Fatal("deprovision audit missing")
	}
	again := h.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
	if again.StatusCode != http.StatusNoContent {
		body := readBody(t, again)
		t.Fatalf("replayed delete status = %d %s", again.StatusCode, body)
	}
	again.Body.Close()
	// a POST after DELETE provisions the deprovisioned user again under its id (it
	// answered 409 because the deleted row remains); a POST of an active holder is still 409.
	again201 := h.do(t, http.MethodPost, "/scim/v2/Users", tokenA, []byte(userBody("00u1recordeddelete01", emailA, true)), "other-key")
	if again201.StatusCode != http.StatusCreated {
		t.Fatalf("post after delete status = %d %s", again201.StatusCode, readBody(t, again201))
	}
	var reborn struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	if err := json.Unmarshal(readBody(t, again201), &reborn); err != nil || reborn.ID != id || !reborn.Active {
		t.Fatalf("post after delete = %+v %v", reborn, err)
	}
	if p, err := h.store.Get(context.Background(), tenantA, id); err != nil || !p.Active {
		t.Fatalf("principal after post-after-delete = %+v %v", p, err)
	}
	dup := h.do(t, http.MethodPost, "/scim/v2/Users", tokenA, []byte(userBody("00u1recordeddelete01", emailA, true)), "third-key")
	assertError(t, dup, http.StatusConflict)

	activeID := createUser(t, h, tokenA, "00u1activefalse01", true)
	h.revoker.plant(tenantA, activeID, 1)
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	patched := h.do(t, http.MethodPatch, "/scim/v2/Users/"+activeID, tokenA, []byte(patch), "")
	if patched.StatusCode != http.StatusOK {
		body := readBody(t, patched)
		t.Fatalf("active false status = %d %s", patched.StatusCode, body)
	}
	patched.Body.Close()
	off, err := h.store.Get(context.Background(), tenantA, activeID)
	if err != nil || off.Active || h.revoker.count(tenantA, activeID) != 0 {
		t.Fatalf("active false left principal %+v live %d err %v", off, h.revoker.count(tenantA, activeID), err)
	}

	h.revoker.fail = true
	liveID := createUser(t, h, tokenA, "00u1storefail01", true)
	h.revoker.plant(tenantA, liveID, 1)
	auditsBefore := len(h.audit.recs)
	failed := h.do(t, http.MethodDelete, "/scim/v2/Users/"+liveID, tokenA, nil, "")
	failedBody := readBody(t, failed)
	if failed.StatusCode == http.StatusNoContent {
		t.Fatalf("session-store failure reported success: %s", failedBody)
	}
	left, err := h.store.Get(context.Background(), tenantA, liveID)
	if err != nil {
		t.Fatal(err)
	}
	if left.Active || left.Audited {
		t.Fatalf("after a revoke failure the entry is %+v, want it inactive and not audited", left)
	}
	if h.revoker.count(tenantA, liveID) != 1 {
		t.Fatalf("revoke failure changed planted sessions: %d", h.revoker.count(tenantA, liveID))
	}
	if len(h.audit.recs) != auditsBefore {
		t.Fatal("revoke failure emitted a deprovision audit")
	}
	assertNoMaterial(t, h)
}

// TestPatchActiveTrueReactivates: PATCH active=true reactivates a deprovisioned user,
// in PatchOp and full-User form, and a later deactivation is deprovisioned (and audited) again.
func TestPatchActiveTrueReactivates(t *testing.T) {
	for name, body := range map[string]string{
		"patch_op": `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`,
		"user":     userBody("00u1reactivate01", emailA, true),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, true)
			id := createUser(t, h, tokenA, "00u1reactivate01", true)
			del := h.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
			if del.StatusCode != http.StatusNoContent {
				t.Fatalf("delete status = %d", del.StatusCode)
			}
			del.Body.Close()
			patched := h.do(t, http.MethodPatch, "/scim/v2/Users/"+id, tokenA, []byte(body), "")
			raw := readBody(t, patched)
			var got struct {
				Active bool `json:"active"`
			}
			if patched.StatusCode != http.StatusOK || json.Unmarshal(raw, &got) != nil || !got.Active {
				t.Fatalf("reactivate = %d %s", patched.StatusCode, raw)
			}
			if p, err := h.store.Get(context.Background(), tenantA, id); err != nil || !p.Active {
				t.Fatalf("principal after reactivation = %+v %v", p, err)
			}
			audits := len(h.audit.recs)
			h.revoker.plant(tenantA, id, 1)
			again := h.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
			if again.StatusCode != http.StatusNoContent {
				t.Fatalf("second delete status = %d", again.StatusCode)
			}
			again.Body.Close()
			if p, _ := h.store.Get(context.Background(), tenantA, id); p.Active || h.revoker.count(tenantA, id) != 0 || len(h.audit.recs) != audits+1 {
				t.Fatalf("second deprovision: principal %+v live %d audits %d->%d", p, h.revoker.count(tenantA, id), audits, len(h.audit.recs))
			}
		})
	}
}

// TestPostInactiveAfterDeleteStaysDeprovisioned: a POST with active=false for a
// deprovisioned user is the same user, still inactive, with no second deprovision audit.
func TestPostInactiveAfterDeleteStaysDeprovisioned(t *testing.T) {
	h := newHarness(t, true)
	id := createUser(t, h, tokenA, "00u1inactivepost01", true)
	del := h.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
	del.Body.Close()
	audits := len(h.audit.recs)
	resp := h.do(t, http.MethodPost, "/scim/v2/Users", tokenA, []byte(userBody("00u1inactivepost01", "renamed@example.invalid", false)), "")
	raw := readBody(t, resp)
	var got struct {
		ID       string `json:"id"`
		Active   bool   `json:"active"`
		UserName string `json:"userName"`
	}
	if resp.StatusCode != http.StatusCreated || json.Unmarshal(raw, &got) != nil || got.ID != id || got.Active || got.UserName != "renamed@example.invalid" {
		t.Fatalf("post inactive after delete = %d %s", resp.StatusCode, raw)
	}
	if len(h.audit.recs) != audits {
		t.Fatalf("replayed deprovision audited again: %d -> %d", audits, len(h.audit.recs))
	}
}

// TestReviveCompletesPendingDeprovisionAudit (L-1): a deprovision whose audit emit failed leaves
// the row inactive and unaudited. POST, PUT and PATCH active=true must complete that audit before
// reviving the user (or refuse with 503 while the sink is down), never bury it.
func TestReviveCompletesPendingDeprovisionAudit(t *testing.T) {
	const ext = "00u1pendingaudit01"
	revivers := map[string]func(t *testing.T, h *harness, id string) *http.Response{
		"post": func(t *testing.T, h *harness, id string) *http.Response {
			return h.do(t, http.MethodPost, "/scim/v2/Users", tokenA, []byte(userBody(ext, emailA, true)), "")
		},
		"put": func(t *testing.T, h *harness, id string) *http.Response {
			return h.do(t, http.MethodPut, "/scim/v2/Users/"+id, tokenA, []byte(userBody(ext, emailA, true)), "")
		},
		"patch": func(t *testing.T, h *harness, id string) *http.Response {
			return h.do(t, http.MethodPatch, "/scim/v2/Users/"+id, tokenA, []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":true}]}`), "")
		},
	}
	for name, revive := range revivers {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, true)
			id := createUser(t, h, tokenA, ext, true)
			h.audit.setFail(true)
			failed := h.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
			failed.Body.Close()
			if failed.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("delete with failing audit = %d", failed.StatusCode)
			}
			if p, _ := h.store.Get(context.Background(), tenantA, id); p.Active || p.Audited {
				t.Fatalf("precondition: want inactive and unaudited, got %+v", p)
			}
			// Sink still down: the revive is refused and the row stays inactive.
			refused := revive(t, h, id)
			refused.Body.Close()
			if refused.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("revive with audit sink down = %d, want 503", refused.StatusCode)
			}
			if p, _ := h.store.Get(context.Background(), tenantA, id); p.Active {
				t.Fatalf("revive proceeded without the pending audit: %+v", p)
			}
			// Sink back: the revive emits the pending deprovision audit, then reactivates.
			h.audit.setFail(false)
			if h.audit.has("identity.principal.deprovisioned") {
				t.Fatal("audit present before the revive")
			}
			ok := revive(t, h, id)
			body := readBody(t, ok)
			if ok.StatusCode != http.StatusOK && ok.StatusCode != http.StatusCreated {
				t.Fatalf("revive = %d %s", ok.StatusCode, body)
			}
			if !h.audit.has("identity.principal.deprovisioned") {
				t.Fatal("pending deprovision audit skipped by the revive")
			}
			if p, _ := h.store.Get(context.Background(), tenantA, id); !p.Active || !p.Audited {
				t.Fatalf("after revive: %+v", p)
			}
		})
	}
}

func TestSCIMTenantBinding(t *testing.T) {
	h := newHarness(t, true)
	id := createUser(t, h, tokenA, "00u1tenantbind01", true)
	h.revoker.plant(tenantA, id, 1)
	wrong := h.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenB, nil, "")
	assertError(t, wrong, http.StatusNotFound)
	still, err := h.store.Get(context.Background(), tenantA, id)
	if err != nil || !still.Active || h.revoker.count(tenantA, id) != 1 {
		t.Fatal("wrong tenant changed the principal or its session")
	}
	missing := h.do(t, http.MethodGet, "/scim/v2/Users/"+id, "", nil, "")
	assertError(t, missing, http.StatusUnauthorized)
	unknown := h.do(t, http.MethodGet, "/scim/v2/Users/"+id, "not-a-configured-bearer", nil, "")
	assertError(t, unknown, http.StatusUnauthorized)
	names := h.secrets.calls()
	if len(names) == 0 || names[0] != scim.BearerSecretName(tokenA) || strings.Contains(names[0], tokenA) {
		t.Fatalf("bearer was not resolved as a tenant-scoped secret name: %v", names)
	}
	off := newHarness(t, false)
	disabled := off.do(t, http.MethodPost, "/scim/v2/Users", tokenA, []byte(userBody("00u1disabled01", emailA, true)), "")
	assertError(t, disabled, http.StatusNotFound)
	if len(off.secrets.calls()) != 0 {
		t.Fatal("disabled entitlement consulted the bearer secret")
	}
}

func TestSCIMConfigFiles(t *testing.T) {
	staging, err := os.ReadFile("../../../../deploy/helm/platform/values-staging.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(staging)
	for _, want := range []string{"issuerName: staging", "protocol: oidc", "secretName: oidc-client-secret", "entitlement: off", "not chart conformance"} {
		if !strings.Contains(text, want) {
			t.Fatalf("staging values missing %s", want)
		}
	}
	prod, err := os.ReadFile("../../../../deploy/helm/platform/values-prod-saas.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prod), "entitlement: off") || !strings.Contains(string(prod), "issuerName: prod-saas") {
		t.Fatal("prod-saas SCIM route is not entitlement-gated")
	}
	ingress, err := os.ReadFile("../../../../deploy/helm/platform/templates/scim-ingress.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ingress), ".Values.scim.entitlement") || !strings.Contains(string(ingress), "not chart conformance") {
		t.Fatal("scim ingress is not entitlement-gated config")
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
