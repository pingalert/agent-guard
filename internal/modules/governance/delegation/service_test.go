package delegation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	shared "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	unitTenant  = "01999999-0000-7000-8000-000000000001"
	unitActor   = "01999999-0000-7000-8000-0000000000a0"
	unitAgent   = "01999999-0000-7000-8000-0000000000e7"
	unitSponsor = "01999999-0000-7000-8000-0000000000a5"
	unitRequest = "01999999-0000-7000-8000-0000000000b1"
)

func fixedClock() time.Time { return time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC) }

type fixedSponsors map[string]string

func (f fixedSponsors) AgentSponsor(_ context.Context, id string) (string, bool, error) {
	s, ok := f[id]
	return s, ok, nil
}

func unitCtx(t *testing.T, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: unitActor, Role: role, RequestID: unitRequest, TraceID: "0123456789abcdef0123456789abcdef",
		SpanID: "0123456789abcdef", IdempotencyKey: key, Environment: "local"})
}

func validBody() map[string]any {
	return map[string]any{
		"grantor_principal_id": unitActor, "grantee_principal_id": unitAgent,
		"capabilities": []string{"github.pr.merge"}, "environments": []string{"staging"},
		"expires_at": "2026-10-29T00:00:00Z", "sponsor_principal_id": unitSponsor,
	}
}

func serve(t *testing.T, h http.Handler, ctx context.Context, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	switch b := body.(type) {
	case nil:
	case string:
		raw = []byte(b)
	default:
		var err error
		if raw, err = json.Marshal(b); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func wantStatus(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != code || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("body = %s (want %s)", rec.Body.String(), code)
	}
}

// TestCreateValidationPresenceChecked: every required field missing, null, malformed or
// out of vocabulary is 400 before the database is reached (the service has no DB here, so
// any path that reached it would be 503).
func TestCreateValidationPresenceChecked(t *testing.T) {
	svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithSponsors(fixedSponsors{}), WithClock(fixedClock))
	h := NewHandler(svc)
	ctx := unitCtx(t, "admin", "create-1")
	for _, field := range []string{"grantor_principal_id", "grantee_principal_id", "capabilities", "environments", "expires_at", "sponsor_principal_id"} {
		for _, mode := range []string{"missing", "null"} {
			body := validBody()
			if mode == "missing" {
				delete(body, field)
			} else {
				body[field] = nil
			}
			wantStatus(t, serve(t, h, ctx, http.MethodPost, "/v1/delegations", body), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		}
	}
	for name, mutate := range map[string]func(map[string]any){
		"unknown field":         func(b map[string]any) { b["chain_depth"] = 1 },
		"grantor is grantee":    func(b map[string]any) { b["grantee_principal_id"] = unitActor },
		"bad grantee":           func(b map[string]any) { b["grantee_principal_id"] = "agent-1" },
		"empty capabilities":    func(b map[string]any) { b["capabilities"] = []string{} },
		"bad capability":        func(b map[string]any) { b["capabilities"] = []string{"merge"} },
		"duplicate capability":  func(b map[string]any) { b["capabilities"] = []string{"a.b", "a.b"} },
		"legacy prod":           func(b map[string]any) { b["environments"] = []string{"prod"} },
		"airgap":                func(b map[string]any) { b["environments"] = []string{"airgap"} },
		"duplicate environment": func(b map[string]any) { b["environments"] = []string{"ci", "ci"} },
		"bad expiry":            func(b map[string]any) { b["expires_at"] = "tomorrow" },
		"numeric expiry":        func(b map[string]any) { b["expires_at"] = 1 },
		"bad parent":            func(b map[string]any) { b["parent_delegation_id"] = "x" },
	} {
		body := validBody()
		mutate(body)
		rec := serve(t, h, ctx, http.MethodPost, "/v1/delegations", body)
		if rec.Code != 400 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	wantStatus(t, serve(t, h, ctx, http.MethodPost, "/v1/delegations", `{"capabilities":["a.b"]} {}`), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	wantStatus(t, serve(t, h, ctx, http.MethodPost, "/v1/delegations/"+unitAgent+"/revoke", `{"x":1}`), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	wantStatus(t, serve(t, h, ctx, http.MethodGet, "/v1/delegations?grantee=x", nil), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	// A valid body reaches the (absent) database: 503, never a silent success.
	wantStatus(t, serve(t, h, ctx, http.MethodPost, "/v1/delegations", validBody()), 503, "ERROR_CODE_V1_UNAVAILABLE")
}

// TestPackOffAuthnRBAC: agp.identity off is 404 on every path (known or not); missing
// identity is 401; a role without agent.manage is 403; an unsafe key is 400; no sponsor
// source fails closed (503).
func TestPackOffAuthnRBAC(t *testing.T) {
	off := NewHandler(NewService(nil, WithSponsors(fixedSponsors{})))
	ctx := unitCtx(t, "admin", "k-1")
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/delegations"}, {http.MethodGet, "/v1/delegations"}, {http.MethodGet, "/v1/delegations/" + unitAgent},
		{http.MethodPost, "/v1/delegations/" + unitAgent + "/revoke"}, {http.MethodGet, "/v1/unknown"},
	} {
		wantStatus(t, serve(t, off, ctx, tc.method, tc.path, validBody()), 404, "ERROR_CODE_V1_NOT_FOUND")
	}
	on := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true }), WithSponsors(fixedSponsors{})))
	noActor, _ := tenancy.WithTenant(context.Background(), unitTenant)
	wantStatus(t, serve(t, on, noActor, http.MethodGet, "/v1/delegations", nil), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	wantStatus(t, serve(t, on, WithActor(context.Background(), Actor{}), http.MethodGet, "/v1/delegations", nil), 401, "ERROR_CODE_V1_UNAUTHENTICATED")
	wantStatus(t, serve(t, on, unitCtx(t, "reviewer", "k-2"), http.MethodPost, "/v1/delegations", validBody()), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	wantStatus(t, serve(t, on, unitCtx(t, "admin", "Bearer secret-token"), http.MethodPost, "/v1/delegations", validBody()), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
	noSponsors := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true })))
	wantStatus(t, serve(t, noSponsors, ctx, http.MethodGet, "/v1/delegations", nil), 503, "ERROR_CODE_V1_UNAVAILABLE")
	wantStatus(t, serve(t, on, ctx, http.MethodDelete, "/v1/delegations/"+unitAgent, nil), 404, "ERROR_CODE_V1_NOT_FOUND")
}

func TestStatusOfAndMessages(t *testing.T) {
	for err, want := range map[error]int{ErrInvalid: 400, ErrUnauthenticated: 401, ErrForbidden: 403, ErrNotFound: 404,
		ErrConflict: 409, ErrPrecondition: 412, ErrDepthExceeded: 412, ErrUnavailable: 503, errors.New("db: secret"): 503} {
		if got, _ := StatusOf(err); got != want {
			t.Fatalf("StatusOf(%v) = %d, want %d", err, got, want)
		}
		if strings.Contains(publicMessage(err), "secret") {
			t.Fatal("public message leaked detail")
		}
	}
	if publicMessage(ErrDepthExceeded) != "delegation depth exceeded" {
		t.Fatal(publicMessage(ErrDepthExceeded))
	}
}

// TestGrantDataRedacted: audit/event payload values are strings with no principal ids.
func TestGrantDataRedacted(t *testing.T) {
	now := time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC)
	data := grantData(shared.Delegation{ID: unitAgent, TenantID: unitTenant, GrantorPrincipalID: unitActor, GranteePrincipalID: unitAgent,
		Capabilities: []string{"github.pr.merge"}, Environments: []string{"staging"}, NotBefore: now, ExpiresAt: now.Add(time.Hour),
		ChainDepth: 1, SponsorPrincipalID: unitSponsor, State: shared.StateActive, CreatedAt: now})
	raw, _ := json.Marshal(data)
	for _, id := range []string{unitActor, unitAgent, unitSponsor, unitTenant} {
		if strings.Contains(string(raw), id) {
			t.Fatalf("payload carries %s: %s", id, raw)
		}
	}
	if data["chain_depth"] != "1" || data["capabilities"] != "github.pr.merge" {
		t.Fatalf("data = %v", data)
	}
}

// TestDelegationPackageIsNotImportedByOtherPlanes: dataeval and exec never import this
// module (tools/importcheck enforces it for the whole repo).
func TestDelegationPackageIsNotImportedByOtherPlanes(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skip("repository root not found")
	}
	cmd := exec.Command("go", "run", "./tools/importcheck", "./...")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("importcheck failed: %v\n%s", err, out)
	}
}
