package scim_test

// Unit tests of the SCIM token API: the token format and the handler's guards, all before any
// database work (the service has no database here, so a request that passes every guard answers 503).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	unitTenant    = "01900000-0000-7000-8000-00000000a001"
	unitPrincipal = "01900000-0000-7000-8000-00000000a301"
	unitTokenID   = "01900000-0000-7000-8000-00000000a401"
)

var (
	tokenShape = regexp.MustCompile(`^agscim_[A-Za-z0-9_-]{43}$`)
	uuidV7Re   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// TestNewScimTokenFormat : 100 tokens of the agscim_ shape, all distinct, each digest the hex BearerSecretName names.
func TestNewScimTokenFormat(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		token, digest, err := scim.NewToken()
		if err != nil {
			t.Fatal(err)
		}
		if !tokenShape.MatchString(token) || seen[token] {
			t.Fatalf("token format: %d characters, repeated %v", len(token), seen[token])
		}
		seen[token] = true
		if digest != strings.TrimPrefix(scim.BearerSecretName(token), "scim/token/") {
			t.Fatal("token format: the digest is not the one BearerSecretName names")
		}
	}
}

func tokenCall(t *testing.T, h http.Handler, role, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	ctx := context.Background()
	if role != "" {
		var err error
		if ctx, err = tenancy.WithTenant(ctx, unitTenant); err != nil {
			t.Fatal(err)
		}
		ctx = audit.WithVerifiedIdentity(ctx, role, unitPrincipal)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ctx))
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("no-store missing: %s %s answered %d with Cache-Control %q", method, target, w.Code, w.Header().Get("Cache-Control"))
	}
	if w.Code >= 400 {
		var raw map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil || raw["code"] == "" || raw["message"] == "" || !uuidV7Re.MatchString(raw["request_id"]) {
			t.Fatalf("%s %s: not an ErrorV1 body: %s", method, target, w.Body.String())
		}
	}
	return w
}

func label(s string) string { return `{"label":` + strings.TrimSpace(mustJSON(s)) + `}` }

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// padded is a valid create body of exactly n bytes (trailing JSON whitespace).
func padded(n int) string {
	body := label("padded")
	return body + strings.Repeat(" ", n-len(body))
}

// TestScimTokenHandlerGuards : identity, then role, then input, then the store. Without a tenant or
// identity every route is 401; every role but admin (and an unknown role) is 403 whatever its input; an admin's bad
// input is 400 (a malformed DELETE id 404); input that passes reaches the store (503 here: no database). Every
// response is no-store with an ErrorV1 body.
func TestScimTokenHandlerGuards(t *testing.T) {
	h := scim.NewTokenHandler(scim.NewTokenService(nil, scim.TokenConfig{BaseURL: "https://scim.example.invalid/scim/v2"}))
	const base = "/v1/identity/scim-tokens"
	routes := [][2]string{{http.MethodPost, base}, {http.MethodGet, base}, {http.MethodDelete, base + "/" + unitTokenID}}
	for _, rt := range routes {
		if w := tokenCall(t, h, "", rt[0], rt[1], label("ok")); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without identity = %d", rt[0], rt[1], w.Code)
		}
	}
	nonAdmin := []string{"no-such-role"}
	for _, role := range rbac.Roles() {
		if role != "admin" {
			nonAdmin = append(nonAdmin, role)
		}
	}
	if len(nonAdmin) < 8 {
		t.Fatalf("role matrix shrank: %v", nonAdmin)
	}
	for _, role := range nonAdmin {
		for _, c := range [][3]string{
			{http.MethodPost, base, label("ok")}, {http.MethodGet, base, ""}, {http.MethodDelete, base + "/" + unitTokenID, ""},
			{http.MethodPost, base + "?x=1", label("ok")}, {http.MethodGet, base + "?x=1", ""}, {http.MethodPost, base, `{"label":`},
			{http.MethodPost, base, label("")}, {http.MethodDelete, base + "/not-an-id", ""},
		} {
			if w := tokenCall(t, h, role, c[0], c[1], c[2]); w.Code != http.StatusForbidden {
				t.Fatalf("non-admin reached the store: role %s %s %s = %d %s", role, c[0], c[1], w.Code, w.Body.String())
			}
		}
	}
	bad := map[string][3]string{
		"post query":         {http.MethodPost, base + "?x=1", label("ok")},
		"get query":          {http.MethodGet, base + "?x=1", ""},
		"delete query":       {http.MethodDelete, base + "/" + unitTokenID + "?x=1", ""},
		"empty query":        {http.MethodGet, base + "?", ""},
		"bad json":           {http.MethodPost, base, `{"label":`},
		"not an object":      {http.MethodPost, base, `["ok"]`},
		"unknown field":      {http.MethodPost, base, `{"label":"ok","tenant":"x"}`},
		"trailing data":      {http.MethodPost, base, label("ok") + `{}`},
		"body over 4 KiB":    {http.MethodPost, base, padded(4097)},
		"missing label":      {http.MethodPost, base, `{}`},
		"null label":         {http.MethodPost, base, `{"label":null}`},
		"empty label":        {http.MethodPost, base, label("")},
		"control character":  {http.MethodPost, base, label("a\tb")},
		"malformed replaces": {http.MethodPost, base, `{"label":"ok","replaces":"` + strings.ToUpper(unitTokenID) + `"}`},
		"replaces not a v7":  {http.MethodPost, base, `{"label":"ok","replaces":"01900000-0000-4000-8000-00000000a401"}`},
	}
	for name, c := range bad {
		if w := tokenCall(t, h, "admin", c[0], c[1], c[2]); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %s %s = %d %s", name, c[0], c[1], w.Code, w.Body.String())
		}
	}
	if w := tokenCall(t, h, "admin", http.MethodPost, base, label(strings.Repeat("a", 65))); w.Code != http.StatusBadRequest {
		t.Fatalf("long label accepted: %d", w.Code)
	}
	for _, spoof := range []string{"admin\u202etoken", "ok\u200b"} {
		if w := tokenCall(t, h, "admin", http.MethodPost, base, label(spoof)); w.Code != http.StatusBadRequest {
			t.Fatalf("format character accepted: %q = %d", spoof, w.Code)
		}
	}
	for _, id := range []string{"not-an-id", strings.ToUpper(unitTokenID), "01900000-0000-4000-8000-00000000a401"} {
		if w := tokenCall(t, h, "admin", http.MethodDelete, base+"/"+id, ""); w.Code != http.StatusNotFound {
			t.Fatalf("malformed DELETE id %q = %d", id, w.Code)
		}
	}
	if w := tokenCall(t, h, "admin", http.MethodGet, "/v1/identity/scim-tokens/"+unitTokenID, ""); w.Code != http.StatusNotFound {
		t.Fatalf("unrouted path = %d", w.Code)
	}
	// Input that passes every guard reaches the store: 503 without a database.
	for name, body := range map[string]string{
		"valid":          label("Okta production"),
		"replaces":       `{"label":"rotated","replaces":"` + unitTokenID + `"}`,
		"64 runes":       label(strings.Repeat("é", 64)),
		"4096-byte body": padded(4096),
	} {
		if w := tokenCall(t, h, "admin", http.MethodPost, base, body); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s create = %d %s", name, w.Code, w.Body.String())
		}
	}
	for _, rt := range routes[1:] {
		if w := tokenCall(t, h, "admin", rt[0], rt[1], ""); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s = %d", rt[0], rt[1], w.Code)
		}
	}
}

// TestScimTokenStatusOf: the status table of TokenStatusOf.
func TestScimTokenStatusOf(t *testing.T) {
	for err, want := range map[error]int{
		scim.ErrTokenInvalid: 400, scim.ErrUnauthenticated: 401, scim.ErrTokenForbidden: 403, scim.ErrTokenNotFound: 404,
		scim.ErrTokenLimit: 429, scim.ErrUnavailable: 503, scim.ErrTokenRevoked: 503,
	} {
		if got, _ := scim.TokenStatusOf(err); got != want {
			t.Fatalf("TokenStatusOf(%v) = %d, want %d", err, got, want)
		}
	}
}
