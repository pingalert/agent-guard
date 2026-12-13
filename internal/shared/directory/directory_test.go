package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	tenant    = "01890a5d-ac96-7b7c-8a3e-0123456789ab"
	principal = "018f6b2a-7c3e-7a11-9b4d-00000000d0a2"
)

func ctxFor(t *testing.T, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	if role == "" {
		return ctx
	}
	return audit.WithVerifiedIdentity(ctx, role, principal)
}

func get(h http.Handler, ctx context.Context, method, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, target, nil).WithContext(ctx))
	return w
}

func TestParseQuery(t *testing.T) {
	for raw, want := range map[string]int{"": DefaultPage, "limit=1": 1, "limit=200": 200, "limit=": DefaultPage} {
		q, _ := url.ParseQuery(raw)
		if got, _, _, err := parseQuery(q); err != nil || got != want {
			t.Fatalf("%q: %d %v", raw, got, err)
		}
	}
	for _, raw := range []string{"limit=0", "limit=201", "limit=x", "limit=010", "limit=1&limit=2", "cursor=nope", "cursor=" + strings.ToUpper(principal), "q=a", "cursor=" + principal + "&cursor=" + principal} {
		q, _ := url.ParseQuery(raw)
		if _, _, _, err := parseQuery(q); err == nil {
			t.Fatalf("%q accepted", raw)
		}
	}
	q, _ := url.ParseQuery("cursor=" + principal)
	if _, cursor, _, err := parseQuery(q); err != nil || cursor != principal {
		t.Fatalf("cursor %q %v", cursor, err)
	}
	// kind: user (the default) or group; an empty value is absent; anything else is 400.
	for raw, want := range map[string]string{"": "user", "kind=user": "user", "kind=group": "group", "kind=": "user",
		"kind=group&limit=5": "group"} {
		q, _ := url.ParseQuery(raw)
		if _, _, kind, err := parseQuery(q); err != nil || kind != want {
			t.Fatalf("%q: kind %q %v, want %q", raw, kind, err, want)
		}
	}
	for _, raw := range []string{"kind=agent", "kind=GROUP", "kind=User", "kind=user&kind=group", "kind=group&kind=group", "kind=groups"} {
		q, _ := url.ParseQuery(raw)
		if _, _, _, err := parseQuery(q); err == nil {
			t.Fatalf("%q accepted", raw)
		}
	}
}

// Identity and capability refuse before the parameters are read; no database is needed to see it.
func TestHandlerRefusals(t *testing.T) {
	h := NewHandler(NewService(nil))
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		method string
		target string
		status int
	}{
		{"no identity", ctxFor(t, ""), http.MethodGet, "/v1/principals", 401},
		{"no tenant", audit.WithVerifiedIdentity(context.Background(), "admin", principal), http.MethodGet, "/v1/principals", 401},
		{"security lead", ctxFor(t, "security-lead"), http.MethodGet, "/v1/principals", 403},
		{"unknown role", ctxFor(t, "intern"), http.MethodGet, "/v1/principals", 403},
		{"forbidden before a bad query", ctxFor(t, "security-lead"), http.MethodGet, "/v1/principals?limit=x", 403},
		{"bad query", ctxFor(t, "auditor"), http.MethodGet, "/v1/principals?limit=0", 400},
		{"no database", ctxFor(t, "auditor"), http.MethodGet, "/v1/principals", 503},
		{"wrong method", ctxFor(t, "admin"), http.MethodPost, "/v1/principals", 404},
		{"other path", ctxFor(t, "admin"), http.MethodGet, "/v1/principals/x", 404},
	} {
		w := get(h, tc.ctx, tc.method, tc.target)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"request_id"`) {
			t.Fatalf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
	}
}

// user_name (the login key) goes only to a role that holds agent.manage or entitlement.manage
// (rbac.matrix.v2); every other reader gets principal_id and display_name.
func TestUserNameOnlyForIdentityRoles(t *testing.T) {
	for role, want := range map[string]bool{"admin": true, "operator": true, "agent-owner": true,
		"reviewer": false, "adjudicator": false, "auditor": false, "security-lead": false, "intern": false} {
		if got := mayNameIdentities(role); got != want {
			t.Fatalf("%s: %v", role, got)
		}
		page := withIdentities(Page{Items: []Person{{PrincipalID: principal, UserName: "avery@example.test", DisplayName: "Avery"}}}, role)
		if (page.Items[0].UserName != "") != want || page.Items[0].DisplayName != "Avery" {
			t.Fatalf("%s: %+v", role, page.Items[0])
		}
	}
	body, _ := json.Marshal(withIdentities(Page{Items: []Person{{PrincipalID: principal, UserName: "x"}}}, "auditor"))
	if strings.Contains(string(body), "user_name") {
		t.Fatalf("user_name present: %s", body)
	}
}
