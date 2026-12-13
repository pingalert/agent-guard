package trustedissuer

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Unit tests of the read routes: every denial happens before the database (nil here).

const (
	testTenant    = "01980000-0000-7000-8000-0000000000a1"
	testPrincipal = "01980000-0000-7000-8000-0000000000c1"
	testRequest   = "01980000-0000-7000-8000-0000000000f1"
)

func on(context.Context) bool  { return true }
func off(context.Context) bool { return false }

func ctxFor(t *testing.T, role string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	if role == "" {
		return ctx
	}
	return WithActor(ctx, Actor{PrincipalID: testPrincipal, Role: role, RequestID: testRequest})
}

func serve(h http.Handler, ctx context.Context, path string) (int, string) {
	req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// TestTrustedIssuerRoutesAuthorize: pack, identity and entitlement.manage, before the database.
func TestTrustedIssuerRoutesAuthorize(t *testing.T) {
	paths := []string{"/v1/trusted-issuers", "/v1/trusted-issuers/github-ci"}

	offSvc := NewService(nil, off)
	for _, path := range paths {
		if code, body := serve(NewHandler(offSvc), ctxFor(t, "admin"), path); code != http.StatusNotFound || !strings.Contains(body, "ERROR_CODE_V1_NOT_FOUND") {
			t.Fatalf("pack off %s = %d %s, want 404", path, code, body)
		}
	}
	if _, err := offSvc.List(ctxFor(t, "admin")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("List with the pack off = %v, want ErrNotFound", err)
	}

	h := NewHandler(NewService(nil, on))
	for _, path := range paths {
		if code, body := serve(h, ctxFor(t, ""), path); code != http.StatusUnauthorized {
			t.Fatalf("no actor %s = %d %s, want 401", path, code, body)
		}
		for _, role := range []string{"operator", "auditor", "change-approver", "agent-owner"} {
			if code, body := serve(h, ctxFor(t, role), path); code != http.StatusForbidden || !strings.Contains(body, "ERROR_CODE_V1_PERMISSION_DENIED") {
				t.Fatalf("%s %s = %d %s, want 403 before the database", role, path, code, body)
			}
		}
		if code, body := serve(h, ctxFor(t, "admin"), path+"?x=1"); code != http.StatusBadRequest {
			t.Fatalf("query string %s = %d %s, want 400", path, code, body)
		}
		if code, body := serve(h, ctxFor(t, "admin"), path); code != http.StatusServiceUnavailable {
			t.Fatalf("admin on a nil database %s = %d %s, want 503", path, code, body)
		}
	}
}
