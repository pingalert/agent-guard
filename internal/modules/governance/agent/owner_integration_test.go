//go:build integration

package agent

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

const (
	ownerAgentID   = "01999999-0000-7000-8000-0000000018a1"
	ownerVersionID = "01999999-0000-7000-8000-0000000018b1"
	// ownerTenant is this test's own tenant: TestListFilterByOrigin lists tenantC exactly.
	ownerTenant = "01999999-0000-7000-8000-000000000018"
)

// VersionOwner returns the sponsor of the version's agent inside the version's tenant only:
// another tenant and an unknown version are ErrNotFound (RLS, no existence oracle).
func TestVersionOwnerReadsTheSponsorInTenant(t *testing.T) {
	fx := mustFixture(t)
	handler := newHandler(t, fx.app, true, []string{ownerAgentID, ownerVersionID})
	created := call(t, handler, http.MethodPost, "/v1/agents", ownerTenant, "admin", "owner-agent", "", bytes.NewBufferString(hostedBody))
	if created.Code != http.StatusCreated {
		t.Fatalf("create agent = %d %s", created.Code, created.Body.String())
	}
	version := call(t, handler, http.MethodPost, "/v1/agents/"+ownerAgentID+"/versions", ownerTenant, "operator", "owner-version", "",
		bytes.NewBufferString(`{"artifact_digest":"`+digestArtifact+`","config_digest":"`+digestConfig+`"}`))
	if version.Code != http.StatusCreated {
		t.Fatalf("create version = %d %s", version.Code, version.Body.String())
	}
	svc := NewService(fx.app, WithPack(func(context.Context) bool { return true }))
	scoped := func(tenant string) context.Context {
		ctx, err := tenancy.WithTenant(context.Background(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	owner, err := svc.VersionOwner(scoped(ownerTenant), ownerVersionID)
	if err != nil || owner != types.PrincipalID("01999999-0000-7000-8000-0000000000aa") {
		t.Fatalf("owner = %q %v, want the hosted sponsor", owner, err)
	}
	if _, err = svc.VersionOwner(scoped(tenantB), ownerVersionID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant owner = %v, want not found", err)
	}
	if _, err = svc.VersionOwner(scoped(ownerTenant), "01999999-0000-7000-8000-0000000018ff"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown version owner = %v, want not found", err)
	}
}
