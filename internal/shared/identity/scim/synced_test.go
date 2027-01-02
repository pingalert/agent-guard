package scim_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

// syncedUsersPath is the SCIM users collection the hook test calls.
const syncedUsersPath = "/scim/v2/Users"

// TestSCIMSyncedOnlyAfterSuccess (console P0-7): Deps.Synced is told of an authenticated SCIM request answered 2xx
// (a create, a read), never of an unauthenticated, refused or failed one.
func TestSCIMSyncedOnlyAfterSuccess(t *testing.T) {
	var synced atomic.Int32
	h := newHarness(t, true)
	h.handler = scim.NewHandler(scim.Config{Enabled: true, Environment: "staging", IssuerName: "staging"}, scim.Deps{
		Secrets: secrets.NewLocalStub(map[string][]byte{scim.BearerSecretName(tokenA): []byte(tenantA)}),
		Store:   h.store, Sessions: h.revoker, Audit: h.audit, Metrics: h.metrics, Log: h.logs,
		Synced: func(context.Context) { synced.Add(1) },
	})
	readBody(t, h.do(t, http.MethodPost, "/scim/v2/Users", "", []byte(userBody("00u1synced01", emailA, true)), ""))
	readBody(t, h.do(t, http.MethodPost, "/scim/v2/Users", "placeholder-unknown-bearer", []byte(userBody("00u1synced01", emailA, true)), ""))
	readBody(t, h.do(t, http.MethodPost, "/scim/v2/Users", tokenA, []byte("{"), ""))
	readBody(t, h.do(t, http.MethodGet, syncedUsersPath+"/018f6b2a-7c3e-7a11-8b4d-000000000000", tokenA, nil, ""))
	if n := synced.Load(); n != 0 {
		t.Fatalf("synced %d times without a successful request", n)
	}
	id := createUser(t, h, tokenA, "00u1synced01", true)
	if n := synced.Load(); n != 1 {
		t.Fatalf("synced %d times after one create", n)
	}
	readBody(t, h.do(t, http.MethodGet, syncedUsersPath+"/"+id, tokenA, nil, ""))
	if n := synced.Load(); n != 2 {
		t.Fatalf("synced %d times after a create and a read", n)
	}
}
