package identity_test

// the SCIM deprovision cascade resolves a user's login principal from the
// session store's opaque key exactly as the login path minted it (F35).

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

// failingOpaque is a session store whose GetOpaque fails (a Valkey outage).
type failingOpaque struct{ identity.SessionStore }

func (failingOpaque) GetOpaque(context.Context, string) (string, error) {
	return "", identity.ErrUnavailable
}

// TestLookupLoginPrincipalMatchesLogin: after an OIDC login, LookupLoginPrincipal over the
// session store, with the adapter's (claims) issuer and the token's subject, returns the
// session's principal id; another subject has none; a store failure is an error.
func TestLookupLoginPrincipalMatchesLogin(t *testing.T) {
	h := newHarness(t, time.Hour, 8*time.Hour)
	session := h.loginSession(t)
	if session.Issuer != h.idp.URL+"/local" || session.Subject == "" || session.PrincipalID == "" {
		t.Fatalf("login session issuer %q subject %q principal %q", session.Issuer, session.Subject, session.PrincipalID)
	}
	ctx := context.Background()
	id, found, err := identity.LookupLoginPrincipal(ctx, h.store, h.idp.URL+"/local", session.Subject)
	if err != nil || !found || id != session.PrincipalID {
		t.Fatalf("lookup = %q %v %v, want %q", id, found, err, session.PrincipalID)
	}
	if identity.LoginPrincipalKey(h.idp.URL+"/local", session.Subject) == identity.LoginPrincipalKey(h.idp.URL+"/local", "someone-else") {
		t.Fatal("login principal keys of two subjects collide")
	}
	id, found, err = identity.LookupLoginPrincipal(ctx, h.store, h.idp.URL+"/local", "someone-else")
	if err != nil || found || id != "" {
		t.Fatalf("lookup of another subject = %q %v %v", id, found, err)
	}
	// A value that is not a UUIDv7 is no login principal.
	if err := h.store.PutOpaque(ctx, identity.LoginPrincipalKey(h.idp.URL+"/local", "garbled"), "not-a-uuid", time.Hour); err != nil {
		t.Fatal(err)
	}
	if id, found, err = identity.LookupLoginPrincipal(ctx, h.store, h.idp.URL+"/local", "garbled"); err != nil || found || id != "" {
		t.Fatalf("lookup of a garbled value = %q %v %v", id, found, err)
	}
	id, found, err = identity.LookupLoginPrincipal(ctx, failingOpaque{h.store}, h.idp.URL+"/local", session.Subject)
	if err == nil || found || id != "" || !errors.Is(err, identity.ErrUnavailable) {
		t.Fatalf("lookup over a failing store = %q %v %v", id, found, err)
	}
}
