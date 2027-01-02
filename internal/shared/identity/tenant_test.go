package identity_test

// The sign-in's tenant: ClaimTenant (the token's tenant_id claim) and InstallTenant (a
// self-hosted install's one tenant, the token's claim allowed only when it names that tenant).

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/idp/oidc"
	"github.com/pingalert/agent-guard/internal/adapters/idp/saml"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/identity"
)

const (
	installTenant = "018f6b2a-7c3e-7a11-8b4d-00000000a001"
	testIssuer    = "https://idp.example.invalid/realm"
)

// recordingTenants wraps a resolver and keeps the claims it was asked about.
type recordingTenants struct {
	next identity.TenantResolver
	mu   sync.Mutex
	seen []identity.IdentityClaims
}

func (r *recordingTenants) ResolveTenant(ctx context.Context, claims identity.IdentityClaims) (string, error) {
	r.mu.Lock()
	r.seen = append(r.seen, claims)
	r.mu.Unlock()
	return r.next.ResolveTenant(ctx, claims)
}

func (r *recordingTenants) last(t *testing.T) identity.IdentityClaims {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.seen) == 0 {
		t.Fatal("the tenant resolver was never asked")
	}
	return r.seen[len(r.seen)-1]
}

// fixedTenants answers every sign-in with one tenant id or one error.
type fixedTenants struct {
	tenant string
	err    error
}

func (f fixedTenants) ResolveTenant(context.Context, identity.IdentityClaims) (string, error) {
	return f.tenant, f.err
}

// newTenantHarness is newHarness with Config.Tenant built by tenants from the test IdP's issuer.
func newTenantHarness(t *testing.T, tenants func(issuer string) identity.TenantResolver) *harness {
	t.Helper()
	clock := &fakeClock{now: time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)}
	mode := &tokenMode{}
	good, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := newTestIdP(t, good, bad, mode, "test-client-secret")
	issuer := idp.URL + "/local"
	adapter, err := oidc.New(oidc.Config{Issuer: issuer, ClientID: clientID, SecretName: "oidc-client-secret",
		HTTPClient: idp.Client(), Now: clock.Now}, secrets.NewLocalStub(map[string][]byte{"oidc-client-secret": []byte("test-client-secret")}))
	if err != nil {
		t.Fatal(err)
	}
	cert, samlKey := testCert(t)
	samlAdapter, err := saml.New(saml.Config{Issuer: "https://idp.example/saml", Audience: clientID, SSOURL: idp.URL + "/saml",
		Certificate: cert, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	addr, stop := startRESP(t, "valkey-pass")
	t.Cleanup(stop)
	inner, err := identity.NewValkeyStore(addr, "valkey-pass", "it:")
	if err != nil {
		t.Fatal(err)
	}
	store := &countingStore{inner: inner}
	audit := &auditLog{}
	var base string
	handler := identity.NewHandler(identity.Config{IssuerName: "local", PublicBase: func() string { return base },
		IdleTTL: 15 * time.Minute, AbsoluteTTL: 8 * time.Hour, StateTTL: 10 * time.Minute, Tenant: tenants(issuer)},
		identity.Deps{OIDC: adapter, SAML: samlAdapter, Store: store, Clock: clock, Audit: audit})
	app := httptest.NewUnstartedServer(handler)
	app.StartTLS()
	t.Cleanup(app.Close)
	base = app.URL
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := app.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &harness{app: app, idp: idp, client: client, store: store, counted: store, clock: clock, audit: audit, mode: mode, samlKey: samlKey, stop: stop}
}

// signIn runs one OIDC sign-in and returns the callback's answer.
func (h *harness) signIn(t *testing.T) *http.Response {
	t.Helper()
	code, state, _ := h.callbackFromLogin(t, "")
	return h.finish(t, code, state, "")
}

func assertSignedIn(t *testing.T, h *harness, resp *http.Response, tenant string) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("callback status = %d body=%s", resp.StatusCode, body)
	}
	assertSessionCookie(t, cookieByName(resp, "ag_session"))
	if got := h.sessionTenant(t); got != tenant {
		t.Fatalf("session tenant = %s, want %s", got, tenant)
	}
}

// assertRefused: 401, no session written, no login audit, and the answer names no tenant.
func assertRefused(t *testing.T, h *harness, resp *http.Response, before int) {
	t.Helper()
	raw, _ := io.ReadAll(resp.Body)
	resp.Body = io.NopCloser(strings.NewReader(string(raw)))
	for _, tenant := range []string{installTenant, claimTenant} {
		if strings.Contains(string(raw), tenant) {
			t.Fatalf("the refusal names a tenant: %s", raw)
		}
	}
	assertUnauthenticated(t, resp)
	assertNoSessionPuts(t, before, h.puts())
	if h.audit.has("login") {
		t.Fatal("a refused sign-in was audited as a login")
	}
}

func TestClaimTenantNeedsAUUIDv7Claim(t *testing.T) {
	for _, tc := range []struct {
		name  string
		claim string
		want  string
		err   error
	}{
		{"uuidv7", claimTenant, claimTenant, nil},
		{"absent", "", "", identity.ErrTenantClaim},
		{"upper_case", strings.ToUpper(claimTenant), "", identity.ErrTenantClaim},
		{"uuidv4", "018f6b2a-7c3e-4a11-8b4d-9e0f1a2b3c4d", "", identity.ErrTenantClaim},
		{"padded", " " + claimTenant, "", identity.ErrTenantClaim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := identity.ClaimTenant{}.ResolveTenant(context.Background(), identity.IdentityClaims{Issuer: testIssuer, TenantID: tc.claim, TenantClaimPresent: tc.claim != ""})
			if got != tc.want || !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
				t.Fatalf("ResolveTenant = %q, %v; want %q, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

func TestInstallTenantResolves(t *testing.T) {
	install := identity.InstallTenant{Issuer: testIssuer, TenantID: installTenant}
	for _, tc := range []struct {
		name     string
		resolver identity.InstallTenant
		claims   identity.IdentityClaims
		err      error
	}{
		{"no_tenant_claim", install, identity.IdentityClaims{Issuer: testIssuer}, nil},
		{"claim_names_the_install_tenant", install, identity.IdentityClaims{Issuer: testIssuer, TenantID: installTenant, TenantClaimPresent: true}, nil},
		{"claim_names_another_tenant", install, identity.IdentityClaims{Issuer: testIssuer, TenantID: claimTenant, TenantClaimPresent: true}, identity.ErrTenantClaim},
		{"claim_not_a_string", install, identity.IdentityClaims{Issuer: testIssuer, TenantClaimPresent: true}, identity.ErrTenantClaim},
		{"claim_upper_case", install, identity.IdentityClaims{Issuer: testIssuer, TenantID: strings.ToUpper(installTenant), TenantClaimPresent: true}, identity.ErrTenantClaim},
		{"saml_tenant_attribute_of_another_tenant", install, identity.IdentityClaims{Issuer: testIssuer, TenantID: claimTenant}, identity.ErrTenantClaim},
		{"another_issuer", install, identity.IdentityClaims{Issuer: "https://other.example.invalid/realm"}, identity.ErrTenantIssuer},
		{"issuer_with_a_trailing_slash", install, identity.IdentityClaims{Issuer: testIssuer + "/"}, identity.ErrTenantIssuer},
		{"no_issuer_configured", identity.InstallTenant{TenantID: installTenant}, identity.IdentityClaims{}, identity.ErrTenantIssuer},
		{"tenant_not_a_uuidv7", identity.InstallTenant{Issuer: testIssuer, TenantID: "default"}, identity.IdentityClaims{Issuer: testIssuer}, identity.ErrTenantIssuer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.resolver.ResolveTenant(context.Background(), tc.claims)
			if tc.err == nil {
				if err != nil || got != installTenant {
					t.Fatalf("ResolveTenant = %q, %v; want %s", got, err, installTenant)
				}
				return
			}
			if !errors.Is(err, tc.err) || got != "" {
				t.Fatalf("ResolveTenant = %q, %v; want the refusal %v", got, err, tc.err)
			}
		})
	}
}

// TestInstallTenantSignIn: through the real OIDC adapter and callback, with two tenants.
func TestInstallTenantSignIn(t *testing.T) {
	install := func(tenant string) func(string) identity.TenantResolver {
		return func(issuer string) identity.TenantResolver {
			return identity.InstallTenant{Issuer: issuer, TenantID: tenant}
		}
	}
	t.Run("no_tenant_claim_belongs_to_the_install_tenant", func(t *testing.T) {
		h := newTenantHarness(t, install(installTenant))
		h.mode.omitTenant = true
		h.mode.extra = map[string]any{"groups": []string{"reviewer"}}
		assertSignedIn(t, h, h.signIn(t), installTenant)
		if !h.audit.has("login") {
			t.Fatal("login audit missing")
		}
	})
	t.Run("claim_naming_the_install_tenant_signs_in", func(t *testing.T) {
		h := newTenantHarness(t, install(claimTenant))
		assertSignedIn(t, h, h.signIn(t), claimTenant)
	})
	t.Run("claim_naming_another_tenant_is_refused", func(t *testing.T) {
		h := newTenantHarness(t, install(installTenant))
		before := h.puts()
		assertRefused(t, h, h.signIn(t), before)
	})
	t.Run("claim_not_a_string_is_refused", func(t *testing.T) {
		h := newTenantHarness(t, install(installTenant))
		h.mode.extra = map[string]any{"tenant_id": 42}
		before := h.puts()
		assertRefused(t, h, h.signIn(t), before)
	})
	t.Run("empty_claim_is_refused", func(t *testing.T) {
		h := newTenantHarness(t, install(installTenant))
		h.mode.extra = map[string]any{"tenant_id": ""}
		before := h.puts()
		assertRefused(t, h, h.signIn(t), before)
	})
	t.Run("saml_from_another_issuer_is_refused", func(t *testing.T) {
		h := newTenantHarness(t, install(claimTenant))
		before := h.puts()
		_, state, _ := h.callbackFromLogin(t, "saml")
		assertRefused(t, h, postSAML(t, h, state, signSAML(t, h, state, claimTenant)), before)
	})
}

// TestClaimTenantStaysTheDefault: without Config.Tenant the token's claim decides, as the local
// demo stack signs in two tenants under one issuer.
func TestClaimTenantStaysTheDefault(t *testing.T) {
	h := newTenantHarness(t, func(string) identity.TenantResolver { return nil })
	assertSignedIn(t, h, h.signIn(t), claimTenant)
	h = newTenantHarness(t, func(string) identity.TenantResolver { return nil })
	h.mode.extra = map[string]any{"tenant_id": installTenant}
	assertSignedIn(t, h, h.signIn(t), installTenant)
}

// TestOIDCReportsTenantClaimPresence: the adapter says whether the token carries tenant_id at all.
func TestOIDCReportsTenantClaimPresence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		omit    bool
		extra   map[string]any
		present bool
		value   string
	}{
		{"string", false, nil, true, claimTenant},
		{"number", false, map[string]any{"tenant_id": 42}, true, ""},
		{"null", false, map[string]any{"tenant_id": nil}, true, ""},
		{"absent", true, map[string]any{"groups": []string{"reviewer"}}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingTenants{next: fixedTenants{tenant: installTenant}}
			h := newTenantHarness(t, func(string) identity.TenantResolver { return rec })
			h.mode.omitTenant = tc.omit
			h.mode.extra = tc.extra
			resp := h.signIn(t)
			resp.Body.Close()
			got := rec.last(t)
			if got.TenantClaimPresent != tc.present || got.TenantID != tc.value {
				t.Fatalf("claims carried present=%v value=%q, want %v %q", got.TenantClaimPresent, got.TenantID, tc.present, tc.value)
			}
		})
	}
}

// TestTenantResolverFailures: an unavailable resolver answers 503, a refusal 401, and an id that
// is not a UUIDv7 is refused even from a resolver; none writes a session.
func TestTenantResolverFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fixed  fixedTenants
		status int
	}{
		{"unavailable", fixedTenants{err: identity.ErrUnavailable}, http.StatusServiceUnavailable},
		{"refused", fixedTenants{err: identity.ErrTenantClaim}, http.StatusUnauthorized},
		{"not_a_uuidv7", fixedTenants{tenant: "default"}, http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTenantHarness(t, func(string) identity.TenantResolver { return tc.fixed })
			before := h.puts()
			resp := h.signIn(t)
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want %d, body=%s", resp.StatusCode, tc.status, body)
			}
			assertNoSessionPuts(t, before, h.puts())
			if h.audit.has("login") {
				t.Fatal("a failed sign-in was audited as a login")
			}
		})
	}
}
