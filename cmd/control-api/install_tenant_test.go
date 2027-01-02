package main

// The install tenant's configuration, the sign-in resolver control-api composes, and its refusal signals.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"

	"github.com/lib/pq"
)

const installIssuer = "https://idp.example.invalid/realm"

// TestInstallTenantConfig: the two variables at the edge; errors name the variable, never the value.
func TestInstallTenantConfig(t *testing.T) {
	dir := t.TempDir()
	db := writeFile(t, dir, "database-url", "postgres://placeholder-user@db.invalid/app")
	long := strings.Repeat("é", 256)
	for _, tc := range []struct {
		name         string
		env          map[string]string
		wantID       string
		wantOrg      string
		wantErr      string
		secretInText string
	}{
		{"unset", map[string]string{}, "", "", "", ""},
		{"id_without_name", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": tenantA, "CONTROL_API_DATABASE_URL_FILE": db}, tenantA, "", "", ""},
		{"id_and_name", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": tenantA, "CONTROL_API_DATABASE_URL_FILE": db,
			"CONTROL_API_INSTALL_ORGANIZATION_NAME": "Acme Research"}, tenantA, "Acme Research", "", ""},
		{"name_of_256_characters", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": tenantA, "CONTROL_API_DATABASE_URL_FILE": db,
			"CONTROL_API_INSTALL_ORGANIZATION_NAME": long}, tenantA, long, "", ""},
		{"name_of_257_characters", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": tenantA, "CONTROL_API_DATABASE_URL_FILE": db,
			"CONTROL_API_INSTALL_ORGANIZATION_NAME": long + "é"}, "", "", "CONTROL_API_INSTALL_ORGANIZATION_NAME: 1 to 256", ""},
		{"name_padded", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": tenantA, "CONTROL_API_DATABASE_URL_FILE": db,
			"CONTROL_API_INSTALL_ORGANIZATION_NAME": " Acme"}, "", "", "CONTROL_API_INSTALL_ORGANIZATION_NAME: 1 to 256", "Acme"},
		{"name_with_a_control_character", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": tenantA, "CONTROL_API_DATABASE_URL_FILE": db,
			"CONTROL_API_INSTALL_ORGANIZATION_NAME": "Acme\u202eResearch"}, "", "", "CONTROL_API_INSTALL_ORGANIZATION_NAME: 1 to 256", "Research"},
		{"name_without_id", map[string]string{"CONTROL_API_INSTALL_ORGANIZATION_NAME": "Acme Research", "CONTROL_API_DATABASE_URL_FILE": db},
			"", "", "CONTROL_API_INSTALL_ORGANIZATION_NAME needs CONTROL_API_INSTALL_TENANT_ID", "Acme"},
		{"id_upper_case", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": strings.ToUpper(tenantA), "CONTROL_API_DATABASE_URL_FILE": db},
			"", "", "CONTROL_API_INSTALL_TENANT_ID: not a lowercase UUIDv7", strings.ToUpper(tenantA)},
		{"id_uuidv4", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": "01900000-0000-4000-8000-00000000000a", "CONTROL_API_DATABASE_URL_FILE": db},
			"", "", "CONTROL_API_INSTALL_TENANT_ID: not a lowercase UUIDv7", "01900000-0000-4000"},
		{"id_without_database", map[string]string{"CONTROL_API_INSTALL_TENANT_ID": tenantA}, "", "",
			"CONTROL_API_INSTALL_TENANT_ID needs CONTROL_API_DATABASE_URL_FILE", tenantA},
		{"issuer_without_id_in_staging", map[string]string{"CONTROL_API_ENVIRONMENT": "staging", "CONTROL_API_OIDC_ISSUER": installIssuer},
			"", "", "CONTROL_API_OIDC_ISSUER needs CONTROL_API_INSTALL_TENANT_ID outside local and ci", installIssuer},
		{"issuer_without_id_in_prod_saas", map[string]string{"CONTROL_API_ENVIRONMENT": "prod-saas", "CONTROL_API_OIDC_ISSUER": installIssuer},
			"", "", "CONTROL_API_OIDC_ISSUER needs CONTROL_API_INSTALL_TENANT_ID outside local and ci", installIssuer},
		{"issuer_without_id_in_local", map[string]string{"CONTROL_API_ENVIRONMENT": "local", "CONTROL_API_OIDC_ISSUER": installIssuer}, "", "", "", ""},
		{"issuer_without_id_in_ci", map[string]string{"CONTROL_API_ENVIRONMENT": "ci", "CONTROL_API_OIDC_ISSUER": installIssuer}, "", "", "", ""},
		{"issuer_without_id_environment_unset", map[string]string{"CONTROL_API_OIDC_ISSUER": installIssuer}, "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfig(envMap(tc.env))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("loadConfig error = %v, want %q", err, tc.wantErr)
				}
				if tc.secretInText != "" && strings.Contains(err.Error(), tc.secretInText) {
					t.Fatalf("the error repeats the value: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("loadConfig: %v", err)
			}
			if cfg.installTenantID != tc.wantID || cfg.installOrganization != tc.wantOrg {
				t.Fatalf("install tenant %q %q, want %q %q", cfg.installTenantID, cfg.installOrganization, tc.wantID, tc.wantOrg)
			}
		})
	}
}

// TestLoginTenantResolver: with the install tenant every sign-in from the configured issuer (trailing "/" aside)
// is that tenant's and a claim of another tenant is refused; without it the claim decides, two tenants alike.
func TestLoginTenantResolver(t *testing.T) {
	ctx := context.Background()
	install := (&deps{cfg: config{installTenantID: tenantA, oidcIssuer: installIssuer + "/"}}).loginTenant()
	if got, err := install.ResolveTenant(ctx, identity.IdentityClaims{Issuer: installIssuer}); err != nil || got != tenantA {
		t.Fatalf("no claim: %q %v, want %s", got, err, tenantA)
	}
	if got, err := install.ResolveTenant(ctx, identity.IdentityClaims{Issuer: installIssuer, TenantID: tenantB, TenantClaimPresent: true}); !errors.Is(err, identity.ErrTenantClaim) || got != "" {
		t.Fatalf("tenant B's claim: %q %v, want ErrTenantClaim", got, err)
	}
	if _, err := install.ResolveTenant(ctx, identity.IdentityClaims{Issuer: "https://other.example.invalid/realm"}); !errors.Is(err, identity.ErrTenantIssuer) {
		t.Fatalf("another issuer: %v, want ErrTenantIssuer", err)
	}
	claim := (&deps{cfg: config{oidcIssuer: installIssuer}}).loginTenant()
	for _, tenant := range []string{tenantA, tenantB} {
		if got, err := claim.ResolveTenant(ctx, identity.IdentityClaims{Issuer: installIssuer, TenantID: tenant, TenantClaimPresent: true}); err != nil || got != tenant {
			t.Fatalf("claim mode, tenant %s: %q %v", tenant, got, err)
		}
	}
	if _, err := claim.ResolveTenant(ctx, identity.IdentityClaims{Issuer: installIssuer}); !errors.Is(err, identity.ErrTenantClaim) {
		t.Fatalf("claim mode without a claim: %v, want ErrTenantClaim", err)
	}
}

// TestLoginTenantRefusalsCounted: each refusal increments control_api_login_tenant_refusals_total{reason} and logs
// identity.login_tenant_refused with the reason only; an unavailable resolver is neither counted nor logged.
func TestLoginTenantRefusalsCounted(t *testing.T) {
	logs := &guardedLog{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	d := &deps{cfg: config{installTenantID: tenantA, oidcIssuer: installIssuer}, metrics: newCompositionMetrics()}
	resolver := d.loginTenant()
	ctx := context.Background()
	_, _ = resolver.ResolveTenant(ctx, identity.IdentityClaims{Issuer: installIssuer, TenantID: tenantB, TenantClaimPresent: true})
	_, _ = resolver.ResolveTenant(ctx, identity.IdentityClaims{Issuer: installIssuer, TenantID: tenantB, TenantClaimPresent: true})
	_, _ = resolver.ResolveTenant(ctx, identity.IdentityClaims{Issuer: "https://other.example.invalid/realm"})
	if got := metricValue(t, d.metrics, "control_api_login_tenant_refusals_total", "reason", "tenant_claim"); got != 2 {
		t.Fatalf("tenant_claim refusals = %v, want 2", got)
	}
	if got := metricValue(t, d.metrics, "control_api_login_tenant_refusals_total", "reason", "issuer"); got != 1 {
		t.Fatalf("issuer refusals = %v, want 1", got)
	}
	entries := logs.entries(t)
	reasons := []string{}
	for _, e := range entries {
		if e["msg"] == "identity.login_tenant_refused" {
			reasons = append(reasons, e["reason"].(string))
		}
	}
	if strings.Join(reasons, ",") != "tenant_claim,tenant_claim,issuer" {
		t.Fatalf("refusal logs = %v", reasons)
	}
	text := logs.buf.String()
	for _, leak := range []string{tenantB, "other.example.invalid", installIssuer} {
		if strings.Contains(text, leak) {
			t.Fatalf("a refusal log names %q: %s", leak, text)
		}
	}
	down := countedTenants{next: errTenants{identity.ErrUnavailable}, refusals: d.metrics.loginTenantRefusals, logger: slog.Default()}
	if _, err := down.ResolveTenant(ctx, identity.IdentityClaims{Issuer: installIssuer}); !errors.Is(err, identity.ErrUnavailable) {
		t.Fatalf("unavailable resolver: %v", err)
	}
	if got := metricValue(t, d.metrics, "control_api_login_tenant_refusals_total", "reason", "tenant_claim") +
		metricValue(t, d.metrics, "control_api_login_tenant_refusals_total", "reason", "issuer"); got != 3 {
		t.Fatalf("an unavailable resolver was counted as a refusal: %v", got)
	}
}

type errTenants struct{ err error }

func (e errTenants) ResolveTenant(context.Context, identity.IdentityClaims) (string, error) {
	return "", e.err
}

// TestEnsureInstallTenantNeedsADatabase: with the variable set and no database the boot stops; without the
// variable nothing is done.
func TestEnsureInstallTenantNeedsADatabase(t *testing.T) {
	if err := (&deps{cfg: config{installTenantID: tenantA}}).ensureInstallTenant(context.Background(), slog.Default()); !errors.Is(err, errInstallTenantFailed) {
		t.Fatalf("no database: %v, want errInstallTenantFailed", err)
	}
	if err := (&deps{}).ensureInstallTenant(context.Background(), slog.Default()); err != nil {
		t.Fatalf("no install tenant: %v", err)
	}
}

// TestEnsureInstallTenantNamesTheCause: a database failure stops the boot with the fixed text plus the phase and a
// bounded cause class, never the DSN, the host or the id.
func TestEnsureInstallTenantNamesTheCause(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://placeholder-user@127.0.0.1:1/app?sslmode=disable&connect_timeout=2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	d := &deps{cfg: config{installTenantID: tenantA}, db: db}
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"unreachable", context.Background(), "(phase: connect, cause: unreachable)"},
		{"expired", expired, "(phase: connect, cause: timeout)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := d.ensureInstallTenant(tc.ctx, slog.Default())
			if !errors.Is(err, errInstallTenantFailed) || !strings.HasSuffix(err.Error(), tc.want) {
				t.Fatalf("%s: %v, want errInstallTenantFailed ending %q", tc.name, err, tc.want)
			}
			for _, leak := range []string{"127.0.0.1", "placeholder-user", tenantA, "refused", "dial"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("the boot error names %q: %v", leak, err)
				}
			}
		})
	}
}

// TestInstallTenantCauseClasses: the cause classes of the boot error, from the SQLSTATE or the error's kind.
func TestInstallTenantCauseClasses(t *testing.T) {
	live := context.Background()
	expired, cancel := context.WithCancel(live)
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want string
	}{
		{"undefined_table", live, &pq.Error{Code: "42P01"}, "not_migrated"},
		{"undefined_schema", live, &pq.Error{Code: "3F000"}, "not_migrated"},
		{"undefined_function", live, &pq.Error{Code: "42883"}, "not_migrated"},
		{"insufficient_privilege", live, &pq.Error{Code: "42501"}, "permission"},
		{"connection_failure", live, &pq.Error{Code: "08006"}, "unreachable"},
		{"cannot_connect_now", live, &pq.Error{Code: "57P03"}, "unreachable"},
		{"query_canceled", live, &pq.Error{Code: "57014"}, "timeout"},
		{"unique_violation", live, &pq.Error{Code: "23505"}, "other"},
		{"network", live, &net.OpError{Op: "dial", Err: errors.New("placeholder")}, "unreachable"},
		{"bad_connection", live, driver.ErrBadConn, "unreachable"},
		{"deadline", live, context.DeadlineExceeded, "timeout"},
		{"expired_context", expired, errors.New("placeholder"), "timeout"},
		{"anything_else", live, errors.New("placeholder"), "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := installTenantCause(tc.ctx, tc.err); got != tc.want {
				t.Fatalf("cause %s = %q, want %q", tc.name, got, tc.want)
			}
		})
	}
}

// TestInstallTenantRefusesOtherTenantSessions: with the install tenant set, a session of another tenant (one
// minted by the claim rule before the upgrade) is refused and deleted on the request path and on /auth/session,
// passive reads included (the tenant check comes before the passive return), and the local mock headers of another
// tenant are refused; the install tenant's own session and mock identity still work.
func TestInstallTenantRefusesOtherTenantSessions(t *testing.T) {
	const sessionB = "session-of-tenant-b"
	store := newMemSessions(liveSession(sessionA, tenantA, principalA, csrfA, "ops"), liveSession(sessionB, tenantB, principalA, csrfA, "ops"),
		liveSession("route-b", tenantB, principalA, csrfA, "ops"), liveSession("passive-b", tenantB, principalA, csrfA, "ops"))
	comp, _, _ := testComposition(t, func(d *deps) {
		d.sessions, d.cfg.installTenantID, d.cfg.local = store, tenantA, true
	})
	passive := false
	request := func(path, cookie, mockTenant string) int {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if passive {
			r.Header.Set(identity.PassiveHeader, "1")
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		if mockTenant != "" {
			r.Header.Set(localTenantHeader, mockTenant)
			r.Header.Set(localPrincipalHeader, principalA)
			r.Header.Set(localRoleHeader, "admin")
		}
		return do(comp.handler, r).Code
	}
	gone := func(id string) bool {
		_, err := store.GetSession(context.Background(), id)
		return err != nil
	}
	if got := request("/v1/tools", "route-b", ""); got != http.StatusUnauthorized || !gone("route-b") {
		t.Fatalf("route with tenant B's session = %d, deleted %t (want 401, true)", got, gone("route-b"))
	}
	passive = true
	if got := request("/v1/tools", "passive-b", ""); got != http.StatusUnauthorized || !gone("passive-b") {
		t.Fatalf("passive read with tenant B's session = %d, deleted %t (want 401, true)", got, gone("passive-b"))
	}
	passive = false
	if got := request("/auth/session", sessionB, ""); got != http.StatusUnauthorized || !gone(sessionB) {
		t.Fatalf("/auth/session with tenant B's session = %d, deleted %t (want 401, true)", got, gone(sessionB))
	}
	if got := request("/auth/session", sessionA, ""); got != http.StatusOK || gone(sessionA) {
		t.Fatalf("/auth/session with the install tenant's session = %d, deleted %t", got, gone(sessionA))
	}
	if got := request("/v1/tools", sessionA, ""); got != http.StatusNotFound {
		t.Fatalf("route with the install tenant's session = %d, want 404 (Pack off)", got)
	}
	if got := request("/v1/tools", "", tenantB); got != http.StatusUnauthorized {
		t.Fatalf("mock headers of tenant B = %d, want 401", got)
	}
	if got := request("/v1/tools", "", tenantA); got != http.StatusNotFound {
		t.Fatalf("mock headers of the install tenant = %d, want 404 (Pack off)", got)
	}
}

// loginStore is a session store that keeps pending logins and knows every login principal.
type loginStore struct {
	*memSessions
	mu      sync.Mutex
	pending map[string]identity.Pending
}

func (s *loginStore) SavePending(_ context.Context, state string, p identity.Pending, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[state] = p
	return nil
}

func (s *loginStore) ConsumePending(_ context.Context, state string) (identity.Pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[state]
	if !ok {
		return identity.Pending{}, errors.New("not found")
	}
	delete(s.pending, state)
	return p, nil
}

func (s *loginStore) GetOpaque(context.Context, string) (string, error) { return principalA, nil }

// claimsAdapter is a login adapter that answers every callback with fixed claims and the login's nonce.
type claimsAdapter struct {
	mu     sync.Mutex
	nonce  string
	claims identity.IdentityClaims
}

func (a *claimsAdapter) Begin(state, nonce, _ string) (identity.BeginResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nonce = nonce
	return identity.BeginResult{Location: installIssuer + "/authorize?state=" + url.QueryEscape(state)}, nil
}

func (a *claimsAdapter) Finish(context.Context, identity.FinishInput) (identity.IdentityClaims, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.claims
	c.Nonce = a.nonce
	return c, nil
}

// TestSignInThroughCompositionUsesInstallTenant: the composed /auth routes take the tenant from the install
// tenant resolver: a token without a claim gets a tenant A session; a token claiming tenant B is refused, writes no
// session and counts one refusal.
func TestSignInThroughCompositionUsesInstallTenant(t *testing.T) {
	for _, tc := range []struct {
		name    string
		claims  identity.IdentityClaims
		status  int
		tenant  string
		refused float64
	}{
		{"no_claim", identity.IdentityClaims{Issuer: installIssuer, Subject: "placeholder-subject", Groups: []string{"ops"}}, http.StatusFound, tenantA, 0},
		{"claim_of_tenant_b", identity.IdentityClaims{Issuer: installIssuer, Subject: "placeholder-subject", TenantID: tenantB, TenantClaimPresent: true},
			http.StatusUnauthorized, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &claimsAdapter{claims: tc.claims}
			store := &loginStore{memSessions: newMemSessions(), pending: map[string]identity.Pending{}}
			comp, d, _ := testComposition(t, func(d *deps) {
				d.cfg.installTenantID, d.cfg.oidcIssuer, d.cfg.publicBase = tenantA, installIssuer, "https://console.example.invalid"
				d.sessions, d.login.OIDC, d.db = store, adapter, nil
				d.metrics = newCompositionMetrics()
			})
			login := do(comp.handler, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
			if login.Code != http.StatusFound {
				t.Fatalf("/auth/login = %d %s", login.Code, login.Body.String())
			}
			loc, err := url.Parse(login.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			callback := httptest.NewRequest(http.MethodGet, "/auth/callback?code=placeholder-code&state="+url.QueryEscape(loc.Query().Get("state")), nil)
			w := do(comp.handler, callback)
			if w.Code != tc.status {
				t.Fatalf("/auth/callback = %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			var tenants []string
			for _, s := range store.sessions {
				tenants = append(tenants, s.TenantID)
			}
			if tc.tenant == "" && len(tenants) != 0 || tc.tenant != "" && strings.Join(tenants, ",") != tc.tenant {
				t.Fatalf("sessions written for tenants %v, want %q", tenants, tc.tenant)
			}
			if got := metricValue(t, d.metrics, "control_api_login_tenant_refusals_total", "reason", "tenant_claim"); got != tc.refused {
				t.Fatalf("tenant_claim refusals = %v, want %v", got, tc.refused)
			}
		})
	}
}
