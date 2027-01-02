package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Fixtures of the identity reads (low-entropy placeholders). readsPerson is tenantA's active user; readsForeign is
// tenantB's; readsGroup is a tenantA group id; readsGone an inactive tenantA user (the reader finds neither).
const (
	readsPerson      = "01900000-0000-7000-8000-0000000007a1"
	readsForeign     = "01900000-0000-7000-8000-0000000007b1"
	readsGroup       = "01900000-0000-7000-8000-0000000007c1"
	readsGone        = "01900000-0000-7000-8000-0000000007d1"
	readsOpsID       = "01900000-0000-7000-8000-0000000007e1"
	readsAdminsID    = "01900000-0000-7000-8000-0000000007e2"
	readsBootstrap   = "placeholder-bootstrap-group"
	readsClientValue = "cs-secret"
	readsMountName   = "sn-secret"
	readsIdPText     = "placeholder-idp-error-text"
)

// readsRoles maps one group per matrix role (the per-role sessions), plus ops (operator) and platform-admins
// (admin) ordered admin first, and auditors (auditor), which the precedence leaves unordered.
func readsRoles() rolemap.Document {
	doc := roleGroups()
	doc.Groups["ops"], doc.Groups["platform-admins"], doc.Groups["auditors"] = "operator", "admin", "auditor"
	doc.Precedence = []string{"admin", "operator"}
	return doc
}

// readsComposition composes control-api with a session per matrix role ("session-<role>", group "g-<role>"), the
// health facts given and the role mapping above.
func readsComposition(t *testing.T, facts map[string]string, mutate func(*deps)) (*composition, *healthSessions) {
	t.Helper()
	store := newHealthSessions(facts)
	for _, role := range rbac.Roles() {
		s := liveSession("session-"+role, tenantA, principalA, "csrf-"+role, "g-"+role)
		store.sessions[s.ID] = s
	}
	comp, _, _ := testComposition(t, func(d *deps) {
		d.sessions = store
		d.roles = fixedRoles{doc: readsRoles()}
		if mutate != nil {
			mutate(d)
		}
	})
	return comp, store
}

// jsonKeys is the sorted top-level keys of a JSON object body.
func jsonKeys(t *testing.T, body []byte) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("not a JSON object: %s", body)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, " ")
}

const providerFields = "bootstrap_admin_group checks client_id issuer last_login_at last_scim_at protocol scim_base_url scim_enabled"

// TestIdentityProviderRequiresEntitlementManage: GET /v1/identity/provider through the composed human chain is 401
// without a session and 403 for every matrix role without entitlement.manage, before any health fact is read; admin
// gets 200, no-store.
func TestIdentityProviderRequiresEntitlementManage(t *testing.T) {
	comp, store := readsComposition(t, nil, nil)
	if w := do(comp.handler, httptest.NewRequest(http.MethodGet, "/v1/identity/provider", nil)); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d %s, want 401", w.Code, w.Body)
	}
	for _, role := range rbac.Roles() {
		if rbac.Allowed(role, rbac.EntitlementManage) {
			continue
		}
		w := do(comp.handler, adminRequest(role, http.MethodGet, "/v1/identity/provider", ""))
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "ERROR_CODE_V1_PERMISSION_DENIED") {
			t.Errorf("role %s: %d %s, admitted without entitlement.manage", role, w.Code, w.Body)
		}
	}
	store.omu.Lock()
	gets := store.gets
	store.omu.Unlock()
	if gets != 0 {
		t.Fatalf("%d health facts read for refused callers, want none", gets)
	}
	w := do(comp.handler, adminRequest("admin", http.MethodGet, "/v1/identity/provider", ""))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || jsonKeys(t, w.Body.Bytes()) != providerFields {
		t.Fatalf("admin: %d Cache-Control %q %s", w.Code, w.Header().Get("Cache-Control"), w.Body)
	}
}

// TestIdentityProviderNeverReturnsSecrets: with the client secret file (named like its Secret) configured and an IdP
// whose discovery answers an error text, the answer holds no secret, no Secret or file name and no IdP text, only
// the documented keys, and issuer_discovery reads failing.
func TestIdentityProviderNeverReturnsSecrets(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(readsIdPText))
	}))
	t.Cleanup(idp.Close)
	dir := filepath.Join(t.TempDir(), readsMountName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(dir, "client-secret")
	if err := os.WriteFile(secretFile, []byte(readsClientValue), 0o600); err != nil {
		t.Fatal(err)
	}
	comp, _ := readsComposition(t, nil, func(d *deps) {
		d.cfg.oidcIssuer, d.cfg.oidcClientID, d.cfg.oidcSecretFile = idp.URL+"/placeholder-issuer-path", "placeholder-client-id", secretFile
	})
	w := do(comp.handler, adminRequest("admin", http.MethodGet, "/v1/identity/provider", ""))
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("admin: %d %s", w.Code, body)
	}
	for _, leak := range []string{readsClientValue, readsMountName, "client-secret", "oidc-client-secret", readsIdPText, "secret"} {
		if strings.Contains(body, leak) {
			t.Fatalf("identity provider leaks %q: %s", leak, body)
		}
	}
	if keys := jsonKeys(t, w.Body.Bytes()); keys != providerFields {
		t.Fatalf("identity provider keys %q, want %q", keys, providerFields)
	}
	var view identity.ProviderView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || len(view.Checks) == 0 || view.Checks[0].Check != identity.CheckIssuerDiscovery ||
		view.Checks[0].Status != identity.StatusFailing {
		t.Fatalf("issuer_discovery with the IdP failing: %s %v", body, err)
	}
}

// TestIdentityProviderReportsHealthFacts: the configured issuer, client ID and bootstrap group; the last sign-in in
// UTC whole seconds; a fact that is not a time reads null; the four checks of the setup status in its order.
func TestIdentityProviderReportsHealthFacts(t *testing.T) {
	srv, _ := discoveryIdP(t, "/placeholder-issuer-path", http.StatusOK, nil)
	issuer := srv.URL + "/placeholder-issuer-path"
	facts := map[string]string{identity.HealthLastLoginKey: "2026-12-20T10:11:12.345678Z", identity.HealthLastGroupsKey: "2026-12-20T10:11:12.345678Z",
		identity.HealthLastSCIMKey: "not-a-time"}
	comp, _ := readsComposition(t, facts, func(d *deps) {
		d.cfg.oidcIssuer, d.cfg.oidcClientID, d.cfg.oidcSecretFile = issuer, "placeholder-client-id", "/placeholder/oidc-client-secret"
		d.cfg.bootstrapAdminGroup = readsBootstrap
	})
	w := do(comp.handler, adminRequest("admin", http.MethodGet, "/v1/identity/provider", ""))
	var view identity.ProviderView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || w.Code != http.StatusOK {
		t.Fatalf("admin: %d %s %v", w.Code, w.Body, err)
	}
	str := func(p *string) string {
		if p == nil {
			return "<null>"
		}
		return *p
	}
	got := fmt.Sprintf("%s|%s|%s|%s|%v|%s|%s|%s", str(view.Protocol), str(view.Issuer), str(view.ClientID), str(view.BootstrapAdminGroup),
		view.SCIMEnabled, str(view.SCIMBaseURL), str(view.LastLoginAt), str(view.LastSCIMAt))
	want := fmt.Sprintf("oidc|%s|placeholder-client-id|%s|false|<null>|2026-12-20T10:11:12Z|<null>", issuer, readsBootstrap)
	if got != want {
		t.Fatalf("identity provider = %s, want %s", got, want)
	}
	if fmt.Sprint(view.Checks) != "[{issuer_discovery ok} {groups_claim ok} {bootstrap_group unknown} {scim_sync unknown}]" {
		t.Fatalf("checks = %v", view.Checks)
	}
}

// TestIdentityProviderComposition: protocol, issuer and client ID only with OIDC configured (secret file
// included); the SCIM base URL only with SCIM enabled, falling back to the public base; the secret file path is in
// no field; an issuer with user info is not reported (the protocol and client ID still are).
func TestIdentityProviderComposition(t *testing.T) {
	d := &deps{cfg: config{oidcIssuer: "https://idp.example/placeholder", oidcClientID: "placeholder-client-id", oidcSecretFile: "/placeholder/" + readsMountName,
		publicBase: "https://console.example", bootstrapAdminGroup: readsBootstrap}}
	cfg := d.identityProvider()
	if cfg.Protocol != identity.ProtocolOIDC || cfg.Issuer != d.cfg.oidcIssuer || cfg.ClientID != d.cfg.oidcClientID || cfg.BootstrapAdminGroup != readsBootstrap ||
		cfg.SCIMEnabled || cfg.SCIMBaseURL != "" || cfg.Health == nil {
		t.Fatalf("OIDC, SCIM off: %+v", cfg)
	}
	if strings.Contains(fmt.Sprintf("%+v", cfg), readsMountName) {
		t.Fatalf("the secret file path reaches the provider view: %+v", cfg)
	}
	d = &deps{cfg: config{oidcIssuer: "https://idp.example/placeholder", oidcClientID: "placeholder-client-id", scimEnabled: true, publicBase: "https://console.example"}}
	cfg = d.identityProvider()
	if cfg.Protocol != "" || cfg.Issuer != "" || cfg.ClientID != "" || !cfg.SCIMEnabled || cfg.SCIMBaseURL != "https://console.example/scim/v2" {
		t.Fatalf("no secret file (no sign-in), SCIM on: %+v", cfg)
	}
	d = &deps{cfg: config{oidcIssuer: "https://placeholder:placeholder-word@idp.example/x", oidcClientID: "placeholder-client-id",
		oidcSecretFile: "/placeholder/" + readsMountName}}
	cfg = d.identityProvider()
	if cfg.Protocol != identity.ProtocolOIDC || cfg.ClientID != d.cfg.oidcClientID || cfg.Issuer != "" || strings.Contains(fmt.Sprintf("%+v", cfg), "placeholder-word") {
		t.Fatalf("an issuer with user info is reported: protocol %q client %q issuer %q", cfg.Protocol, cfg.ClientID, cfg.Issuer)
	}
}

// readsPeople is a PersonReader over fixed rows: people and groups keyed by tenant and id. It records the tenants it
// was asked for.
type readsPeople struct {
	mu        sync.Mutex
	people    map[string]directory.Person
	groups    map[string][]directory.Person
	personErr error
	groupsErr error
	tenants   []string
}

func (p *readsPeople) Person(_ context.Context, scope tenancy.Scope, id string) (directory.Person, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tenants = append(p.tenants, scope.TenantID)
	if p.personErr != nil {
		return directory.Person{}, false, p.personErr
	}
	person, ok := p.people[scope.TenantID+"/"+id]
	return person, ok, nil
}

func (p *readsPeople) GroupsOf(_ context.Context, scope tenancy.Scope, userID string) ([]directory.Person, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tenants = append(p.tenants, scope.TenantID)
	if p.groupsErr != nil {
		return nil, p.groupsErr
	}
	return p.groups[scope.TenantID+"/"+userID], nil
}

func (p *readsPeople) asked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.tenants...)
}

// newReadsPeople holds tenantA's readsPerson in the given groups (display names) and tenantB's readsForeign.
func newReadsPeople(groups ...string) *readsPeople {
	p := &readsPeople{people: map[string]directory.Person{
		tenantA + "/" + readsPerson:  {PrincipalID: readsPerson, UserName: "avery", DisplayName: "Avery Stone"},
		tenantB + "/" + readsForeign: {PrincipalID: readsForeign, UserName: "other", DisplayName: "Other Tenant"},
	}, groups: map[string][]directory.Person{}}
	ids := []string{readsOpsID, readsAdminsID, readsGroup}
	for i, name := range groups {
		p.groups[tenantA+"/"+readsPerson] = append(p.groups[tenantA+"/"+readsPerson], directory.Person{PrincipalID: ids[i%len(ids)], DisplayName: name})
	}
	return p
}

// getPerson is GET /v1/identity/people/{id} as role.
func getPerson(t *testing.T, comp *composition, role, id string) (int, directory.PersonView, string) {
	t.Helper()
	w := do(comp.handler, adminRequest(role, http.MethodGet, "/v1/identity/people/"+id, ""))
	var view directory.PersonView
	_ = json.Unmarshal(w.Body.Bytes(), &view)
	return w.Code, view, w.Body.String()
}

func mapped(view directory.PersonView) string {
	if view.MappedRole == nil {
		return "<null>/" + view.MappedRoleBasis
	}
	return *view.MappedRole + "/" + view.MappedRoleBasis
}

// TestPersonGroupsAndMappedRole: an admin reads the person with their groups in the reader's order and the mapped
// role of the group names (ops and platform-admins: admin by precedence, basis mapping); one mapped group is its
// role; unmapped groups, no groups, or two roles the precedence does not order are null with basis none. Only the
// documented keys are sent, and every read is in the session's tenant.
func TestPersonGroupsAndMappedRole(t *testing.T) {
	for _, tc := range []struct {
		groups []string
		want   string
	}{
		{[]string{"ops", "platform-admins"}, "admin/mapping"},
		{[]string{"ops"}, "operator/mapping"},
		{[]string{"unmapped"}, "<null>/none"},
		{nil, "<null>/none"},
		{[]string{"ops", "auditors"}, "<null>/none"},
	} {
		people := newReadsPeople(tc.groups...)
		comp, _ := readsComposition(t, nil, func(d *deps) { d.people = people })
		code, view, body := getPerson(t, comp, "admin", readsPerson)
		if code != http.StatusOK || mapped(view) != tc.want {
			t.Fatalf("groups %v: %d %s, want mapped role %s", tc.groups, code, body, tc.want)
		}
		if keys := jsonKeys(t, []byte(body)); keys != "display_name groups mapped_role mapped_role_basis principal_id user_name" {
			t.Fatalf("person keys %q", keys)
		}
		var names []string
		for _, g := range view.Groups {
			names = append(names, g.DisplayName)
		}
		if view.PrincipalID != readsPerson || view.UserName != "avery" || view.DisplayName != "Avery Stone" || fmt.Sprint(names) != fmt.Sprint(tc.groups) ||
			view.Groups == nil || strings.Contains(body, `"members"`) {
			t.Fatalf("groups %v: person %s", tc.groups, body)
		}
		for _, tenant := range people.asked() {
			if tenant != tenantA {
				t.Fatalf("read in tenant %s, want the session's tenant only", tenant)
			}
		}
	}
}

// TestPersonInBootstrapGroupIsAdmin: a person in the install's bootstrap admin group is admin with basis
// bootstrap_group, ahead of the mapping (here the resolver does not apply the bootstrap group itself); with no
// bootstrap group configured the same name is just an unmapped group.
func TestPersonInBootstrapGroupIsAdmin(t *testing.T) {
	for _, tc := range []struct {
		groups    []string
		bootstrap string
		want      string
	}{
		{[]string{readsBootstrap}, readsBootstrap, "admin/bootstrap_group"},
		{[]string{"ops", readsBootstrap}, readsBootstrap, "admin/bootstrap_group"},
		{[]string{readsBootstrap}, "", "<null>/none"},
		{[]string{"ops"}, readsBootstrap, "operator/mapping"},
	} {
		people := newReadsPeople(tc.groups...)
		comp, _ := readsComposition(t, nil, func(d *deps) {
			d.people = people
			d.cfg.bootstrapAdminGroup = tc.bootstrap
		})
		if code, view, body := getPerson(t, comp, "admin", readsPerson); code != http.StatusOK || mapped(view) != tc.want {
			t.Fatalf("groups %v bootstrap %q: %d %s, want %s", tc.groups, tc.bootstrap, code, body, tc.want)
		}
	}
}

// TestPersonGroupIdInactiveOrOtherTenantIs404: a group id, an inactive user and another tenant's user (none of them
// an active user of the session's tenant) are 404 with a not-found ErrorV1; a malformed id is 404 without a read.
func TestPersonGroupIdInactiveOrOtherTenantIs404(t *testing.T) {
	people := newReadsPeople("ops")
	comp, _ := readsComposition(t, nil, func(d *deps) { d.people = people })
	for _, id := range []string{readsGroup, readsGone, readsForeign} {
		if code, _, body := getPerson(t, comp, "admin", id); code != http.StatusNotFound || !strings.Contains(body, "ERROR_CODE_V1_NOT_FOUND") {
			t.Fatalf("%s: %d %s, want 404", id, code, body)
		}
	}
	reads := len(people.asked())
	for _, id := range []string{"not-a-uuid", strings.ToUpper(readsPerson), readsPerson + "0"} {
		if code, _, body := getPerson(t, comp, "admin", id); code != http.StatusNotFound {
			t.Fatalf("malformed %q: %d %s, want 404", id, code, body)
		}
	}
	if len(people.asked()) != reads {
		t.Fatal("a malformed id reached the directory")
	}
}

// TestPersonRequiresEntitlementManage: every matrix role without entitlement.manage is 403 before the id is read.
func TestPersonRequiresEntitlementManage(t *testing.T) {
	people := newReadsPeople("ops")
	comp, _ := readsComposition(t, nil, func(d *deps) { d.people = people })
	for _, role := range rbac.Roles() {
		if rbac.Allowed(role, rbac.EntitlementManage) {
			continue
		}
		if code, _, body := getPerson(t, comp, role, readsPerson); code != http.StatusForbidden || !strings.Contains(body, "ERROR_CODE_V1_PERMISSION_DENIED") {
			t.Errorf("role %s: %d %s, admitted without entitlement.manage", role, code, body)
		}
	}
	if len(people.asked()) != 0 {
		t.Fatal("a refused caller reached the directory")
	}
}

// failingRoles fails every resolution of the person's groups (the per-role sessions still resolve).
type failingRoles struct{ fixedRoles }

func (f failingRoles) Resolve(ctx context.Context, tenantID string, groups []string) (string, bool, error) {
	if len(groups) == 1 && strings.HasPrefix(groups[0], "g-") {
		return f.fixedRoles.Resolve(ctx, tenantID, groups)
	}
	return "", false, rolemap.ErrUnavailable
}

// TestPersonReadFailuresAre503: the person read, the groups read (too many groups included) and the role mapping
// failing are each 503 with an unavailable ErrorV1; only too many groups logs identity.person_groups_over_limit, and
// no line carries an id.
func TestPersonReadFailuresAre503(t *testing.T) {
	logs := captureDefaultLog(t)
	for name, mutate := range map[string]func(*deps, *readsPeople){
		"person read":    func(_ *deps, p *readsPeople) { p.personErr = directory.ErrUnavailable },
		"groups read":    func(_ *deps, p *readsPeople) { p.groupsErr = directory.ErrUnavailable },
		"too many":       func(_ *deps, p *readsPeople) { p.groupsErr = directory.ErrTooManyGroups },
		"role mapping":   func(d *deps, _ *readsPeople) { d.roles = failingRoles{fixedRoles{doc: readsRoles()}} },
		"no directory":   func(d *deps, _ *readsPeople) { d.people = directory.NewService(nil) },
		"unknown errors": func(_ *deps, p *readsPeople) { p.groupsErr = errors.New("placeholder") },
	} {
		people := newReadsPeople("ops")
		comp, _ := readsComposition(t, nil, func(d *deps) {
			d.people = people
			mutate(d, people)
		})
		logs.Reset()
		if code, _, body := getPerson(t, comp, "admin", readsPerson); code != http.StatusServiceUnavailable || !strings.Contains(body, "ERROR_CODE_V1_UNAVAILABLE") {
			t.Fatalf("%s: %d %s, want 503", name, code, body)
		}
		overLimit := strings.Contains(logs.String(), `"msg":"identity.person_groups_over_limit","path":"/v1/identity/people"`)
		if overLimit != (name == "too many") {
			t.Fatalf("%s: identity.person_groups_over_limit logged %v, want %v; logs %s", name, overLimit, name == "too many", logs.String())
		}
		if strings.Contains(logs.String(), readsPerson) || strings.Contains(logs.String(), tenantA) {
			t.Fatalf("%s: the log carries ids: %s", name, logs.String())
		}
	}
}
