package shadow

// the connector registry without a database: what a create accepts (http_inventory only, an endpoint the
// egress allow-list admits, a credential name in the tenant's namespace), the credential directory, what a row
// builds, the error mapping, and the routes' authorization, query and body checks before any database work (a
// request that passes them reaches the missing database and is 503).

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/lib/pq"
)

const (
	registryAuthName = "inventory-feed"
	registryBase     = "/v1/shadow/connector-configs"
)

func registryInput(endpoint, name, auth string) ConnectorInput {
	kind := KindHTTPInventory
	return ConnectorInput{Kind: &kind, Name: &name, Config: &ConnectorSettings{Endpoint: endpoint}, AuthRef: &auth}
}

func registryBody(name, auth string, enabled bool) string {
	state := "false"
	if enabled {
		state = "true"
	}
	return `{"kind":"http_inventory","name":"` + name + `","enabled":` + state + `,"config":{"endpoint":"` + saasEndpoint() +
		`"},"auth_ref":"` + auth + `"}`
}

// TestConnectorInputValidation: a create accepts an http_inventory connector whose endpoint passes the allow-list
// and whose credential is one plain name, and refuses every other kind, an endpoint the allow-list does not admit or
// that carries a user, query, fragment, credential-shaped text, a capability token in its path or any percent-encoding
// (which would hide either from the checks), a credential name outside the namespace, and a bad name.
func TestConnectorInputValidation(t *testing.T) {
	egress := saasEgress(t)
	c, err := validateConnector(unitTenant, egress, registryInput(saasEndpoint(), "Sales copilots", registryAuthName))
	if err != nil || c.Kind != KindHTTPInventory || c.Enabled || c.Name != "Sales copilots" || c.Config.Endpoint != saasEndpoint() ||
		c.AuthRef != "tenants/"+unitTenant+"/shadow-connectors/"+registryAuthName {
		t.Fatalf("valid connector = %+v %v", c, err)
	}
	on := true
	enabled := registryInput(saasEndpoint(), "Sales copilots", registryAuthName)
	enabled.Enabled = &on
	if c, err := validateConnector(unitTenant, egress, enabled); err != nil || !c.Enabled {
		t.Fatalf("enabled connector = %+v %v", c, err)
	}
	withKind := func(kind string) ConnectorInput {
		in := registryInput(saasEndpoint(), "n", registryAuthName)
		in.Kind = &kind
		return in
	}
	for name, in := range map[string]ConnectorInput{
		"kind cloud_agent":     withKind(KindCloudAgent),
		"kind mcp_list":        withKind(KindMCPList),
		"kind unknown":         withKind("vendor_registry"),
		"no kind":              {Name: enabled.Name, Config: enabled.Config, AuthRef: enabled.AuthRef},
		"no config":            {Kind: enabled.Kind, Name: enabled.Name, AuthRef: enabled.AuthRef},
		"empty name":           registryInput(saasEndpoint(), "", registryAuthName),
		"padded name":          registryInput(saasEndpoint(), " Sales", registryAuthName),
		"control in name":      registryInput(saasEndpoint(), "Sales\ncopilots", registryAuthName),
		"long name":            registryInput(saasEndpoint(), strings.Repeat("n", 129), registryAuthName),
		"auth_ref with /":      registryInput(saasEndpoint(), "n", "saas/inventory-feed"),
		"auth_ref with ..":     registryInput(saasEndpoint(), "n", "inventory..feed"),
		"auth_ref upper case":  registryInput(saasEndpoint(), "n", "Inventory-feed"),
		"auth_ref credential":  registryInput(saasEndpoint(), "n", "inventory-token"),
		"auth_ref another ref": registryInput(saasEndpoint(), "n", "tenants/"+otherTenant+"/shadow-connectors/x"),
	} {
		if _, err := validateConnector(unitTenant, egress, in); err != ErrInvalid {
			t.Fatalf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
	for name, endpoint := range map[string]string{
		"http":               "http://" + saasHost + "/v1/inventory/a",
		"host not listed":    "https://other.example.com/v1/inventory/a",
		"port not listed":    "https://" + saasHost + ":8443/v1/inventory/a",
		"user":               "https://feed@" + saasHost + "/v1/inventory/a",
		"query":              "https://" + saasHost + "/v1/inventory/a?page=1",
		"fragment":           "https://" + saasHost + "/v1/inventory/a#top",
		"credential path":    "https://" + saasHost + "/v1/token/a",
		"capability path":    "https://" + saasHost + "/v1/inventory/aB3dE5fG7hI9jK1lM",
		"encoded capability": "https://" + saasHost + "/v1/inventory/aB3dE5fG%37hI9jK1lM",
		"encoded credential": "https://" + saasHost + "/v1/%74oken/a",
		"encoded separator":  "https://" + saasHost + "/v1/inventory%2Fsaas_agents",
		"private address":    "https://10.0.0.1/v1/inventory/a",
		"too long":           "https://" + saasHost + "/" + strings.Repeat("a", 2048),
		"empty":              "",
		"not a url":          "https://" + saasHost + "/a b",
		"loopback hostname":  "https://localhost/v1/inventory/a",
	} {
		if _, err := validateConnector(unitTenant, egress, registryInput(endpoint, "n", registryAuthName)); !errors.Is(err, ErrEgressNotAllowed) {
			t.Fatalf("endpoint %s: err = %v, want ErrEgressNotAllowed", name, err)
		}
	}
	if _, err := validateConnector(unitTenant, nil, registryInput(saasEndpoint(), "n", registryAuthName)); !errors.Is(err, ErrEgressNotAllowed) {
		t.Fatalf("no allow-list: err = %v, want ErrEgressNotAllowed", err)
	}
}

// TestAuthRefNamespace: a credential name lands under tenants/<tenant>/shadow-connectors/ and only a plain lowercase
// name does; ValidAuthRef holds a reference to its own tenant's namespace.
func TestAuthRefNamespace(t *testing.T) {
	ref, ok := AuthRef(unitTenant, registryAuthName)
	if !ok || ref != "tenants/"+unitTenant+"/shadow-connectors/"+registryAuthName {
		t.Fatalf("AuthRef = %q %t", ref, ok)
	}
	for _, name := range []string{"", "a/b", "a..b", "Inventory", "api-key", "feed-token", strings.Repeat("a", 64), "-feed"} {
		if got, ok := AuthRef(unitTenant, name); ok {
			t.Fatalf("AuthRef(%q) = %q, want refused", name, got)
		}
	}
	if _, ok := AuthRef("tenant-a", registryAuthName); ok {
		t.Fatal("AuthRef accepted a tenant that is not an id")
	}
	if !ValidAuthRef(unitTenant, ref) {
		t.Fatal("ValidAuthRef refused the tenant's own reference")
	}
	for _, bad := range []string{"tenants/" + otherTenant + "/shadow-connectors/" + registryAuthName,
		"tenants/" + unitTenant + "/event-subscriptions/" + registryAuthName, saasAuthRef, ref + "/x", ref + "/../x", ""} {
		if ValidAuthRef(unitTenant, bad) {
			t.Fatalf("ValidAuthRef(%q) = true", bad)
		}
	}
}

// TestAuthDir: the mounted directory resolves a reference to the file <tenant>.<name> and nothing else: not a plain
// file name, not another tenant's reference without its file, not an empty file, not without a directory.
func TestAuthDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(unitTenant+"."+registryAuthName, "placeholder-inventory-bearer\n")
	write(registryAuthName, "placeholder-unscoped-bearer")
	write(unitTenant+".empty-feed", " \n")
	ref, _ := AuthRef(unitTenant, registryAuthName)
	got, err := AuthDir(dir).Get(context.Background(), ref)
	if err != nil || string(got) != "placeholder-inventory-bearer\n" {
		t.Fatalf("Get(%s) = %q %v", ref, got, err)
	}
	otherRef, _ := AuthRef(otherTenant, registryAuthName)
	emptyRef, _ := AuthRef(unitTenant, "empty-feed")
	for _, name := range []string{registryAuthName, otherRef, emptyRef, "tenants/" + unitTenant + "/event-subscriptions/" + registryAuthName,
		"tenants/" + unitTenant + "/shadow-connectors/../" + registryAuthName, unitTenant + "." + registryAuthName, ""} {
		if got, err := AuthDir(dir).Get(context.Background(), name); !errors.Is(err, secrets.ErrNotFound) || got != nil {
			t.Fatalf("Get(%q) = %q %v, want ErrNotFound", name, got, err)
		}
	}
	if _, err := AuthDir("").Get(context.Background(), ref); !errors.Is(err, secrets.ErrNotFound) {
		t.Fatalf("no directory: %v", err)
	}
}

// TestBuildConnector: an enabled, live http_inventory row of the tenant builds the SaaS inventory adapter with the
// row's id, endpoint and reference; a disabled or deleted row, a row of another tenant's namespace, of another kind,
// whose endpoint the allow-list no longer admits, or without a SecretProvider is not built.
func TestBuildConnector(t *testing.T) {
	ref, _ := AuthRef(unitTenant, registryAuthName)
	rt := RegistryRuntime{Egress: saasEgress(t), Secrets: secrets.NewLocalStub(nil)}
	row := ConnectorConfig{ID: saasAdapterID, Kind: KindHTTPInventory, Name: "n", Enabled: true, Config: ConnectorSettings{Endpoint: saasEndpoint()}, AuthRef: ref}
	c, err := row.Build(unitTenant, rt)
	if err != nil {
		t.Fatal(err)
	}
	spec, ok := SaaSAdapterSpec(c)
	if !ok || spec != (SaaSInventoryAdapterV1{ID: saasAdapterID, Endpoint: saasEndpoint(), AuthRef: ref, ObserveOnly: true}) ||
		c.Descriptor().Kind != KindHTTPInventory || c.Descriptor().Validate() != nil {
		t.Fatalf("built %+v %t", spec, ok)
	}
	for name, tc := range map[string]struct {
		row    func(ConnectorConfig) ConnectorConfig
		tenant string
		rt     RegistryRuntime
	}{
		"disabled": {func(r ConnectorConfig) ConnectorConfig { r.Enabled = false; return r }, unitTenant, rt},
		"deleted": {func(r ConnectorConfig) ConnectorConfig {
			at := r.UpdatedAt
			r.DeletedAt = &at // still enabled: Build checks deleted_at itself
			return r
		}, unitTenant, rt},
		"another tenant":   {func(r ConnectorConfig) ConnectorConfig { return r }, otherTenant, rt},
		"kind cloud_agent": {func(r ConnectorConfig) ConnectorConfig { r.Kind = KindCloudAgent; return r }, unitTenant, rt},
		"host delisted": {func(r ConnectorConfig) ConnectorConfig { return r }, unitTenant,
			RegistryRuntime{Egress: saasEgress(t, "other.example.com:443"), Secrets: rt.Secrets}},
		"no secrets": {func(r ConnectorConfig) ConnectorConfig { return r }, unitTenant, RegistryRuntime{Egress: rt.Egress}},
	} {
		if c, err := tc.row(row).Build(tc.tenant, tc.rt); err == nil || c != nil {
			t.Fatalf("%s: built %v", name, c)
		}
	}
}

// TestRegistryErrors: the cap is 429 RESOURCE_EXHAUSTED (as eventsub's), a CHECK 400, a known sentinel itself,
// anything else 503 with no detail; the registry's error writer answers the cap 429 "connector limit reached".
func TestRegistryErrors(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{&pq.Error{Code: "54000"}, 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED"},
		{&pq.Error{Code: "23514"}, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{&pq.Error{Code: "42501"}, 503, "ERROR_CODE_V1_UNAVAILABLE"},
		{ErrNotFound, 404, "ERROR_CODE_V1_NOT_FOUND"},
		{ErrConflict, 409, "ERROR_CODE_V1_ALREADY_EXISTS"},
		{errors.New("connection refused"), 503, "ERROR_CODE_V1_UNAVAILABLE"},
	} {
		if status, code := registryStatus(registryErr(tc.err)); status != tc.status || code != tc.code {
			t.Fatalf("%v: %d %s, want %d %s", tc.err, status, code, tc.status, tc.code)
		}
	}
	if !errors.Is(registryErr(&pq.Error{Code: "54000"}), ErrConnectorLimit) {
		t.Fatal("54000 is not ErrConnectorLimit")
	}
	for _, tc := range []struct {
		err     error
		status  int
		code    string
		message string
	}{
		{ErrConnectorLimit, 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "connector limit reached"},
		{ErrInvalid, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request"},
	} {
		rec := httptest.NewRecorder()
		writeRegistryError(rec, httptest.NewRequest(http.MethodPost, registryBase, nil).WithContext(actorCtx(t, unitTenant, "admin", "k-cap")), tc.err)
		wantError(t, rec, tc.status, tc.code, tc.message)
	}
}

// TestRegistryRoutesAuthorizeFirst: with the pack off every registry route is the indistinguishable 404 and the
// service refuses before anything; without an identity 401; a write needs entitlement.manage and a read agent.manage
// (403 otherwise); a write needs a safe idempotency key; bodies are strict (no unknown field, so kind, settings and
// credential cannot be patched; no trailing data; at least one patch field; none on a read or a delete, the list
// included) and queries closed (limit 1 to 100 in canonical form, cursor an id). What passes reaches the missing
// database: 503.
func TestRegistryRoutesAuthorizeFirst(t *testing.T) {
	pack := false
	svc := NewService(nil, newFakeRegistry(), WithPack(func(context.Context) bool { return pack }), WithRegistryEgress(saasEgress(t)))
	h := NewHandler(svc)
	one := registryBase + "/" + saasAdapterID
	call := func(method, path, role, key, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(actorCtx(t, unitTenant, role, key)))
		return rec
	}
	valid := registryBody("Sales copilots", registryAuthName, true)
	routes := []struct{ method, path, body string }{{http.MethodPost, registryBase, valid}, {http.MethodGet, registryBase, ""},
		{http.MethodGet, one, ""}, {http.MethodPatch, one, `{"enabled":true}`}, {http.MethodDelete, one, ""}}
	for _, r := range routes {
		wantError(t, call(r.method, r.path, "admin", "k-off", r.body), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	}
	if _, err := svc.CreateConnector(actorCtx(t, unitTenant, "admin", "k-off"), registryInput(saasEndpoint(), "n", registryAuthName)); err != ErrNotFound {
		t.Fatalf("create with the pack off: %v, want ErrNotFound", err)
	}
	if _, err := svc.ListConnectors(actorCtx(t, unitTenant, "admin", ""), 10, ""); err != ErrNotFound {
		t.Fatalf("list with the pack off: %v, want ErrNotFound", err)
	}
	pack = true

	for _, r := range routes {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(r.method, r.path, strings.NewReader(r.body)).WithContext(mustTenant(t, unitTenant)))
		wantError(t, rec, 401, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated")
	}
	for _, role := range []string{"operator", "agent-owner", "auditor", "change-approver"} {
		for _, r := range []int{0, 3, 4} {
			wantError(t, call(routes[r].method, routes[r].path, role, "k-role", routes[r].body), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
		}
	}
	for _, role := range []string{"auditor", "change-approver", "reviewer"} {
		for _, r := range []int{1, 2} {
			wantError(t, call(routes[r].method, routes[r].path, role, "", ""), 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
		}
	}
	for _, role := range []string{"operator", "agent-owner"} {
		wantError(t, call(http.MethodGet, registryBase, role, "", ""), 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	}
	for _, r := range routes {
		wantError(t, call(r.method, r.path, "admin", "k-ok", r.body), 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	}

	invalid := func(method, path, key, body string) {
		t.Helper()
		wantError(t, call(method, path, "admin", key, body), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	}
	invalid(http.MethodPost, registryBase, "", valid)
	invalid(http.MethodPost, registryBase, "my-secret-token", valid)
	invalid(http.MethodPost, registryBase, "k1", strings.Replace(valid, `"kind"`, `"extra":1,"kind"`, 1))
	invalid(http.MethodPost, registryBase, "k1", strings.Replace(valid, `"auth_ref"`, `"auth_value":"placeholder-inventory-bearer","auth_ref"`, 1))
	invalid(http.MethodPost, registryBase, "k1", valid+`{}`)
	invalid(http.MethodPost, registryBase, "k1", strings.Replace(valid, "http_inventory", "cloud_agent", 1))
	invalid(http.MethodPost, registryBase, "k1", strings.Replace(valid, saasHost, "other.example.com", 1))
	invalid(http.MethodPost, registryBase+"?dry_run=true", "k1", valid)
	invalid(http.MethodPatch, one, "k2", `{"enabled":true,"config":{"endpoint":"`+saasEndpoint()+`"}}`)
	invalid(http.MethodPatch, one, "k2", `{"enabled":true,"auth_ref":"other-feed"}`)
	invalid(http.MethodPatch, one, "k2", `{"kind":"http_inventory","name":"n"}`)
	invalid(http.MethodPatch, one, "k2", `{}`)
	invalid(http.MethodPatch, one, "k2", `{"name":""}`)
	invalid(http.MethodPatch, one, "k2", "")
	invalid(http.MethodDelete, one, "k3", `{}`)
	invalid(http.MethodGet, one+"?x=1", "", "")
	invalid(http.MethodGet, registryBase, "", `{}`)
	invalid(http.MethodGet, registryBase+"?limit=10", "", `{"limit":10}`)
	for _, q := range []string{"limit=0", "limit=101", "limit=01", "limit=1&limit=2", "cursor=not-a-uuid", "page=2", "limit=x"} {
		invalid(http.MethodGet, registryBase+"?"+q, "", "")
	}
	wantError(t, call(http.MethodGet, registryBase+"?limit=100&cursor="+saasAdapterID, "admin", "", ""), 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	wantError(t, call(http.MethodGet, registryBase+"/not-a-uuid", "admin", "", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, call(http.MethodPatch, registryBase+"/not-a-uuid", "admin", "k4", `{"enabled":false}`), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, call(http.MethodPut, one, "admin", "k5", valid), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
}
