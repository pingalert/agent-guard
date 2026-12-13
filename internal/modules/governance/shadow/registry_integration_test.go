//go:build integration

package shadow

// the connector registry against Postgres 18.6 as tenancy_app (governance 0050): record, replay, page, read,
// rename, enable and delete, each change with its audit row and CloudEvent in the row's transaction and nothing
// visible to another tenant; and the on-demand sync route resolving a tenant's enabled connector from the registry
// through the SaaS inventory adapter (a live HTTPS stub), while a disabled, deleted or foreign one is not resolved.

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

// registryHandler is the shadow API over the real store with the registry's allow-list and, when rt is given, the
// registry resolver behind the SaaS inventory pack.
func registryHandler(in *integration, rt *RegistryRuntime, saasOn *atomic.Bool) http.Handler {
	opts := []Option{WithPack(func(context.Context) bool { return true }), WithQualificationWriter(in.writer), WithRegistryEgress(saasEgress(in.t))}
	if rt != nil {
		opts = append(opts, WithConnectors(GateSaaSInventory(func(context.Context) bool { return saasOn.Load() }, RegistryResolver(*rt))))
	}
	return NewHandler(NewService(in.fx.app, in.agents, opts...))
}

func registryCall(t *testing.T, h http.Handler, method, path, tenant, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(actorCtx(t, tenant, "admin", key)))
	return rec
}

// TestConnectorRegistryIntegration: a connector is recorded (201, disabled, the full credential reference) with its
// audit row and CloudEvent in its transaction and no endpoint or credential name in the audit payload; a replay of
// the key answers it again and the key with another body is 409; live connectors page by id; it reads back; another
// tenant sees, changes and deletes nothing; a rename and enable is one change; kind, settings and credential do not
// change; a deletion keeps the row (disabled, deleted_at set), drops it from the list, replays as 204, and leaves
// nothing to change; a patch or delete key replayed against another connector is 409; no audit or event payload of
// the registry carries a connector name, the endpoint host or the credential name; a tenant at 50 live connectors is
// refused the 51st with 429 RESOURCE_EXHAUSTED.
func TestConnectorRegistryIntegration(t *testing.T) {
	in := newIntegration(t)
	tenant, other := freshTenant(t), freshTenant(t)
	h := registryHandler(in, nil, nil)
	created := decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPost, registryBase, tenant, "reg-create-1",
		registryBody("Sales copilots", registryAuthName, false)), 201)
	ref, _ := AuthRef(tenant, registryAuthName)
	if created.Kind != KindHTTPInventory || created.Name != "Sales copilots" || created.Enabled || created.Config.Endpoint != saasEndpoint() ||
		created.AuthRef != ref || created.CreatedBy != unitActor || created.UpdatedBy != unitActor || !created.UpdatedAt.Equal(created.CreatedAt) ||
		created.DeletedAt != nil {
		t.Fatalf("created %+v", created)
	}
	assertAtomic(t, in.fx.app, tenant, "shadow_connectors", created.ID, actionConnectorCreate, "reg-create-1")
	if n := in.count(tenant, `SELECT count(*) FROM audit_events WHERE action = $1 AND payload_redacted::text LIKE '%auth_ref_sha256%'
		AND payload_redacted::text NOT LIKE '%`+saasHost+`%' AND payload_redacted::text NOT LIKE '%`+registryAuthName+`%'`, actionConnectorCreate); n != 1 {
		t.Fatalf("create audit rows without the endpoint or the credential name = %d, want 1", n)
	}
	again := decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPost, registryBase, tenant, "reg-create-1",
		registryBody("Sales copilots", registryAuthName, false)), 201)
	if again.ID != created.ID || in.count(tenant, "SELECT count(*) FROM shadow_connectors") != 1 {
		t.Fatalf("replay created %s (first %s)", again.ID, created.ID)
	}
	wantError(t, registryCall(t, h, http.MethodPost, registryBase, tenant, "reg-create-1", registryBody("Other", registryAuthName, false)),
		409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")

	ids := []string{created.ID}
	for _, key := range []string{"reg-create-2", "reg-create-3"} {
		ids = append(ids, decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPost, registryBase, tenant, key,
			registryBody("Feed "+key, registryAuthName, true)), 201).ID)
	}
	feed2 := ids[1]
	sort.Strings(ids)
	first := decodeInto[ConnectorPage](t, registryCall(t, h, http.MethodGet, registryBase+"?limit=2", tenant, "", ""), 200)
	if len(first.Items) != 2 || first.Items[0].ID != ids[0] || first.Items[1].ID != ids[1] || first.NextCursor == nil || *first.NextCursor != ids[1] {
		t.Fatalf("first page %+v", first)
	}
	second := decodeInto[ConnectorPage](t, registryCall(t, h, http.MethodGet, registryBase+"?limit=2&cursor="+*first.NextCursor, tenant, "", ""), 200)
	if len(second.Items) != 1 || second.Items[0].ID != ids[2] || second.NextCursor != nil {
		t.Fatalf("second page %+v", second)
	}
	one := registryBase + "/" + created.ID
	if got := decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodGet, one, tenant, "", ""), 200); got.ID != created.ID || got.AuthRef != ref {
		t.Fatalf("read back %+v", got)
	}

	if page := decodeInto[ConnectorPage](t, registryCall(t, h, http.MethodGet, registryBase, other, "", ""), 200); len(page.Items) != 0 {
		t.Fatalf("another tenant lists %+v", page.Items)
	}
	wantError(t, registryCall(t, h, http.MethodGet, one, other, "", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, registryCall(t, h, http.MethodPatch, one, other, "reg-other-1", `{"enabled":true}`), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, registryCall(t, h, http.MethodDelete, one, other, "reg-other-2", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")

	patched := decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPatch, one, tenant, "reg-patch-1", `{"name":"Sales agents","enabled":true}`), 200)
	if patched.Name != "Sales agents" || !patched.Enabled || patched.Config != created.Config || patched.AuthRef != ref || patched.UpdatedAt.Before(created.UpdatedAt) {
		t.Fatalf("patched %+v", patched)
	}
	wantError(t, registryCall(t, h, http.MethodPatch, registryBase+"/"+feed2, tenant, "reg-patch-1", `{"name":"Sales agents","enabled":true}`),
		409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	wantError(t, registryCall(t, h, http.MethodPatch, one, tenant, "reg-patch-2", `{"config":{"endpoint":"`+saasEndpoint()+`/other"}}`),
		400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")

	if rec := registryCall(t, h, http.MethodDelete, one, tenant, "reg-delete-1", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	if rec := registryCall(t, h, http.MethodDelete, one, tenant, "reg-delete-1", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("replayed delete = %d %s", rec.Code, rec.Body.String())
	}
	wantError(t, registryCall(t, h, http.MethodDelete, registryBase+"/"+feed2, tenant, "reg-delete-1", ""), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	gone := decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodGet, one, tenant, "", ""), 200)
	if gone.DeletedAt == nil || gone.Enabled || gone.Name != "Sales agents" {
		t.Fatalf("deleted %+v", gone)
	}
	for _, c := range decodeInto[ConnectorPage](t, registryCall(t, h, http.MethodGet, registryBase, tenant, "", ""), 200).Items {
		if c.ID == created.ID {
			t.Fatal("a deleted connector is listed")
		}
	}
	wantError(t, registryCall(t, h, http.MethodPatch, one, tenant, "reg-patch-3", `{"enabled":true}`), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, registryCall(t, h, http.MethodDelete, one, tenant, "reg-delete-2", ""), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	for action, want := range map[string]int{actionConnectorCreate: 3, actionConnectorUpdate: 1, actionConnectorDelete: 1} {
		if n := in.count(tenant, "SELECT count(*) FROM audit_events WHERE action = $1", action); n != want {
			t.Fatalf("%s audit rows = %d, want %d", action, n, want)
		}
		if n := in.count(other, "SELECT count(*) FROM audit_events WHERE action = $1", action); n != 0 {
			t.Fatalf("another tenant holds %d %s audit rows", n, action)
		}
	}
	for _, q := range []string{"SELECT count(*) FROM audit_events WHERE action LIKE 'agp.shadow.connector.%' AND payload_redacted::text LIKE '%' || $1 || '%'",
		"SELECT count(*) FROM outbox_events WHERE event_type LIKE 'agp.shadow.connector.%' AND payload::text LIKE '%' || $1 || '%'"} {
		for _, leak := range []string{saasHost, registryAuthName, "Sales copilots", "Sales agents", "Feed reg-create"} {
			if n := in.count(tenant, q, leak); n != 0 {
				t.Fatalf("%d registry audit or event payloads carry %q (%s)", n, leak, q)
			}
		}
	}
	full := freshTenant(t)
	for i := range MaxConnectorsPerTenant {
		key := "reg-cap-" + strconv.Itoa(i)
		decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPost, registryBase, full, key, registryBody("Feed "+key, registryAuthName, false)), 201)
	}
	wantError(t, registryCall(t, h, http.MethodPost, registryBase, full, "reg-cap-over", registryBody("One too many", registryAuthName, false)),
		429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", "connector limit reached")
	var forced bool
	if err := in.fx.admin.QueryRow("SELECT relforcerowsecurity FROM pg_class WHERE relname = 'shadow_connectors'").Scan(&forced); err != nil || !forced {
		t.Fatalf("shadow_connectors RLS not forced: %v", err)
	}
}

// TestRegistryResolvesForOnDemandSync: the sync route resolves a tenant's enabled registry connector as the SaaS
// inventory adapter (live HTTPS stub, bearer credential through the SecretProvider under the tenant's reference) and
// records its rows exactly as the adapter's own sync does; EnabledConnectors, read directly in a tenant-bound
// transaction, returns exactly that connector; the connector list shows it as a descriptor; a disabled
// connector, another tenant's id, the SaaS pack off and a deleted connector are 404; nothing reaches another tenant
// and the stub sees GETs only.
func TestRegistryResolvesForOnDemandSync(t *testing.T) {
	in := newIntegration(t)
	tenant, other := freshTenant(t), freshTenant(t)
	pki := mustPKI(t, saasHost)
	stub := saasStub(t, pki, saasFeed)
	ref, _ := AuthRef(tenant, registryAuthName)
	otherRef, _ := AuthRef(other, registryAuthName)
	var saasOn atomic.Bool
	saasOn.Store(true)
	rt := RegistryRuntime{DB: in.fx.app, Egress: saasEgress(t), RootCAs: pki.CertPool, testDial: dialTo(stubAddr(stub), nil),
		Secrets: secrets.NewLocalStub(map[string][]byte{ref: []byte(saasToken), otherRef: []byte(saasToken)})}
	h := registryHandler(in, &rt, &saasOn)
	enabled := decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPost, registryBase, tenant, "res-create-1",
		registryBody("Sales copilots", registryAuthName, true)), 201)
	disabled := decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPost, registryBase, tenant, "res-create-2",
		registryBody("Service agents", registryAuthName, false)), 201)
	decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPost, registryBase, other, "res-create-3",
		registryBody("Other tenant", registryAuthName, true)), 201)
	// EnabledConnectors alone chooses the rows (Build refuses a disabled one as well): read it directly.
	if err := inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		rows, err := EnabledConnectors(context.Background(), tx)
		if err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].ID != enabled.ID {
			t.Fatalf("EnabledConnectors = %+v, want exactly [%s]", rows, enabled.ID)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	listed := decodeInto[map[string][]ShadowConnectorV1](t, registryCall(t, h, http.MethodGet, "/v1/shadow/connectors", tenant, "", ""), 200)["items"]
	if len(listed) != 1 || listed[0] != (ShadowConnectorV1{ID: enabled.ID, Kind: KindHTTPInventory, Endpoint: saasEndpoint(), AuthRef: ref, ObserveOnly: true}) {
		t.Fatalf("connectors %+v", listed)
	}
	sync := func(id, tenant, key string) *httptest.ResponseRecorder {
		return registryCall(t, h, http.MethodPost, "/v1/shadow/connectors/"+id+"/sync", tenant, key, "")
	}
	res := decodeInto[SyncResult](t, sync(enabled.ID, tenant, "res-sync-1"), 200)
	if res.ConnectorID != enabled.ID || res.Transport != TransportHTTPS || res.Kind != KindHTTPInventory || res.Created != 2 || res.Quarantined != 3 ||
		res.SourceFeed != "saas-agents" {
		t.Fatalf("sync %+v", res)
	}
	if n := in.count(tenant, "SELECT count(*) FROM shadow_items WHERE connector_id = $1", enabled.ID); n != 2 {
		t.Fatalf("shadow_items of the connector = %d, want 2", n)
	}
	wantError(t, sync(disabled.ID, tenant, "res-sync-2"), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	wantError(t, sync(enabled.ID, other, "res-sync-3"), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	saasOn.Store(false)
	wantError(t, sync(enabled.ID, tenant, "res-sync-4"), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	saasOn.Store(true)

	decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPatch, registryBase+"/"+enabled.ID, tenant, "res-patch-1", `{"enabled":false}`), 200)
	wantError(t, sync(enabled.ID, tenant, "res-sync-5"), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	decodeInto[ConnectorConfig](t, registryCall(t, h, http.MethodPatch, registryBase+"/"+enabled.ID, tenant, "res-patch-2", `{"enabled":true}`), 200)
	if again := decodeInto[SyncResult](t, sync(enabled.ID, tenant, "res-sync-6"), 200); again.Created != 0 || again.Existing != 2 {
		t.Fatalf("re-sync %+v", again)
	}
	if rec := registryCall(t, h, http.MethodDelete, registryBase+"/"+enabled.ID, tenant, "res-delete-1", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete = %d", rec.Code)
	}
	wantError(t, sync(enabled.ID, tenant, "res-sync-7"), 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if n := in.count(other, "SELECT count(*) FROM shadow_items"); n != 0 {
		t.Fatalf("another tenant holds %d shadow items", n)
	}
	if st := stub.Stats(); st.NonGET != 0 || st.ExecuteCalls != 0 || st.InventoryGets != 2 {
		t.Fatalf("stub saw %+v, want two GETs only", st)
	}
}
