//go:build integration

package shadow

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

// TestLiveHttpFeedCreatesDiscoveredEstateRow: the observe-only SaaS inventory adapter
// pulls InventoryFeedV1 from an authenticated live HTTPS stub (TLS 1.3, bearer credential
// via SecretProvider, netutil egress allow-list) and the shadow sync creates tenant-scoped
// origin=discovered rows that appear on the estate list (the agent registry filtered to
// origin=discovered, which renders) with 0 coverage, never QUALIFY-eligible,
// audit+outbox in the row's transaction and no credential anywhere; QUALIFY is 412 before
// the qualification writer, a rejected credential writes nothing, pack off is 404, and the
// stub records zero vendor-tool execute calls. Postgres 18.6 via Testcontainers.
func TestLiveHttpFeedCreatesDiscoveredEstateRow(t *testing.T) {
	in := newIntegration(t)
	tenant, other, badTenant := freshTenant(t), freshTenant(t), freshTenant(t)
	var saasOn atomic.Bool
	saasOn.Store(true)
	svc := NewService(in.fx.app, in.agents,
		WithPack(func(context.Context) bool { return true }),
		WithQualificationWriter(in.writer),
		WithConnectors(GateSaaSInventory(func(context.Context) bool { return saasOn.Load() },
			func(_ context.Context, tenant string) ([]Connector, error) {
				in.mu.Lock()
				defer in.mu.Unlock()
				return in.connectors[tenant], nil
			})))
	h := NewHandler(svc)
	api := NewSaaSInventoryHandler(svc, func(context.Context) bool { return saasOn.Load() })
	call := func(handler http.Handler, method, path, tenant, key string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, path, nil).WithContext(actorCtx(t, tenant, "admin", key)))
		return rec
	}

	pki := mustPKI(t, saasHost)
	stub := saasStub(t, pki, saasFeed)
	adapter := newSaaS(t, stubAddr(stub), pki, saasToken)
	in.use(tenant, adapter)
	report := map[string]any{
		"adapter":            "SaaSInventoryAdapter, pack " + string(SaaSInventoryPack),
		"server_certificate": "generated at test time (ECDSA P-256, in memory, never written to disk)",
		"authentication":     "bearer credential resolved through SecretProvider auth_ref " + saasAuthRef,
		"egress_guard":       "netutil.AllowList Permit(endpoint) at construction and per pull; DialControl on every dial (test dialer maps the allow-listed host to the loopback stub)",
	}

	// Live HTTPS proof before syncing through the service.
	feed, err := adapter.Pull(context.Background())
	if err != nil || feed.Transport != TransportHTTPS || feed.TLSVersion != "TLS1.3" || feed.PeerSHA256 != pki.FingerprintSHA256 {
		t.Fatalf("live pull %+v %v", feed, err)
	}
	report["endpoint_scheme"] = strings.SplitN(saasEndpoint(), ":", 2)[0]
	report["tls_version"] = feed.TLSVersion
	report["peer_certificate_sha256"] = feed.PeerSHA256

	adapters := decodeInto[map[string][]SaaSInventoryAdapterV1](t, call(api, http.MethodGet, "/v1/shadow/saas-inventory/adapters", tenant, ""), 200)["items"]
	if len(adapters) != 1 || !adapters[0].ObserveOnly || adapters[0].AuthRef != saasAuthRef {
		t.Fatalf("adapters %+v", adapters)
	}
	report["adapter_list_observe_only"] = adapters[0].ObserveOnly

	res := decodeInto[SyncResult](t, call(h, http.MethodPost, "/v1/shadow/connectors/"+saasAdapterID+"/sync", tenant, "saas-live-1"), 200)
	if res.Transport != TransportHTTPS || res.Kind != KindHTTPInventory || res.Created != 2 || res.Quarantined != 3 || res.SourceFeed != "saas-agents" {
		t.Fatalf("live sync %+v", res)
	}
	report["sync"] = map[string]any{"transport": res.Transport, "kind": res.Kind, "observed": res.Observed, "created": res.Created,
		"quarantined": res.Quarantined, "quarantine_reasons": res.QuarantineReasons}
	again := decodeInto[SyncResult](t, call(h, http.MethodPost, "/v1/shadow/connectors/"+saasAdapterID+"/sync", tenant, "saas-live-2"), 200)
	if again.Created != 0 || again.Existing != 2 {
		t.Fatalf("re-sync %+v", again)
	}
	report["resync"] = map[string]any{"created": again.Created, "existing": again.Existing}

	// Stored rows: tenant-scoped, discovered, 0 coverage, never eligible, atomic audit+outbox.
	rows := []map[string]any{}
	for _, want := range saasExpectIDs {
		var item ShadowItem
		err := inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
			var err error
			item, err = scanItem(tx.QueryRow("SELECT "+itemColumns+" FROM shadow_items WHERE connector_id = $1 AND external_id = $2", saasAdapterID, want))
			return err
		})
		if err != nil {
			t.Fatalf("estate row %s missing: %v", want, err)
		}
		if item.Origin != "discovered" || item.AttachmentMode != "discovered" || item.CoveragePercent != 0 || item.QualifyEligible ||
			string(item.TenantID) != tenant || item.Kind != KindHTTPInventory {
			t.Fatalf("stored item %+v", item)
		}
		_, itemKey := observationKeys(saasAdapterID, want)
		assertAtomic(t, in.fx.app, tenant, "shadow_items", item.ID, "agp.shadow.item.discover", itemKey)
		rows = append(rows, map[string]any{"origin": item.Origin, "attachment_mode": item.AttachmentMode, "coverage_percent": item.CoveragePercent,
			"qualify_eligible": item.QualifyEligible, "kind": item.Kind, "tenant_scoped": string(item.TenantID) == tenant, "audit_outbox_atomic": true})
	}
	report["rows"] = rows
	report["rows_total"] = in.count(tenant, "SELECT count(*) FROM shadow_items")
	if report["rows_total"] != 2 {
		t.Fatalf("rows_total = %v", report["rows_total"])
	}

	// The estate list: the registry's origin=discovered listing (what renders).
	estate, err := in.agents.List(in.agentCtx(tenant, ""), agent.ListFilter{Origin: "discovered"})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range estate {
		if a.Origin != "discovered" || a.AttachmentMode != "discovered" || a.QualifyEligible || a.ControlMode != "observe" || string(a.TenantID) != tenant {
			t.Fatalf("estate row %+v", a)
		}
		names = append(names, a.Name)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "Sales Copilot,Service Agent" {
		t.Fatalf("estate list names %v", names)
	}
	report["estate_list"] = map[string]any{"filter": "origin=discovered", "rows": len(estate), "names": names}
	otherEstate, err := in.agents.List(in.agentCtx(other, ""), agent.ListFilter{Origin: "discovered"})
	if err != nil {
		t.Fatal(err)
	}
	report["other_tenant_rows"] = len(otherEstate) + in.count(other, "SELECT count(*) FROM shadow_items")
	if report["other_tenant_rows"] != 0 {
		t.Fatal("estate rows leaked to another tenant")
	}
	items := decodeInto[map[string][]ShadowItem](t, call(h, http.MethodGet, "/v1/shadow/items", tenant, ""), 200)["items"]
	foreign := call(h, http.MethodGet, "/v1/shadow/items/"+items[0].ID, other, "")
	missing := call(h, http.MethodGet, "/v1/shadow/items/"+mustID(t), other, "")
	wantError(t, foreign, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	if foreign.Body.String() != missing.Body.String() {
		t.Fatalf("foreign 404 differs from missing: %s vs %s", foreign.Body, missing.Body)
	}
	report["cross_tenant_get_status"] = foreign.Code

	// QUALIFY is refused before the qualification writer; the registry refuses the flip too.
	for _, item := range items {
		q := call(h, http.MethodPost, "/v1/shadow/items/"+item.ID+"/qualify", tenant, "saas-live-qualify-"+item.ExternalID)
		wantError(t, q, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "discovered agents cannot qualify")
	}
	a, err := in.agents.Get(in.agentCtx(tenant, ""), items[0].AgentID)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	_, err = in.agents.Update(in.agentCtx(tenant, "saas-live-flip"), a.ID, a.Version, agent.AgentUpdate{Name: a.Name, AttachmentMode: a.AttachmentMode,
		ControlMode: a.ControlMode, ObservationTraces: a.ObservationTraces, SponsorPrincipalID: a.SponsorPrincipalID, QualifyEligible: &yes})
	if !errors.Is(err, agent.ErrDiscoveredCannotQualify) {
		t.Fatalf("registry qualify flip err = %v", err)
	}
	registryStatus, _ := agent.StatusOf(err)
	assertStillDiscovered(t, in, tenant, a.ID, "saas qualify flip")
	report["qualify_attempt"] = map[string]any{"http_status": 412, "code": "ERROR_CODE_V1_FAILED_PRECONDITION", "attempts": len(items),
		"qualification_writes": int(in.writer.n.Load()), "registry_qualify_eligible_update_status": registryStatus}

	// No credential in any row, audit record or event; the endpoint is not in audit/events.
	leaks := in.count(tenant, "SELECT count(*) FROM audit_events WHERE payload_redacted::text LIKE '%' || $1 || '%' OR payload_redacted::text LIKE '%' || $2 || '%'", saasToken, saasHost) +
		in.count(tenant, "SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%' || $1 || '%' OR payload::text LIKE '%' || $2 || '%'", saasToken, saasHost) +
		in.count(tenant, "SELECT count(*) FROM shadow_items WHERE row_to_json(shadow_items)::text LIKE '%' || $1 || '%'", saasToken) +
		in.count(tenant, "SELECT count(*) FROM agents WHERE row_to_json(agents)::text LIKE '%' || $1 || '%'", saasToken)
	report["credential_or_endpoint_occurrences_in_rows_audit_outbox"] = leaks
	if leaks != 0 {
		t.Fatalf("credential or endpoint stored %d times", leaks)
	}
	report["quarantine_rows"] = in.count(tenant, "SELECT count(*) FROM shadow_quarantine")
	if report["quarantine_rows"] != 3 {
		t.Fatalf("quarantine rows %v", report["quarantine_rows"])
	}

	// A rejected credential and a non-allow-listed endpoint fail closed and write nothing.
	in.use(badTenant, newSaaS(t, stubAddr(stub), pki, "wrong-token-0123456789abcdef"))
	bad := call(h, http.MethodPost, "/v1/shadow/connectors/"+saasAdapterID+"/sync", badTenant, "saas-live-wrongkey")
	wantError(t, bad, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "connector authentication required")
	report["bad_token_sync_status"] = bad.Code
	allow, err := netutil.New(netutil.Config{AllowedHosts: []string{"other.example.com:443"}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewSaaSInventoryAdapter(saasSpec(saasEndpoint()), SaaSConfig{Secrets: tokenProvider(saasAuthRef, saasToken), Egress: allow})
	report["non_allowlisted_endpoint_refused"] = errors.Is(err, ErrEgressNotAllowed)
	if !errors.Is(err, ErrEgressNotAllowed) {
		t.Fatalf("non-allow-listed endpoint err = %v", err)
	}
	if n := in.count(badTenant, "SELECT count(*) FROM shadow_items") + in.count(badTenant, "SELECT count(*) FROM agents"); n != 0 {
		t.Fatalf("failed authentication wrote %d rows", n)
	}

	// Pack off: the SaaS adapter is not resolved and its routes are 404.
	saasOn.Store(false)
	off := call(h, http.MethodPost, "/v1/shadow/connectors/"+saasAdapterID+"/sync", tenant, "saas-live-off")
	wantError(t, off, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	offList := call(api, http.MethodGet, "/v1/shadow/saas-inventory/adapters", tenant, "")
	wantError(t, offList, 404, "ERROR_CODE_V1_NOT_FOUND", "not found")
	report["pack_off_sync_status"] = off.Code
	report["pack_off_list_status"] = offList.Code
	saasOn.Store(true)

	stats := stub.Stats()
	runs := in.count(tenant, "SELECT count(*) FROM agent_runs")
	report["stub"] = stats
	report["execute_calls"] = stats.ExecuteCalls
	report["agent_runs"] = runs
	if stats.ExecuteCalls != 0 || stats.NonGET != 0 || runs != 0 || in.writer.n.Load() != 0 {
		t.Fatalf("execute surface reached: stub=%+v runs=%d writes=%d", stats, runs, in.writer.n.Load())
	}
	// 1 direct pull + 2 syncs authenticated; 1 rejected credential.
	if stats.InventoryGets != 3 || stats.Unauthorized != 1 || stats.Requests != 4 {
		t.Fatalf("stub stats %+v", stats)
	}
	if path := os.Getenv("SAAS_INVENTORY_REPORT"); path != "" {
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
