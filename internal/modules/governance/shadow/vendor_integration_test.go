//go:build integration

package shadow

// vendor registry kinds against Postgres 18.6 as tenancy_app (governance 0053). A vendor kind is built only
// through a KindBuilder (here a fake for aws_agent_registry returning a recorded vendor feed; no ee import), its
// observations become discovered agents and items exactly as every connector's, and each one's sighting is inserted
// at the first pull and advanced at the next; the admit trigger refuses a sighting that does not match its item; the
// agent list shows the connector kind, region and account of each discovered vendor agent and nothing on any other.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
)

const (
	vendorAccount = "111122223333"
	vendorARN1    = "arn:aws:agent-registry:us-east-1:111122223333:registry/regAAAAAAAAA01/record/SupportBot01"
	vendorARN2    = "arn:aws:agent-registry:us-east-1:111122223333:registry/regAAAAAAAAA01/record/SalesAgent01"
)

// recordedVendor is a vendor connector that replays a recorded feed in the internal envelope through
// NormalizeEnvelope, as a vendor package does.
type recordedVendor struct {
	desc ShadowConnectorV1
	raw  []byte
}

func (r *recordedVendor) Descriptor() ShadowConnectorV1 { return r.desc }

func (r *recordedVendor) Pull(context.Context) (Feed, error) {
	return Feed{Raw: append([]byte(nil), r.raw...), Transport: TransportRecorded}, nil
}

func (r *recordedVendor) Normalize(feed Feed) (Normalized, error) {
	return NormalizeEnvelope(r.desc.Kind, feed.Raw, func(raw json.RawMessage) (Observation, string) {
		var item struct{ ARN, Name, Region, Account string }
		if json.Unmarshal(raw, &item) != nil || TextReason(item.ARN) != "" || TextReason(item.Name) != "" {
			return Observation{}, ReasonInvalidField
		}
		return Observation{Kind: r.desc.Kind, ExternalID: item.ARN, Name: item.Name, Region: item.Region, Account: item.Account}, ""
	})
}

var vendorFeed = []byte(`{"feed_version":"1","kind":"aws_agent_registry","source_feed":"aws-agent-registry","items":[
	{"arn":"` + vendorARN1 + `","name":"Support bot","region":"us-east-1","account":"` + vendorAccount + `"},
	{"arn":"` + vendorARN2 + `","name":"Sales agent","region":"us-east-1","account":"` + vendorAccount + `"}]}`)

// fakeAWSKind is the KindBuilder of the test: it builds the recorded vendor connector for the row.
func fakeAWSKind() KindBuilder {
	return KindBuilder{Kind: KindAWSAgentRegistry, Build: func(c ConnectorConfig, _ RegistryRuntime) (Connector, error) {
		return &recordedVendor{desc: ShadowConnectorV1{ID: c.ID, Kind: c.Kind, Endpoint: c.Config.Endpoint, AuthRef: c.AuthRef, ObserveOnly: true},
			raw: vendorFeed}, nil
	}}
}

// vendorService is a shadow Service over the real store whose connectors are built from registry rows with the fake
// vendor kind, at the clock *at.
func vendorService(t *testing.T, in *integration, at *time.Time, rows map[string][]ConnectorConfig) http.Handler {
	t.Helper()
	rt := RegistryRuntime{Egress: vendorEgress(t), Secrets: secrets.NewLocalStub(nil), Kinds: []KindBuilder{fakeAWSKind()}}
	svc := NewService(in.fx.app, in.agents, WithPack(func(context.Context) bool { return true }), WithQualificationWriter(in.writer),
		WithClock(func() time.Time { return *at }),
		WithConnectors(func(_ context.Context, tenant string) ([]Connector, error) {
			var out []Connector
			for _, row := range rows[tenant] {
				if row.Kind == KindHTTPInventory {
					c, err := NewRecordedConnector(ShadowConnectorV1{ID: row.ID, Kind: KindHTTPInventory, Endpoint: saasEndpoint(), AuthRef: row.AuthRef,
						ObserveOnly: true}, []byte(`{"feed_version":"1","kind":"http_inventory","source_feed":"estate-http","items":[{"external_id":"svc-1","name":"billing-agent"}]}`))
					if err != nil {
						return nil, err
					}
					out = append(out, c)
					continue
				}
				c, err := row.Build(tenant, rt)
				if err != nil {
					return nil, err
				}
				out = append(out, c)
			}
			return out, nil
		}))
	return NewHandler(svc)
}

func vendorRow(t *testing.T, tenant string) ConnectorConfig {
	t.Helper()
	ref, _ := AuthRef(tenant, "aws-registry")
	return ConnectorConfig{ID: mustID(t), Kind: KindAWSAgentRegistry, Name: "AWS agents", Enabled: true, Config: awsSettings(), AuthRef: ref}
}

func syncVia(t *testing.T, h http.Handler, tenant, connector, key string) SyncResult {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/shadow/connectors/"+connector+"/sync", nil).WithContext(actorCtx(t, tenant, "admin", key)))
	return decodeInto[SyncResult](t, rec, 200)
}

// TestVendorSightingsIntegration: two syncs with the clock advanced give one agent, one item and one sighting per
// vendor resource, first seen at the first pull and last seen at the second; another tenant sees no sighting; a
// sighting for an http_inventory item, or naming one item with another item's connector and resource id, is refused
// 23514.
func TestVendorSightingsIntegration(t *testing.T) {
	in := newIntegration(t)
	tenant, other := freshTenant(t), freshTenant(t)
	row := vendorRow(t, tenant)
	httpRow := ConnectorConfig{ID: mustID(t), Kind: KindHTTPInventory, AuthRef: row.AuthRef}
	at := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	t1, t2 := at, at.Add(time.Hour)
	h := vendorService(t, in, &at, map[string][]ConnectorConfig{tenant: {row, httpRow}})

	first := syncVia(t, h, tenant, row.ID, "vendor-sync-1")
	if first.Kind != KindAWSAgentRegistry || first.Created != 2 || first.Transport != TransportRecorded {
		t.Fatalf("first sync %+v", first)
	}
	at = t2
	second := syncVia(t, h, tenant, row.ID, "vendor-sync-2")
	if second.Created != 0 || second.Existing != 2 {
		t.Fatalf("second sync %+v", second)
	}
	if n := in.count(tenant, "SELECT count(*) FROM shadow_items WHERE kind = 'aws_agent_registry'"); n != 2 {
		t.Fatalf("items %d, want 2", n)
	}
	if n := in.count(tenant, "SELECT count(*) FROM agents WHERE origin = 'discovered' AND NOT qualify_eligible"); n != 2 {
		t.Fatalf("discovered agents %d, want 2", n)
	}
	if n := in.count(tenant, "SELECT count(*) FROM shadow_vendor_sightings"); n != 2 {
		t.Fatalf("sightings %d, want 2", n)
	}
	if n := in.count(tenant, `SELECT count(*) FROM shadow_vendor_sightings v JOIN shadow_items s ON s.id = v.item_id
		WHERE v.vendor = 'aws' AND v.region = 'us-east-1' AND v.account = $1 AND v.connector_id = $2 AND v.vendor_resource_id = s.external_id
		AND v.first_seen_at = $3 AND v.last_seen_at = $4`, vendorAccount, row.ID, t1, t2); n != 2 {
		t.Fatalf("sightings first seen at t1 and last seen at t2: %d, want 2", n)
	}
	// A sighting writes no audit row and no event: discovery is audited once per item.
	if n := in.count(tenant, "SELECT count(*) FROM audit_events WHERE action = 'agp.shadow.item.discover'"); n != 2 {
		t.Fatalf("discover audit rows %d, want 2", n)
	}
	if n := in.count(other, "SELECT count(*) FROM shadow_vendor_sightings"); n != 0 {
		t.Fatalf("another tenant reads %d sightings", n)
	}

	// The admit trigger, as tenancy_app bound to the tenant.
	syncVia(t, h, tenant, httpRow.ID, "vendor-sync-http")
	var httpItem, item1, item2 string
	if err := inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		if err := tx.QueryRow(`SELECT id::text FROM shadow_items WHERE kind = 'http_inventory' ORDER BY id LIMIT 1`).Scan(&httpItem); err != nil {
			return err
		}
		if err := tx.QueryRow(`SELECT id::text FROM shadow_items WHERE external_id = $1`, vendorARN1).Scan(&item1); err != nil {
			return err
		}
		return tx.QueryRow(`SELECT id::text FROM shadow_items WHERE external_id = $1`, vendorARN2).Scan(&item2)
	}); err != nil {
		t.Fatal(err)
	}
	insert := func(item, connector, resource string) error {
		return inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO shadow_vendor_sightings (tenant_id, item_id, connector_id, vendor, vendor_resource_id, region, account,
				first_seen_at, last_seen_at) VALUES ($1, $2, $3, 'aws', $4, 'us-east-1', $5, $6, $6)`, tenant, item, connector, resource, vendorAccount, t1)
			return err
		})
	}
	assertPQ(t, insert(httpItem, httpRow.ID, "svc-ignored"), "23514")
	var httpExternal string
	_ = inTenantTx(t, in.fx.app, tenant, func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT external_id FROM shadow_items WHERE id = $1`, httpItem).Scan(&httpExternal)
	})
	assertPQ(t, insert(httpItem, httpRow.ID, httpExternal), "23514")
	assertPQ(t, insert(item1, row.ID, vendorARN2), "23514")
	assertPQ(t, insert(item2, httpRow.ID, vendorARN2), "23514")
}

// TestDiscoveredVendorAgentsListed: GET /v1/agents?origin=discovered shows each discovered vendor agent with
// connector_kind aws_agent_registry, region us-east-1 and account 111122223333; a hosted agent of the same tenant has
// none of the three keys; another tenant's list carries none of them.
func TestDiscoveredVendorAgentsListed(t *testing.T) {
	in := newIntegration(t)
	tenant, other := freshTenant(t), freshTenant(t)
	row := vendorRow(t, tenant)
	at := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	h := vendorService(t, in, &at, map[string][]ConnectorConfig{tenant: {row}})
	syncVia(t, h, tenant, row.ID, "vendor-list-1")
	for _, tn := range []string{tenant, other} {
		if _, err := in.agents.Create(in.agentCtx(tn, "vendor-hosted-"+tn), agent.AgentInput{Name: "hosted-agent", Origin: "hosted", AttachmentMode: "hosted",
			ControlMode: "enforce", ObservationTraces: "required", SponsorPrincipalID: unitActor}); err != nil {
			t.Fatal(err)
		}
	}
	agents := agent.NewHandler(in.agents)
	list := func(tn, query string) []map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		agents.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/agents"+query, nil).WithContext(in.agentCtx(tn, "")))
		return decodeInto[map[string][]map[string]any](t, rec, 200)["items"]
	}
	discovered := list(tenant, "?origin=discovered")
	if len(discovered) != 2 {
		t.Fatalf("discovered agents %d, want 2", len(discovered))
	}
	for _, a := range discovered {
		if a["connector_kind"] != KindAWSAgentRegistry || a["region"] != "us-east-1" || a["account"] != vendorAccount {
			t.Fatalf("discovered agent %v, want connector_kind, region and account", a)
		}
	}
	all := list(tenant, "")
	if len(all) != 3 {
		t.Fatalf("all agents %d, want 3", len(all))
	}
	for _, a := range append(all, list(other, "")...) {
		if a["origin"] == "discovered" {
			continue
		}
		for _, key := range []string{"connector_kind", "region", "account"} {
			if _, ok := a[key]; ok {
				t.Fatalf("agent %v carries %s", a, key)
			}
		}
	}
	if len(list(other, "?origin=discovered")) != 0 {
		t.Fatal("another tenant lists the discovered agents")
	}
}
