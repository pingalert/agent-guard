//go:build integration

package main

// mount: control-api composes the shadow service over the connector registry. Through the real human chain an
// admin records and enables a connector, the connector list and the on-demand sync resolve it from the registry (the
// sync reaches the adapter's credential step and is 412, since the mounted credential directory holds nothing,
// where an unresolved connector is 404), a reviewer may not read the registry, and a disabled connector is 404 again.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

func TestCompositionShadowConnectorRegistry(t *testing.T) {
	authDir := t.TempDir()
	fx := newCompFx(t, false, func(d *deps) {
		egress, err := netutil.New(netutil.Config{AllowedHosts: []string{"saas-inventory.example.com:443"}})
		if err != nil {
			t.Fatal(err)
		}
		d.cfg.shadowEgress, d.cfg.shadowAuthDir = egress, authDir
	})
	body := `{"kind":"http_inventory","name":"Sales copilots","enabled":true,"auth_ref":"inventory-feed",` +
		`"config":{"endpoint":"https://saas-inventory.example.com/v1/inventory/saas_agents"}}`
	created := fx.call(t, "POST", "/v1/shadow/connector-configs", body, sessionA, csrfA, "ah0197-create")
	if created.code != 201 {
		t.Fatalf("create = %d %s", created.code, created.body)
	}
	var connector struct {
		ID      string `json:"id"`
		AuthRef string `json:"auth_ref"`
	}
	if err := json.Unmarshal([]byte(created.body), &connector); err != nil || connector.AuthRef != "tenants/"+tenantA+"/shadow-connectors/inventory-feed" {
		t.Fatalf("created %s (%v)", created.body, err)
	}
	if listed := fx.call(t, "GET", "/v1/shadow/connectors", "", sessionA, "", ""); listed.code != 200 || !strings.Contains(listed.body, connector.ID) {
		t.Fatalf("connectors = %d %s", listed.code, listed.body)
	}
	sync := fx.call(t, "POST", "/v1/shadow/connectors/"+connector.ID+"/sync", "", sessionA, csrfA, "ah0197-sync-1")
	if sync.code != 412 || !strings.Contains(sync.body, "connector authentication required") {
		t.Fatalf("sync of a registry connector = %d %s, want 412 authentication required", sync.code, sync.body)
	}
	if got := fx.call(t, "GET", "/v1/shadow/connector-configs", "", sessReviewer, "", ""); got.code != 403 {
		t.Fatalf("reviewer list = %d %s", got.code, got.body)
	}
	disabled := fx.call(t, "PATCH", "/v1/shadow/connector-configs/"+connector.ID, `{"enabled":false}`, sessionA, csrfA, "ah0197-disable")
	if disabled.code != 200 {
		t.Fatalf("disable = %d %s", disabled.code, disabled.body)
	}
	if sync := fx.call(t, "POST", "/v1/shadow/connectors/"+connector.ID+"/sync", "", sessionA, csrfA, "ah0197-sync-2"); sync.code != 404 {
		t.Fatalf("sync of a disabled connector = %d %s, want 404", sync.code, sync.body)
	}
}
