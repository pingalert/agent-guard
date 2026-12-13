package identity_test

import (
	"encoding/json"
	"os"
	"testing"
)

// the OIDC mock must not carry a token callback. A callback overwrote every token's tenant_id (it once
// pinned Acme), so a Northwind login signed into Acme. The tenant now comes from the login page's claims.
func TestOIDCMockConfigHasNoTokenCallback(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/local/oidc-mock/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatalf("oidc mock config is not JSON: %v", err)
	}
	if _, ok := config["tokenCallbacks"]; ok {
		t.Fatal("oidc mock config has tokenCallbacks: a callback overrides the tenant_id the login carries")
	}
	if config["interactiveLogin"] != true || config["loginPagePath"] != "/etc/oidc/login.html" {
		t.Fatalf("oidc mock config must keep the interactive login page, got %v", config)
	}
}
