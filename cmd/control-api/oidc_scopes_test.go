package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// TestOIDCExtraScopesConfig: CONTROL_API_OIDC_EXTRA_SCOPES unset or empty requests no extra
// scope; a valid list is kept in order; a value without CONTROL_API_OIDC_ISSUER, or one the
// adapter's rule refuses, stops start with an error naming the variable and not the value.
func TestOIDCExtraScopesConfig(t *testing.T) {
	const issuer = "https://idp.example.invalid/local"
	for _, env := range []map[string]string{nil, {"CONTROL_API_OIDC_EXTRA_SCOPES": ""}, {"CONTROL_API_OIDC_ISSUER": issuer}} {
		c, err := loadConfig(envMap(env))
		if err != nil || c.oidcExtraScopes != nil {
			t.Fatalf("%v: extra scopes %q err %v", env, c.oidcExtraScopes, err)
		}
	}
	c, err := loadConfig(envMap(map[string]string{"CONTROL_API_OIDC_ISSUER": issuer, "CONTROL_API_OIDC_EXTRA_SCOPES": "groups,api://agent-guard/x"}))
	if err != nil || !reflect.DeepEqual(c.oidcExtraScopes, []string{"groups", "api://agent-guard/x"}) {
		t.Fatalf("valid list: %q err %v", c.oidcExtraScopes, err)
	}
	for name, env := range map[string]map[string]string{
		"without issuer": {"CONTROL_API_OIDC_EXTRA_SCOPES": "groups"},
		"whitespace":     {"CONTROL_API_OIDC_ISSUER": issuer, "CONTROL_API_OIDC_EXTRA_SCOPES": "groups api://agent-guard/x"},
		"empty item":     {"CONTROL_API_OIDC_ISSUER": issuer, "CONTROL_API_OIDC_EXTRA_SCOPES": "groups,"},
		"a default":      {"CONTROL_API_OIDC_ISSUER": issuer, "CONTROL_API_OIDC_EXTRA_SCOPES": "groups,OpenID"},
		"repeated":       {"CONTROL_API_OIDC_ISSUER": issuer, "CONTROL_API_OIDC_EXTRA_SCOPES": "groups,groups"},
		"nine":           {"CONTROL_API_OIDC_ISSUER": issuer, "CONTROL_API_OIDC_EXTRA_SCOPES": "a,b,c,d,e,f,g,h,i"},
	} {
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), "CONTROL_API_OIDC_EXTRA_SCOPES") {
			t.Errorf("%s: %v, want a refusal naming CONTROL_API_OIDC_EXTRA_SCOPES", name, err)
			continue
		}
		if value := env["CONTROL_API_OIDC_EXTRA_SCOPES"]; strings.Contains(err.Error(), value) {
			t.Errorf("%s: the refusal echoes the value: %v", name, err)
		}
		// The text the operator sees: newBoot's error, which main prints through log.Fatal.
		b, err := newBoot(context.Background(), envMap(env))
		if err == nil {
			b.close()
			t.Errorf("%s: boot accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), "CONTROL_API_OIDC_EXTRA_SCOPES") || strings.Contains(err.Error(), env["CONTROL_API_OIDC_EXTRA_SCOPES"]) {
			t.Errorf("%s: boot refusal %q must name the variable and not hold the value", name, err)
		}
	}
}

// TestBootWiresOIDCScopes: the composed sign-in redirect asks the IdP for openid profile email,
// then CONTROL_API_OIDC_EXTRA_SCOPES in order.
func TestBootWiresOIDCScopes(t *testing.T) {
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": idp.URL + "/local", "authorization_endpoint": idp.URL + "/local/authorize",
			"token_endpoint": idp.URL + "/local/token", "jwks_uri": idp.URL + "/local/jwks",
		})
	}))
	defer idp.Close()
	secret := writeFile(t, t.TempDir(), "client-secret", "placeholder-client-secret")
	for extra, want := range map[string]string{"": "openid profile email", "groups": "openid profile email groups"} {
		b, err := newBoot(context.Background(), envMap(map[string]string{
			"CONTROL_API_OIDC_ISSUER": idp.URL + "/local", "CONTROL_API_OIDC_CLIENT_ID": "placeholder-client",
			"CONTROL_API_OIDC_CLIENT_SECRET_FILE": secret, "CONTROL_API_OIDC_EXTRA_SCOPES": extra,
		}))
		if err != nil {
			t.Fatalf("extra %q: boot: %v", extra, err)
		}
		if b.deps.login.OIDC == nil {
			b.close()
			t.Fatalf("extra %q: OIDC not composed", extra)
		}
		got, err := b.deps.login.OIDC.Begin("placeholder-state", "placeholder-nonce", "https://console.example.invalid/auth/callback")
		b.close()
		if err != nil {
			t.Fatalf("extra %q: Begin: %v", extra, err)
		}
		loc, err := url.Parse(got.Location)
		if err != nil {
			t.Fatal(err)
		}
		if scopes := loc.Query()["scope"]; !reflect.DeepEqual(scopes, []string{want}) {
			t.Fatalf("extra %q: scope = %q, want %q", extra, scopes, want)
		}
	}
}
