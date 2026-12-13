package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// runKeyringFile writes a keyring of one generated active key (no key is committed).
func runKeyringFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, pub, err := runtoken.EncodePublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": id, "public_key": pub, "status": runtoken.KeyActive}}})
	path := filepath.Join(t.TempDir(), "keyring.json")
	if err = os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestRunTokenConfig (F28, F37): the keyring and the require switch are validated at boot, each refusal
// naming its variable and never the file's content; a keyring file of exactly 64 KiB loads.
func TestRunTokenConfig(t *testing.T) {
	ring := runKeyringFile(t)
	dir := t.TempDir()
	valid, err := os.ReadFile(ring)
	if err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.json") // a valid keyring, padded past the bound with white space
	if err = os.WriteFile(big, append(valid, []byte(strings.Repeat(" ", maxRunKeyring))...), 0o600); err != nil {
		t.Fatal(err)
	}
	exact := filepath.Join(dir, "exact.json") // a valid keyring, padded to exactly the bound
	if err = os.WriteFile(exact, append(valid, []byte(strings.Repeat(" ", maxRunKeyring-len(valid)))...), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"keys":[{"key_id":"secret-content"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	on := identityConfig{Enabled: true}
	env := func(kv ...string) func(string) string {
		m := map[string]string{"AGP_TOOLS_ENABLED": "true"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	for name, tc := range map[string]struct {
		getenv   func(string) string
		identity identityConfig
		names    string
	}{
		"require not a boolean":    {env(envRunRequire, "yes"), on, envRunRequire},
		"require without keyring":  {env(envRunRequire, "true"), on, envRunKeyring},
		"keyring without identity": {env(envRunKeyring, ring), identityConfig{}, envRunKeyring},
		"keyring without tools":    {func(k string) string { return map[string]string{envRunKeyring: ring}[k] }, on, envRunKeyring},
		"missing file":             {env(envRunKeyring, filepath.Join(dir, "none.json")), on, envRunKeyring},
		"a directory":              {env(envRunKeyring, dir), on, envRunKeyring},
		"over 64 KiB":              {env(envRunKeyring, big), on, envRunKeyring},
		"not a keyring":            {env(envRunKeyring, bad), on, envRunKeyring},
	} {
		_, err := loadRunTokenConfig(tc.getenv, tc.identity)
		if err == nil || !strings.Contains(err.Error(), tc.names) || strings.Contains(err.Error(), "secret-content") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		getenv   func(string) string
		verifier bool
		required bool
	}{
		"off":               {env(), false, false},
		"off, explicitly":   {env(envRunRequire, "false"), false, false},
		"keyring":           {env(envRunKeyring, ring), true, false},
		"keyring, require":  {env(envRunKeyring, ring, envRunRequire, "true"), true, true},
		"keyring of 64 KiB": {env(envRunKeyring, exact), true, false},
	} {
		cfg, err := loadRunTokenConfig(tc.getenv, on)
		if err != nil || (cfg.Verifier != nil) != tc.verifier || cfg.Required != tc.required {
			t.Errorf("%s: %+v %v", name, cfg, err)
		}
	}
}

// TestRunTokenBootGates (F29): the stage is installed with the keyring's verifier and the require rule,
// and toolgw_boot_gates reports run_token and run_token_required.
func TestRunTokenBootGates(t *testing.T) {
	cfg, err := loadRunTokenConfig(func(k string) string {
		return map[string]string{"AGP_TOOLS_ENABLED": "true", envRunKeyring: runKeyringFile(t), envRunRequire: "true"}[k]
	}, identityConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cfg               runTokenConfig
		token, required   string
		verifier, require bool
	}{
		{runTokenConfig{}, gateOff, gateOff, false, false},
		{runTokenConfig{Verifier: cfg.Verifier}, gateInstalled, gateOff, true, false},
		{cfg, gateInstalled, gateInstalled, true, true},
	} {
		var got []toolgw.RunTokenHook
		states := map[string]string{}
		if err := installRunToken(tc.cfg, states, func(h toolgw.RunTokenHook) error { got = append(got, h); return nil }); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || (got[0].Verifier != nil) != tc.verifier || (got[0].Required != nil) != tc.require {
			t.Fatalf("installed %+v", got)
		}
		if tc.require && !got[0].Required("01999999-0000-7000-8000-000000000001") {
			t.Fatal("the require rule does not require")
		}
		if states["run_token"] != tc.token || states["run_token_required"] != tc.required {
			t.Fatalf("states %v", states)
		}
	}
}

// TestHandlerChainStripsRunToken (F30): the served chain carries WithRunToken, so the header never
// reaches the mux.
func TestHandlerChainStripsRunToken(t *testing.T) {
	issuer, err := wim.NewFakeIssuer("local", spiffeid.RequireTrustDomainFromString(testTD), gatewayAudience, nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := wim.NewVerifier(wim.Policy{Environment: "local", TrustDomain: spiffeid.RequireTrustDomainFromString(testTD),
		Audience: gatewayAudience, Issuer: wim.FakeIssuerURI, MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew}, issuer.Bundles())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := toolgw.NewWorkloadAuthenticator(verifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	mux := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.Header.Values(runtoken.Header) })
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", nil)
	req.Header.Set(runtoken.Header, "x")
	handlerChain(func(h http.Handler) http.Handler { return h }, auth, mux).ServeHTTP(httptest.NewRecorder(), req)
	if len(seen) != 0 {
		t.Fatalf("the mux saw %s: %v", runtoken.Header, seen)
	}
}
