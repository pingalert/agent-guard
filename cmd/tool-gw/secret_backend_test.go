package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets/vault"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/prometheus/client_golang/prometheus"
)

// the gateway's SecretProvider backend. The fake Vault, its role id, secret id, client token and the
// HITL token key are placeholders built at run time.

var (
	backendProof   = "proof-" + strings.Repeat("0123456789abcdef", 2)
	backendHITLKey = "hitl-key-" + strings.Repeat("0123456789abcdef", 3)
)

// fakeBackendVault is a local Vault answering AppRole logins and KV version 2 reads of kv; it records the paths.
type fakeBackendVault struct {
	server *httptest.Server
	mu     sync.Mutex
	paths  []string
	kv     map[string]string
}

func newBackendVault(t *testing.T) *fakeBackendVault {
	t.Helper()
	v := &fakeBackendVault{kv: map[string]string{}}
	v.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		v.mu.Lock()
		v.paths = append(v.paths, path)
		value, ok := v.kv[strings.TrimPrefix(path, "secret/data/")]
		v.mu.Unlock()
		switch {
		case path == "auth/approle/login":
			_, _ = w.Write([]byte(`{"auth":{"client_token":"token-0123456789abcdef","lease_duration":600}}`))
		case r.Header.Get("X-Vault-Token") != "token-0123456789abcdef":
			w.WriteHeader(http.StatusForbidden)
		case ok:
			raw, _ := json.Marshal(map[string]any{"data": map[string]any{"data": map[string]any{"value": value}}})
			_, _ = w.Write(raw)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(v.server.Close)
	return v
}

func (v *fakeBackendVault) seen() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.paths...)
}

// vaultBackendEnv sets TOOLGW_SECRET_BACKEND=vault and a valid AppRole configuration for v.
func vaultBackendEnv(t *testing.T, v *fakeBackendVault) {
	t.Helper()
	dir := t.TempDir()
	ca, proof := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "secret-id")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: v.server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proof, []byte(backendProof), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envBackend, backendVault)
	for k, value := range map[string]string{"ADDR": v.server.URL, "AUTH_METHOD": "approle", "APPROLE_ROLE_ID": "role-0123456789abcdef",
		"APPROLE_SECRET_ID_FILE": proof, "CA_FILE": ca} {
		t.Setenv("TOOLGW_VAULT_"+k, value)
	}
}

// TestSecretBackendSelection (B1): unset or file is the TOOLGW_SECRET_DIR files (no provider without a
// directory); vault is a Vault client that reads the KV engine; vault with TOOLGW_SECRET_DIR, an invalid Vault
// setting or an unknown backend is an error that names the variable and no value.
func TestSecretBackendSelection(t *testing.T) {
	clearToolGWEnv(t)
	if provider, err := secretProviderFromEnv(getenvFromOS); provider != nil || err != nil {
		t.Fatalf("unset, no directory: %v, %v", provider, err)
	}
	dir := t.TempDir()
	t.Setenv(envSecretDir, dir)
	for _, backend := range []string{"", backendFile} {
		t.Setenv(envBackend, backend)
		if provider, err := secretProviderFromEnv(getenvFromOS); err != nil || provider != (projectedSecrets{dir: dir}) {
			t.Fatalf("backend %q: %v, %v", backend, provider, err)
		}
	}
	v := newBackendVault(t)
	v.kv["toolgw/webhook/x/executor-url"] = "https://executor.example.test/agp"
	vaultBackendEnv(t, v)
	if _, err := secretProviderFromEnv(getenvFromOS); err == nil || !strings.Contains(err.Error(), envSecretDir) {
		t.Fatalf("vault with a secret directory: %v", err)
	}
	t.Setenv(envSecretDir, "")
	provider, err := secretProviderFromEnv(getenvFromOS)
	if _, isVault := provider.(*vault.Client); err != nil || !isVault {
		t.Fatalf("vault: %T, %v", provider, err)
	}
	if got, err := provider.Get(context.Background(), "toolgw/webhook/x/executor-url"); err != nil || string(got) != "https://executor.example.test/agp" {
		t.Fatalf("a read through the vault backend: %q, %v", got, err)
	}
	t.Setenv("TOOLGW_VAULT_ADDR", "http://vault.example.test:8200")
	if _, err = secretProviderFromEnv(getenvFromOS); err == nil || !strings.Contains(err.Error(), "TOOLGW_VAULT_") || strings.Contains(err.Error(), backendProof) {
		t.Fatalf("an invalid vault setting: %v", err)
	}
	t.Setenv(envBackend, "aws")
	if _, err = secretProviderFromEnv(getenvFromOS); err == nil || !strings.Contains(err.Error(), envBackend) {
		t.Fatalf("an unknown backend: %v", err)
	}
}

// TestBuildUsesTheSecretBackend (B2): build refuses to start the gateway on an unknown or invalid backend, and
// with the vault backend registers secrets_vault_requests_total on the gateway's registry.
func TestBuildUsesTheSecretBackend(t *testing.T) {
	validBaseEnv(t)
	for name, set := range map[string]func(){
		"unknown backend": func() { t.Setenv(envBackend, "aws") },
		"vault, no addr":  func() { t.Setenv(envBackend, backendVault); t.Setenv("TOOLGW_VAULT_ADDR", "") },
	} {
		set()
		if _, _, err := build(prometheus.NewRegistry(), toolgw.RejectAll{}); err == nil || !strings.Contains(err.Error(), envBackend) {
			t.Fatalf("%s: build = %v", name, err)
		}
	}
	vaultBackendEnv(t, newBackendVault(t))
	reg := prometheus.NewRegistry()
	gw, db, err := build(reg, toolgw.RejectAll{})
	if err != nil || gw == nil {
		t.Fatalf("build with the vault backend: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var already prometheus.AlreadyRegisteredError
	if err = vault.RegisterMetrics(reg); !errors.As(err, &already) {
		t.Fatalf("secrets_vault_requests_total not on the gateway's registry: %v", err)
	}
}

// TestHITLTokenKeyFromVault (B3): with the vault backend and no TOOLGW_SECRET_DIR, the HITL gate reads its token
// key from Vault at boot (and goes on to its Valkey settings); a key missing from Vault, or no backend at all,
// is a boot error. assemble builds the gates' provider from the same setting.
func TestHITLTokenKeyFromVault(t *testing.T) {
	localFakeEnv(t)
	v := newBackendVault(t)
	vaultBackendEnv(t, v)
	t.Setenv(envHITLEnabled, "true")
	if _, err := boot(t, bootOptions{}); err == nil || !strings.Contains(err.Error(), "hitl token key "+hitl.TokenKeySecretName+" missing") {
		t.Fatalf("boot without the key in Vault: %v", err)
	}
	v.mu.Lock()
	v.kv[hitl.TokenKeySecretName] = backendHITLKey
	v.mu.Unlock()
	_, err := boot(t, bootOptions{})
	if err == nil || !strings.Contains(err.Error(), envHITLValkeyAddr+" is required") {
		t.Fatalf("boot with the key in Vault: %v", err)
	}
	read := false
	for _, path := range v.seen() {
		read = read || path == "secret/data/"+hitl.TokenKeySecretName
	}
	if !read {
		t.Fatal("the HITL token key was not read from Vault")
	}
	if _, err = newHITLRedeemer(context.Background(), gateConfig{HITL: true}, nil); err == nil || !strings.Contains(err.Error(), envBackend+"=vault is required") {
		t.Fatalf("no backend: %v", err)
	}
}
