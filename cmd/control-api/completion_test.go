package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/autonomy"
	"github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// completionSentinel is written into invalid files: a refusal must never print file bytes.
const completionSentinel = "sentinel-7f3a"

// publicKeyPEM returns a runtime-generated public key as PEM and its SPKI DER.
func publicKeyPEM(t *testing.T, curve elliptic.Curve) (string, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), der, key
}

// gatewayJSON is a valid gateway file for keyFile; edit replaces substrings of it.
func gatewayJSON(keyFile string, edit ...string) string {
	raw, _ := os.ReadFile(filepath.Join("testdata", "model-gateway.json"))
	s := strings.ReplaceAll(string(raw), "/etc/control-api/model-keys/demo-chat", keyFile)
	for i := 0; i+1 < len(edit); i += 2 {
		s = strings.Replace(s, edit[i], edit[i+1], 1)
	}
	return s
}

// completionBase is a valid boot environment (local, database, Valkey with a password, the
// four object-store values) with no completion variable set.
func completionBase(t *testing.T, dir string) map[string]string {
	t.Helper()
	return map[string]string{
		"CONTROL_API_ENVIRONMENT":          "local",
		"CONTROL_API_DATABASE_URL_FILE":    writeFile(t, dir, "dsn", "postgres://x"),
		"CONTROL_API_VALKEY_ADDR":          "127.0.0.1:6379",
		"CONTROL_API_VALKEY_PASSWORD_FILE": writeFile(t, dir, "valkey", "valkey-test-password"),
		"OBJECT_STORE_ENDPOINT":            "https://objects.example",
		"OBJECT_STORE_BUCKET":              "bucket",
		"OBJECT_STORE_ACCESS_KEY_FILE":     writeFile(t, dir, "access", "access-key"),
		"OBJECT_STORE_SECRET_KEY_FILE":     writeFile(t, dir, "secret", "secret-key"),
	}
}

func withEnv(base map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "<unset>" {
			delete(out, kv[i])
		} else {
			out[kv[i]] = kv[i+1]
		}
	}
	return out
}

// TestCompletionConfigRefused (F1, F4, F13, F28, F30): every invalid completion variable stops
// boot with an error naming the variable and never printing file bytes.
func TestCompletionConfigRefused(t *testing.T) {
	dir := t.TempDir()
	base := completionBase(t, dir)
	key := writeFile(t, dir, "model-key", "model-key-value")
	empty := writeFile(t, dir, "empty", "")
	script := func(name, body string) string { return writeFile(t, dir, name, body) }
	gateway := func(name string, edit ...string) string { return writeFile(t, dir, name, gatewayJSON(key, edit...)) }
	p256, _, _ := publicKeyPEM(t, elliptic.P256())
	p384, _, _ := publicKeyPEM(t, elliptic.P384())
	twelveModels := `{"schema":"control-api-model-gateway.v1","tenant_budget_micros":1,"models":{`
	for i := 0; i < 33; i++ {
		if i > 0 {
			twelveModels += ","
		}
		twelveModels += `"m` + strings.Repeat("x", i) + `":{"upstream":"https://u.example/v1","upstream_model":"m","key_file":"` + key +
			`","reserve_micros":1,"input_micros_per_token":0,"output_micros_per_token":0}`
	}
	twelveModels += `}}`
	for _, tc := range []struct {
		name, variable string
		env            map[string]string
	}{
		{"packs_invalid", "CONTROL_API_PACKS_DEFAULT", withEnv(base, "CONTROL_API_PACKS_DEFAULT", "on")},
		{"packs_invalid_case", "CONTROL_API_PACKS_DEFAULT", withEnv(base, "CONTROL_API_PACKS_DEFAULT", "Enabled")},
		{"packs_default_staging", "CONTROL_API_PACKS_DEFAULT", withEnv(base, "CONTROL_API_PACKS_DEFAULT", "enabled", "CONTROL_API_ENVIRONMENT", "staging")},
		{"packs_default_prod_saas", "CONTROL_API_PACKS_DEFAULT", withEnv(base, "CONTROL_API_PACKS_DEFAULT", "enabled", "CONTROL_API_ENVIRONMENT", "prod-saas")},
		{"packs_default_prod_alias", "CONTROL_API_PACKS_DEFAULT", withEnv(base, "CONTROL_API_PACKS_DEFAULT", "enabled", "CONTROL_API_ENVIRONMENT", "prod")},

		{"runtime_invalid", "CONTROL_API_RUNTIME", withEnv(base, "CONTROL_API_RUNTIME", "openai_agents")},
		{"runtime_no_database", "CONTROL_API_RUNTIME", withEnv(base, "CONTROL_API_RUNTIME", "noop", "CONTROL_API_DATABASE_URL_FILE", "<unset>")},
		{"runtime_noop_staging", "CONTROL_API_RUNTIME", withEnv(base, "CONTROL_API_RUNTIME", "noop", "CONTROL_API_ENVIRONMENT", "staging")},
		{"runtime_noop_dedicated", "CONTROL_API_RUNTIME", withEnv(base, "CONTROL_API_RUNTIME", "noop", "CONTROL_API_ENVIRONMENT", "dedicated")},
		{"runtime_script_no_file", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "script")},
		{"runtime_script_unreadable", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "script", "CONTROL_API_RUNTIME_SCRIPT_FILE", filepath.Join(dir, "missing.json"))},
		{"runtime_script_invalid", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "script",
			"CONTROL_API_RUNTIME_SCRIPT_FILE", script("s-invalid", `{"script":{"steps":[{"type":"`+completionSentinel+`"}]}}`))},
		{"runtime_script_unknown_key", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "script",
			"CONTROL_API_RUNTIME_SCRIPT_FILE", script("s-unknown", `{"script":{"steps":[{"type":"run.succeeded"}]},"`+completionSentinel+`":1}`))},
		{"runtime_script_duplicate_key", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "script",
			"CONTROL_API_RUNTIME_SCRIPT_FILE", script("s-dup", `{"script":{"steps":[{"type":"run.succeeded"}]},"script":{"steps":[{"type":"run.awaiting_input"}]}}`))},
		{"runtime_script_empty", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "script",
			"CONTROL_API_RUNTIME_SCRIPT_FILE", script("s-empty", `{"script":{"steps":[]}}`))},
		{"runtime_script_no_terminal", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "script",
			"CONTROL_API_RUNTIME_SCRIPT_FILE", script("s-open", `{"script":{"steps":[{"type":"run.output"}]}}`))},
		{"runtime_script_awaiting", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "script",
			"CONTROL_API_RUNTIME_SCRIPT_FILE", script("s-await", `{"script":{"steps":[{"type":"run.awaiting_input"},{"type":"run.succeeded"}]}}`))},
		{"runtime_script_file_without_script", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base,
			"CONTROL_API_RUNTIME_SCRIPT_FILE", filepath.Join("testdata", "runtime-demo-script.json"))},
		{"runtime_script_file_with_noop", "CONTROL_API_RUNTIME_SCRIPT_FILE", withEnv(base, "CONTROL_API_RUNTIME", "noop",
			"CONTROL_API_RUNTIME_SCRIPT_FILE", filepath.Join("testdata", "runtime-demo-script.json"))},

		{"gateway_mock_invalid", "CONTROL_API_MODEL_GATEWAY_MOCK", withEnv(base, "CONTROL_API_MODEL_GATEWAY_MOCK", "true")},
		{"gateway_mock_default_env", "CONTROL_API_MODEL_GATEWAY_MOCK", withEnv(base, "CONTROL_API_MODEL_GATEWAY_MOCK", "enabled", "CONTROL_API_ENVIRONMENT", "<unset>")},
		{"gateway_mock_ci", "CONTROL_API_MODEL_GATEWAY_MOCK", withEnv(base, "CONTROL_API_MODEL_GATEWAY_MOCK", "enabled", "CONTROL_API_ENVIRONMENT", "ci")},
		{"gateway_mock_staging", "CONTROL_API_MODEL_GATEWAY_MOCK", withEnv(base, "CONTROL_API_MODEL_GATEWAY_MOCK", "enabled", "CONTROL_API_ENVIRONMENT", "staging")},
		{"gateway_file_unreadable", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", filepath.Join(dir, "missing-gateway.json"))},
		{"gateway_not_json", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", writeFile(t, dir, "g-nojson", completionSentinel))},
		{"gateway_schema", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-schema", "control-api-model-gateway.v1", "control-api-model-gateway.v2"))},
		{"gateway_unknown_key", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-unknown", `"reserve_micros"`, `"`+completionSentinel+`":1,"reserve_micros"`))},
		{"gateway_case_key", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-case", `"tenant_budget_micros"`, `"Tenant_budget_micros"`))},
		{"gateway_duplicate_key", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-dup", `"tenant_budget_micros":50000000,`, `"tenant_budget_micros":50000000,"tenant_budget_micros":1,`))},
		{"gateway_budget_zero", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-b0", "50000000", "0"))},
		{"gateway_budget_too_large", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-bmax", "50000000", "1000000000000001"))},
		{"gateway_budget_fraction", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-bfrac", "50000000", "5.5"))},
		{"gateway_no_models", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", writeFile(t, dir, "g-none",
			`{"schema":"control-api-model-gateway.v1","tenant_budget_micros":1,"models":{}}`))},
		{"gateway_too_many_models", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", writeFile(t, dir, "g-many", twelveModels))},
		{"gateway_model_name", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-name", `"demo-chat"`, `"Demo Chat"`))},
		{"gateway_model_mock_echo", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-mock", `"demo-chat"`, `"mock-echo"`))},
		{"gateway_http_staging", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_ENVIRONMENT", "staging",
			"CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-http", "https://llm.internal", "http://llm.internal"))},
		{"gateway_upstream_scheme", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-ftp", "https://llm.internal", "ftp://llm.internal"))},
		{"gateway_upstream_userinfo", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-user", "https://llm.internal", "https://u:p@llm.internal"))},
		{"gateway_upstream_query", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-query", "chat/completions", "chat/completions?key=1"))},
		{"gateway_upstream_fragment", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-frag", "chat/completions", "chat/completions#x"))},
		{"gateway_upstream_relative", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-rel", "https://llm.internal/v1", "/v1"))},
		{"gateway_upstream_model", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-um", "demo-chat-model", "demo chat model"))},
		{"gateway_key_file_relative", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", writeFile(t, dir, "g-krel", gatewayJSON("model-key")))},
		{"gateway_key_file_missing", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", writeFile(t, dir, "g-kmiss", gatewayJSON(filepath.Join(dir, "nokey"))))},
		{"gateway_key_file_empty", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", writeFile(t, dir, "g-kempty", gatewayJSON(empty)))},
		{"gateway_reserve_zero", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-r0", `"reserve_micros":5000`, `"reserve_micros":0`))},
		{"gateway_price_negative", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-neg", `"output_micros_per_token":30`, `"output_micros_per_token":-1`))},
		{"gateway_field_missing", "CONTROL_API_MODEL_GATEWAY_FILE", withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-miss", `"input_micros_per_token":10,`, ``))},
		{"gateway_no_valkey", "CONTROL_API_VALKEY_ADDR", withEnv(base, "CONTROL_API_MODEL_GATEWAY_MOCK", "enabled", "CONTROL_API_VALKEY_ADDR", "<unset>")},
		{"gateway_no_object_store", "OBJECT_STORE_", withEnv(base, "CONTROL_API_MODEL_GATEWAY_MOCK", "enabled", "OBJECT_STORE_BUCKET", "<unset>")},
		{"gateway_empty_valkey_password_staging", "CONTROL_API_VALKEY_PASSWORD_FILE", withEnv(base, "CONTROL_API_ENVIRONMENT", "staging",
			"CONTROL_API_VALKEY_PASSWORD_FILE", empty, "CONTROL_API_MODEL_GATEWAY_FILE", gateway("g-nopass"))},

		{"object_plain_http_staging", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio", "CONTROL_API_ENVIRONMENT", "staging")},
		{"object_plain_http_ci", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio", "CONTROL_API_ENVIRONMENT", "ci")},
		{"object_plain_http_env_unset", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio", "CONTROL_API_ENVIRONMENT", "<unset>")},
		{"object_plain_http_dotted", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio.local")},
		{"object_plain_http_ip", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "10.0.0.7")},
		{"object_plain_http_upper", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "MinIO")},
		{"object_plain_http_metadata", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio,metadata")},
		{"object_plain_http_too_many", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "a,b,c,d,e,f,g,h,i")},
		{"object_plain_http_duplicate", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio,minio")},
		{"object_plain_http_empty_entry", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio,")},
		{"object_plain_http_no_endpoint", "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio", "OBJECT_STORE_ENDPOINT", "<unset>")},

		{"marketplace_unreadable", "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", withEnv(base, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", filepath.Join(dir, "missing.pem"))},
		{"marketplace_not_pem", "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", withEnv(base, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", writeFile(t, dir, "k-text", completionSentinel))},
		{"marketplace_two_keys", "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", withEnv(base, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", writeFile(t, dir, "k-two", p256+p256))},
		{"marketplace_p384", "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", withEnv(base, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", writeFile(t, dir, "k-384", p384))},
		{"marketplace_bad_id", "CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID", withEnv(base, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", writeFile(t, dir, "k-id", p256),
			"CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID", "Bad Id")},
		{"marketplace_id_without_file", "CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID", withEnv(base, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID", "demo-2026")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfig(envMap(tc.env))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.variable) {
				t.Fatalf("error %q does not name %s", err, tc.variable)
			}
			if strings.Contains(err.Error(), completionSentinel) || strings.Contains(err.Error(), "model-key-value") {
				t.Fatalf("error prints file bytes: %q", err)
			}
		})
	}
}

// TestCompletionConfigAccepted (F2, F31): the demo files and every bound are accepted; unset
// leaves the completion configuration empty; the marketplace key id is derived from the SPKI
// DER (or taken from the variable).
func TestCompletionConfigAccepted(t *testing.T) {
	dir := t.TempDir()
	base := completionBase(t, dir)
	key := writeFile(t, dir, "model-key", "model-key-value")
	gateway := writeFile(t, dir, "gateway.json", gatewayJSON(key))
	load := func(t *testing.T, env map[string]string) completionConfig {
		t.Helper()
		c, err := loadConfig(envMap(env))
		if err != nil {
			t.Fatal(err)
		}
		return c.completion
	}
	t.Run("unset", func(t *testing.T) {
		c := load(t, base)
		if c.packsDefault || c.runtime != "" || len(c.runtimeScript.Steps) != 0 || c.gateway != nil || c.gatewayMock || c.objectPlainHTTPHosts != nil ||
			c.marketplaceKeys != nil || c.marketplaceKeyID != "" {
			t.Fatalf("unset completion = %+v", c)
		}
	})
	for _, env := range []string{"local", "ci", "dedicated", "hybrid-control"} {
		t.Run("packs_default_"+strings.ReplaceAll(env, "-", "_"), func(t *testing.T) {
			if c := load(t, withEnv(base, "CONTROL_API_PACKS_DEFAULT", "enabled", "CONTROL_API_ENVIRONMENT", env)); !c.packsDefault {
				t.Fatal("packs default not set")
			}
		})
	}
	t.Run("runtime_noop_ci", func(t *testing.T) {
		if c := load(t, withEnv(base, "CONTROL_API_RUNTIME", "noop", "CONTROL_API_ENVIRONMENT", "ci")); c.runtime != "noop" {
			t.Fatalf("runtime %q", c.runtime)
		}
	})
	t.Run("runtime_script", func(t *testing.T) {
		c := load(t, withEnv(base, "CONTROL_API_RUNTIME", "script", "CONTROL_API_ENVIRONMENT", "staging",
			"CONTROL_API_RUNTIME_SCRIPT_FILE", filepath.Join("testdata", "runtime-demo-script.json")))
		if c.runtime != "script" || len(c.runtimeScript.Steps) != 3 || c.runtimeScript.Steps[2].Type != "run.succeeded" {
			t.Fatalf("script runtime %+v", c)
		}
	})
	t.Run("gateway_file", func(t *testing.T) {
		c := load(t, withEnv(base, "CONTROL_API_ENVIRONMENT", "staging", "CONTROL_API_MODEL_GATEWAY_FILE", gateway))
		m, ok := c.gateway.models["demo-chat"]
		if c.gateway == nil || c.gateway.tenantBudget != 50000000 || len(c.gateway.models) != 1 || !ok || c.gatewayMock {
			t.Fatalf("gateway %+v", c.gateway)
		}
		if m.upstream != "https://llm.internal/v1/chat/completions" || m.upstreamModel != "demo-chat-model" || m.keyFile != key ||
			m.reserve != 5000 || m.inputPrice != 10 || m.outputPrice != 30 {
			t.Fatalf("model %+v", m)
		}
	})
	t.Run("gateway_mock_local", func(t *testing.T) {
		if c := load(t, withEnv(base, "CONTROL_API_MODEL_GATEWAY_MOCK", "enabled")); !c.gatewayMock || c.gateway != nil {
			t.Fatalf("mock %+v", c)
		}
	})
	t.Run("gateway_http_local_empty_password", func(t *testing.T) {
		file := writeFile(t, dir, "gateway-http.json", gatewayJSON(key, "https://llm.internal", "http://llm.internal"))
		c := load(t, withEnv(base, "CONTROL_API_MODEL_GATEWAY_FILE", file, "CONTROL_API_MODEL_GATEWAY_MOCK", "enabled",
			"CONTROL_API_VALKEY_PASSWORD_FILE", writeFile(t, dir, "nopass", "")))
		if c.gateway == nil || !c.gatewayMock || c.gateway.models["demo-chat"].upstream != "http://llm.internal/v1/chat/completions" {
			t.Fatalf("http upstream in local %+v", c)
		}
	})
	t.Run("object_plain_http_local", func(t *testing.T) {
		c := load(t, withEnv(base, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio,s3-local"))
		if strings.Join(c.objectPlainHTTPHosts, ",") != "minio,s3-local" {
			t.Fatalf("hosts %v", c.objectPlainHTTPHosts)
		}
	})
	pemText, der, signer := publicKeyPEM(t, elliptic.P256())
	keyFile := writeFile(t, dir, "verifier.pem", pemText)
	blob := []byte("listing statement")
	digest := sha256.Sum256(blob)
	signature, err := ecdsa.SignASN1(rand.Reader, signer, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	t.Run("marketplace_derived_id", func(t *testing.T) {
		c := load(t, withEnv(base, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", keyFile))
		sum := sha256.Sum256(der)
		want := "sha256-" + hex.EncodeToString(sum[:])[:32]
		if c.marketplaceKeyID != want || c.marketplaceKeys == nil {
			t.Fatalf("derived key id %q, want %q", c.marketplaceKeyID, want)
		}
		if err := c.marketplaceKeys.VerifyBlob(want, blob, signature); err != nil {
			t.Fatalf("configured key does not verify under the derived id: %v", err)
		}
	})
	t.Run("marketplace_key_id", func(t *testing.T) {
		c := load(t, withEnv(base, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", keyFile, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_ID", "demo-2026.a"))
		if c.marketplaceKeyID != "demo-2026.a" {
			t.Fatalf("key id %q", c.marketplaceKeyID)
		}
		if err := c.marketplaceKeys.VerifyBlob("demo-2026.a", blob, signature); err != nil {
			t.Fatalf("explicit id: %v", err)
		}
		sum := sha256.Sum256(der)
		if err := c.marketplaceKeys.VerifyBlob("sha256-"+hex.EncodeToString(sum[:])[:32], blob, signature); !errors.Is(err, marketplace.ErrUntrustedKey) {
			t.Fatalf("derived id still trusted with an explicit id: %v", err)
		}
	})
}

// tenantCtx is a context bound to tenantA.
func tenantCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// TestPacksDefaultComposed (F2, F3): CONTROL_API_PACKS_DEFAULT=enabled swaps d.ents for the
// missing-row-enabled store, so every gate (the chain's pack gate and module packOn) reads a
// tenant without rows as enabled while an explicit off row stays 404; unset keeps 404.
func TestPacksDefaultComposed(t *testing.T) {
	path := autonomy.Route
	for _, tc := range []struct {
		name    string
		flag    bool
		missing int
		gauge   float64
	}{{"enabled", true, http.StatusOK, 1}, {"unset", false, http.StatusNotFound, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			comp, d, ents := testComposition(t, func(d *deps) {
				d.cfg.completion.packsDefault = tc.flag
				d.metrics = newCompositionMetrics()
				if err := d.composeCompletion(&boot{}); err != nil {
					t.Fatal(err)
				}
			})
			if got := d.packOn(agent.Pack)(tenantCtx(t)); got != tc.flag {
				t.Fatalf("packOn(agp.core) without a row = %v", got)
			}
			if w := do(comp.handler, sessionRequest(http.MethodGet, path, "", "")); w.Code != tc.missing {
				t.Fatalf("missing row: %s = %d %s", path, w.Code, w.Body.String())
			}
			ents.set(tenantA, string(autonomy.PackID), "off")
			if w := do(comp.handler, sessionRequest(http.MethodGet, path, "", "")); w.Code != http.StatusNotFound {
				t.Fatalf("explicit off row: %s = %d", path, w.Code)
			}
			if got := metricValue(t, d.metrics, "control_api_packs_default_enabled", "", ""); got != tc.gauge {
				t.Fatalf("control_api_packs_default_enabled = %v", got)
			}
		})
	}
}

// TestCompletionMetricsRegistered (F27): composeCompletion registers the completion metrics on
// the control-api registry (pre-initialised, so present before any traffic), and the gateway's
// metrics when a gateway is composed; a second composition on the same registry is tolerated.
func TestCompletionMetricsRegistered(t *testing.T) {
	d := &deps{cfg: config{environment: "local", completion: completionConfig{gatewayMock: true}}, metrics: newCompositionMetrics(),
		objects: newStubObjects(), gatewayBudget: newMemBudget()}
	if err := d.composeCompletion(&boot{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"control_api_runtime_handoffs_total", "control_api_runtime_queue_depth", "control_api_identity_audit_total",
		"control_api_packs_default_enabled", "modelgw_request_duration_seconds"} {
		if !metricPresent(t, d.metrics, name) {
			t.Fatalf("%s not registered", name)
		}
	}
	again := &deps{cfg: config{environment: "local"}, metrics: d.metrics}
	if err := again.composeCompletion(&boot{}); err != nil {
		t.Fatalf("second registration: %v", err)
	}
}

// TestObjectStorePlainHTTPHost (F29): in local an allowlisted single-label plain-HTTP endpoint
// builds the object store; the same endpoint without the variable still refuses boot.
func TestObjectStorePlainHTTPHost(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		"CONTROL_API_ENVIRONMENT":      "local",
		"OBJECT_STORE_ENDPOINT":        "http://minio:9000",
		"OBJECT_STORE_BUCKET":          "platform",
		"OBJECT_STORE_ACCESS_KEY_FILE": writeFile(t, dir, "access", "access-key"),
		"OBJECT_STORE_SECRET_KEY_FILE": writeFile(t, dir, "secret", "secret-key"),
	}
	t.Run("allowlisted", func(t *testing.T) {
		b, err := newBoot(context.Background(), envMap(withEnv(env, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "minio")))
		if err != nil {
			t.Fatal(err)
		}
		defer b.close()
		if b.deps.objects == nil {
			t.Fatal("object store not built")
		}
	})
	t.Run("not_listed", func(t *testing.T) {
		if _, err := newBoot(context.Background(), envMap(env)); err == nil || !strings.Contains(err.Error(), "object store") {
			t.Fatalf("plain-HTTP endpoint without the allowlist: %v", err)
		}
		if _, err := newBoot(context.Background(), envMap(withEnv(env, "CONTROL_API_OBJECT_STORE_PLAIN_HTTP_HOSTS", "s3-local"))); err == nil {
			t.Fatal("endpoint host outside the allowlist accepted")
		}
	})
}
