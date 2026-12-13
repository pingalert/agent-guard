package main

// unit tests: governance plugin configuration, composition, executors, the Tool
// Gateway authorizer, metrics and the credential allowlist (spec F1-F16, F25).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	exectemporal "github.com/pingalert/agent-guard/internal/exec/temporal"
	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	govChangeID = "01999999-0000-7000-8000-00000000a001"
	govQualID   = "01999999-0000-7000-8000-00000000a002"
	govKillID   = "01999999-0000-7000-8000-00000000a003"
	govChecker  = "01999999-0000-7000-8000-00000000a004"
	govAgentVer = "01999999-0000-7000-8000-00000000a005"
)

// govSentinel is written into every secret file of a test; no start error may contain it
// (built at run time).
func govSentinel(t *testing.T) string {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "SNTL" + "-" + hex.EncodeToString(b)
}

// p256PEM is a run-time generated PKCS#8 P-256 key PEM, preceded by prefix (pem.Decode skips
// a preamble, so the sentinel can sit in a valid key file).
func p256PEM(t *testing.T, curve elliptic.Curve, prefix string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return prefix + "\n" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: der}))
}

// publicPEMOf is the PKIX PUBLIC KEY PEM of the P-256 private key in the PEM file at path.
func publicPEMOf(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(strings.TrimSpace(string(raw[strings.Index(string(raw), "-----"):]))))
	if block == nil {
		t.Fatal("no PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.(*ecdsa.PrivateKey).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// otherPublicPEM is a P-256 public key PEM of a fresh key.
func otherPublicPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// govEnv is a complete local environment requesting both governance workflows with both
// executors; every secret file holds sentinel.
func govEnv(t *testing.T, sentinel string) map[string]string {
	t.Helper()
	env := pluginEnv(t)
	env["TEMPORAL_WORKFLOWS"] = hitlwf.WorkflowName + "," + sodwf.WorkflowName
	for _, k := range []string{"REVIEW_API_URL", "REVIEW_SERVICE_CREDENTIAL", "REVIEW_SPIFFE_SOCKET", "REVIEW_API_SPIFFE_ID"} {
		env[k] = ""
	}
	env["WORKER_S3_ENDPOINT"], env["WORKER_S3_BUCKET"] = "https://objects.example.invalid", "tenant-objects"
	env["WORKER_S3_ACCESS_KEY_FILE"] = secretFile(t, "access-key", sentinel+"access")
	env["WORKER_S3_SECRET_KEY_FILE"] = secretFile(t, "secret-key", sentinel+"secret")
	env["WORKER_HITL_TOKEN_KEY_FILE"] = secretFile(t, "token-key", sentinel+strings.Repeat("k", 40))
	env["WORKER_HITL_TOOLGW_URL"] = "http://127.0.0.1:18443/v1/tool-gateway/invoke"
	env["WORKER_VALKEY_ADDR"] = "127.0.0.1:6379"
	env["WORKER_VALKEY_PASSWORD_FILE"] = secretFile(t, "valkey-password", sentinel+"pw")
	env["WORKER_MAKER_CHECKER_FILE"] = secretFile(t, "maker-checker.yaml", "agp:\n  makerChecker:\n    breakGlass:\n      maxRenewals: 2\n      maxTotalDays: 21\n      chainGapDays: 7\n")
	env["WORKER_KILL_SIGNING_KEY_FILE"] = secretFile(t, "private-key.pem", p256PEM(t, elliptic.P256(), sentinel))
	env["WORKER_KILL_KEY_ID"] = "kill-key-1"
	env["WORKER_KILL_FALLBACK_DIR"] = t.TempDir()
	env["WORKER_KILL_TTL_SECONDS"] = "30"
	env["WORKER_POLICY_SIGNING_KEY_FILE"] = secretFile(t, "policy-signing.pem", p256PEM(t, elliptic.P256(), sentinel))
	// the installation's policy public keys, a rotated-out key first and the signing
	// key's public half.
	env["WORKER_POLICY_PUBLIC_KEY_FILE"] = secretFile(t, "public-keys.pem", otherPublicPEM(t)+publicPEMOf(t, env["WORKER_POLICY_SIGNING_KEY_FILE"]))
	return env
}

func setEnv(t *testing.T, env map[string]string) {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
}

func dropVars(env map[string]string, names ...string) {
	for _, n := range names {
		env[n] = ""
	}
}

// loadGov runs the configuration half of the start path (no dependency construction).
func loadGov(t *testing.T) (config, error) {
	t.Helper()
	c, err := loadConfig()
	if err != nil {
		return c, err
	}
	c.plugins, err = loadPluginConfig(c)
	return c, err
}

// TestGovernanceConfigRefused (spec F2-F9): every missing, malformed or stray governance
// setting is a start error that names its variable and never carries secret file bytes.
func TestGovernanceConfigRefused(t *testing.T) {
	hitlOnly := func(e map[string]string) {
		e["TEMPORAL_WORKFLOWS"] = hitlwf.WorkflowName
		dropVars(e, sodVariables...)
	}
	sodOnly := func(e map[string]string) {
		e["TEMPORAL_WORKFLOWS"] = sodwf.WorkflowName
		dropVars(e, hitlVariables...)
	}
	cases := []struct {
		name, environment, want string
		edit                    func(t *testing.T, sentinel string, e map[string]string)
	}{
		{"hitl_no_s3", "local", "WORKER_S3_", func(_ *testing.T, _ string, e map[string]string) { hitlOnly(e); e["WORKER_S3_ENDPOINT"] = "" }},
		{"token_key_missing", "local", "WORKER_HITL_TOKEN_KEY_FILE", func(_ *testing.T, _ string, e map[string]string) {
			e["WORKER_HITL_TOKEN_KEY_FILE"] = "/nonexistent/token-key"
		}},
		{"token_key_unset", "local", "WORKER_HITL_TOKEN_KEY_FILE", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_HITL_TOKEN_KEY_FILE"] = "" }},
		{"token_key_unreadable", "local", "WORKER_HITL_TOKEN_KEY_FILE", func(t *testing.T, _ string, e map[string]string) { e["WORKER_HITL_TOKEN_KEY_FILE"] = t.TempDir() }},
		{"token_key_short", "local", "WORKER_HITL_TOKEN_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["WORKER_HITL_TOKEN_KEY_FILE"] = secretFile(t, "short", s+strings.Repeat("k", 31-len(s)))
		}},
		{"valkey_addr_missing", "local", "WORKER_VALKEY_ADDR", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_VALKEY_ADDR"] = "" }},
		{"valkey_addr_bad", "local", "WORKER_VALKEY_ADDR", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_VALKEY_ADDR"] = "valkey:port" }},
		{"valkey_addr_no_port", "local", "WORKER_VALKEY_ADDR", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_VALKEY_ADDR"] = "valkey" }},
		{"valkey_password_missing", "local", "WORKER_VALKEY_PASSWORD_FILE", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_VALKEY_PASSWORD_FILE"] = "" }},
		{"valkey_password_empty", "local", "WORKER_VALKEY_PASSWORD_FILE", func(t *testing.T, _ string, e map[string]string) {
			e["WORKER_VALKEY_PASSWORD_FILE"] = secretFile(t, "empty", " \n")
		}},
		{"toolgw_missing", "local", "WORKER_HITL_TOOLGW_URL", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_HITL_TOOLGW_URL"] = "" }},
		{"toolgw_path", "local", "WORKER_HITL_TOOLGW_URL", func(_ *testing.T, _ string, e map[string]string) {
			e["WORKER_HITL_TOOLGW_URL"] = "http://127.0.0.1:18443/v1/tool-gateway/other"
		}},
		{"toolgw_query", "local", "WORKER_HITL_TOOLGW_URL", func(_ *testing.T, _ string, e map[string]string) {
			e["WORKER_HITL_TOOLGW_URL"] = "http://127.0.0.1:18443/v1/tool-gateway/invoke?x=1"
		}},
		{"toolgw_http_staging", "staging", "WORKER_HITL_TOOLGW_URL", func(_ *testing.T, _ string, e map[string]string) {}},
		{"kill_partial", "local", "WORKER_KILL_SIGNING_KEY_FILE", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_SIGNING_KEY_FILE"] = "" }},
		{"kill_partial_key_id", "local", "WORKER_KILL_KEY_ID", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_KEY_ID"] = "" }},
		{"kill_partial_dir", "local", "WORKER_KILL_FALLBACK_DIR", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_FALLBACK_DIR"] = "" }},
		{"kill_key_not_pem", "local", "WORKER_KILL_SIGNING_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["WORKER_KILL_SIGNING_KEY_FILE"] = secretFile(t, "not-pem", s+" not a pem key")
		}},
		{"kill_key_p384", "local", "WORKER_KILL_SIGNING_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["WORKER_KILL_SIGNING_KEY_FILE"] = secretFile(t, "p384.pem", p256PEM(t, elliptic.P384(), s))
		}},
		{"kill_key_id", "local", "WORKER_KILL_KEY_ID", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_KEY_ID"] = "kill key/1" }},
		{"kill_dir_relative", "local", "WORKER_KILL_FALLBACK_DIR", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_FALLBACK_DIR"] = "kill-fallback" }},
		{"kill_dir_unclean", "local", "WORKER_KILL_FALLBACK_DIR", func(t *testing.T, _ string, e map[string]string) { e["WORKER_KILL_FALLBACK_DIR"] = t.TempDir() + "/" }},
		{"kill_dir_missing", "local", "WORKER_KILL_FALLBACK_DIR", func(_ *testing.T, _ string, e map[string]string) {
			e["WORKER_KILL_FALLBACK_DIR"] = "/nonexistent/kill-fallback"
		}},
		{"kill_dir_file", "local", "WORKER_KILL_FALLBACK_DIR", func(t *testing.T, _ string, e map[string]string) {
			e["WORKER_KILL_FALLBACK_DIR"] = secretFile(t, "file", "x")
		}},
		{"kill_ttl_0", "local", "WORKER_KILL_TTL_SECONDS", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_TTL_SECONDS"] = "0" }},
		{"kill_ttl_31", "local", "WORKER_KILL_TTL_SECONDS", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_TTL_SECONDS"] = "31" }},
		{"kill_ttl_plus", "local", "WORKER_KILL_TTL_SECONDS", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_TTL_SECONDS"] = "+5" }},
		{"kill_ttl_unit", "local", "WORKER_KILL_TTL_SECONDS", func(_ *testing.T, _ string, e map[string]string) { e["WORKER_KILL_TTL_SECONDS"] = "30s" }},
		{"kill_no_valkey", "local", "WORKER_VALKEY_ADDR", func(_ *testing.T, _ string, e map[string]string) { sodOnly(e); e["WORKER_VALKEY_ADDR"] = "" }},
		{"maker_checker_unreadable", "local", "WORKER_MAKER_CHECKER_FILE", func(_ *testing.T, _ string, e map[string]string) {
			e["WORKER_MAKER_CHECKER_FILE"] = "/nonexistent/maker-checker.yaml"
		}},
		{"stray_kill", "local", "WORKER_KILL_KEY_ID", func(_ *testing.T, _ string, e map[string]string) { hitlOnly(e); e["WORKER_KILL_KEY_ID"] = "kill-key-1" }},
		{"stray_cap", "local", "WORKER_MAKER_CHECKER_FILE", func(t *testing.T, _ string, e map[string]string) {
			hitlOnly(e)
			e["WORKER_MAKER_CHECKER_FILE"] = secretFile(t, "cap", "agp: {}")
		}},
		{"stray_hitl", "local", "WORKER_HITL_TOOLGW_URL", func(_ *testing.T, _ string, e map[string]string) {
			sodOnly(e)
			e["WORKER_HITL_TOOLGW_URL"] = "http://127.0.0.1:18443/v1/tool-gateway/invoke"
		}},
		{"stray_with_nothing_requested", "local", "WORKER_KILL_SIGNING_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["TEMPORAL_WORKFLOWS"] = ""
			dropVars(e, hitlVariables...)
			dropVars(e, sodVariables...)
			dropVars(e, valkeyVariables...)
			e["WORKER_KILL_SIGNING_KEY_FILE"] = secretFile(t, "k.pem", s)
		}},
		{"policy_key_not_pem", "local", "WORKER_POLICY_SIGNING_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["WORKER_POLICY_SIGNING_KEY_FILE"] = secretFile(t, "not-pem", s+" not a pem key")
		}},
		{"policy_key_p384", "local", "WORKER_POLICY_SIGNING_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["WORKER_POLICY_SIGNING_KEY_FILE"] = secretFile(t, "p384.pem", p256PEM(t, elliptic.P384(), ""))
		}},
		{"policy_key_two_blocks", "local", "WORKER_POLICY_SIGNING_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["WORKER_POLICY_SIGNING_KEY_FILE"] = secretFile(t, "two.pem", p256PEM(t, elliptic.P256(), "")+p256PEM(t, elliptic.P256(), ""))
		}},
		{"policy_key_unreadable", "local", "WORKER_POLICY_SIGNING_KEY_FILE", func(t *testing.T, _ string, e map[string]string) {
			e["WORKER_POLICY_SIGNING_KEY_FILE"] = t.TempDir()
		}},
		{"policy_key_empty", "local", "WORKER_POLICY_SIGNING_KEY_FILE", func(t *testing.T, _ string, e map[string]string) {
			e["WORKER_POLICY_SIGNING_KEY_FILE"] = secretFile(t, "empty", " \n")
		}},
		{"stray_policy_key", "local", "WORKER_POLICY_SIGNING_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			hitlOnly(e)
			e["WORKER_POLICY_SIGNING_KEY_FILE"] = secretFile(t, "k.pem", p256PEM(t, elliptic.P256(), s))
		}},
		{"policy_public_without_signing", "local", "WORKER_POLICY_PUBLIC_KEY_FILE", func(_ *testing.T, _ string, e map[string]string) {
			e["WORKER_POLICY_SIGNING_KEY_FILE"] = ""
		}},
		{"policy_public_without_the_signing_key", "local", "WORKER_POLICY_PUBLIC_KEY_FILE", func(t *testing.T, _ string, e map[string]string) {
			e["WORKER_POLICY_PUBLIC_KEY_FILE"] = secretFile(t, "public-keys.pem", otherPublicPEM(t))
		}},
		{"policy_public_missing", "local", "WORKER_POLICY_PUBLIC_KEY_FILE", func(_ *testing.T, _ string, e map[string]string) {
			e["WORKER_POLICY_PUBLIC_KEY_FILE"] = "/nonexistent/public-keys.pem"
		}},
		{"policy_public_unreadable", "local", "WORKER_POLICY_PUBLIC_KEY_FILE", func(t *testing.T, _ string, e map[string]string) {
			e["WORKER_POLICY_PUBLIC_KEY_FILE"] = t.TempDir()
		}},
		{"policy_public_not_pem", "local", "WORKER_POLICY_PUBLIC_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["WORKER_POLICY_PUBLIC_KEY_FILE"] = secretFile(t, "public-keys.pem", s+" not a public key")
		}},
		{"policy_public_private_block", "local", "WORKER_POLICY_PUBLIC_KEY_FILE", func(t *testing.T, s string, e map[string]string) {
			e["WORKER_POLICY_PUBLIC_KEY_FILE"] = secretFile(t, "public-keys.pem", p256PEM(t, elliptic.P256(), ""))
		}},
		{"stray_policy_public", "local", "WORKER_POLICY_PUBLIC_KEY_FILE", func(t *testing.T, _ string, e map[string]string) {
			hitlOnly(e)
			e["WORKER_POLICY_PUBLIC_KEY_FILE"] = secretFile(t, "public-keys.pem", otherPublicPEM(t))
		}},
		{"stray_valkey_nothing_requested", "local", "WORKER_VALKEY_ADDR", func(_ *testing.T, _ string, e map[string]string) {
			e["TEMPORAL_WORKFLOWS"] = ""
			dropVars(e, hitlVariables...)
			dropVars(e, sodVariables...)
		}},
		{"stray_valkey_retention_only", "local", "WORKER_VALKEY_ADDR", func(_ *testing.T, _ string, e map[string]string) {
			e["TEMPORAL_WORKFLOWS"] = hybridretention.WorkflowName
			dropVars(e, hitlVariables...)
			dropVars(e, sodVariables...)
		}},
		{"stray_valkey", "local", "WORKER_VALKEY_PASSWORD_FILE", func(_ *testing.T, _ string, e map[string]string) {
			sodOnly(e)
			dropVars(e, killVariables...)
			e["WORKER_VALKEY_ADDR"] = ""
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			baseEnv(t, tc.environment)
			sentinel := govSentinel(t)
			env := govEnv(t, sentinel)
			tc.edit(t, sentinel, env)
			setEnv(t, env)
			// The refusal is a configuration error: nothing is built before it.
			if _, err := loadGov(t); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), sentinel) {
				t.Fatalf("configuration error %v, want one naming %s without file bytes", err, tc.want)
			}
			_, _, err := startWorker(t)
			if err == nil {
				t.Fatal("start accepted an invalid governance configuration")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not name %s", err, tc.want)
			}
			if strings.Contains(err.Error(), sentinel) {
				t.Fatalf("error carries secret file bytes: %q", err)
			}
			if tc.name == "hitl_no_s3" && !strings.Contains(err.Error(), hitlwf.WorkflowName) {
				t.Fatalf("error %q does not name the requesting workflow", err)
			}
		})
	}
}

// gaugeValue reads one gauge sample (name, kind label) from reg.
func gaugeValue(t *testing.T, reg *prometheus.Registry, name, label string) (float64, bool) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			if label == "" && len(m.GetLabel()) == 0 {
				return m.GetGauge().GetValue(), true
			}
			for _, l := range m.GetLabel() {
				if l.GetValue() == label {
					if m.GetGauge() != nil && f.GetType().String() == "GAUGE" {
						return m.GetGauge().GetValue(), true
					}
					return m.GetCounter().GetValue(), true
				}
			}
		}
	}
	return 0, false
}

func testInstall(context.Context) (kernel.Entitlements, error) {
	return kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, hitlwf.Pack: kernel.PackEnabled}, nil
}

// TestGovernanceConfigAccepted (F10): HITL in local starts; maker-checker without executor
// settings registers with both executor gauges 0; with both settings exactly the two
// in-process executors are composed and passed to the sod service.
func TestGovernanceConfigAccepted(t *testing.T) {
	t.Run("hitl_local", func(t *testing.T) {
		baseEnv(t, "local")
		env := govEnv(t, govSentinel(t))
		env["TEMPORAL_WORKFLOWS"] = hitlwf.WorkflowName
		dropVars(env, sodVariables...)
		setEnv(t, env)
		c, deps, err := startWorker(t)
		if err != nil {
			t.Fatal(err)
		}
		if !c.plugins.hitl || c.plugins.sod || deps.hitlActs == nil || deps.sodActs != nil {
			t.Fatalf("plugins %+v deps %+v", c.plugins, deps)
		}
		if _, ok := deps.hitlActs.(countingHITL); !ok {
			t.Fatalf("HITL activities %T are not counted", deps.hitlActs)
		}
	})
	t.Run("sod_bare", func(t *testing.T) {
		baseEnv(t, "staging")
		env := govEnv(t, govSentinel(t))
		env["TEMPORAL_WORKFLOWS"] = sodwf.WorkflowName
		dropVars(env, hitlVariables...)
		dropVars(env, sodVariables...)
		dropVars(env, valkeyVariables...)
		setEnv(t, env)
		c, err := loadGov(t)
		if err != nil {
			t.Fatal(err)
		}
		reg := prometheus.NewRegistry()
		g, err := buildGovernanceDeps(c, &sql.DB{}, nil, newTenantPackReader(c, &sql.DB{}, testInstall), reg)
		if err != nil {
			t.Fatal(err)
		}
		if g.sodActs == nil || g.hitlActs != nil || len(g.executors) != 0 || c.plugins.governance.kill {
			t.Fatalf("sod bare: %+v %+v", g, c.plugins.governance)
		}
		// without WORKER_POLICY_SIGNING_KEY_FILE the worker starts and holds no policy
		// signing key (the publisher then refuses every publish).
		if g.policySigning || c.plugins.governance.policySigning || g.policyKeyring {
			t.Fatal("a policy signing key is composed without WORKER_POLICY_SIGNING_KEY_FILE")
		}
		for _, kind := range []string{"kill_recovery"} {
			if v, ok := gaugeValue(t, reg, "worker_sod_executor_composed", kind); !ok || v != 0 {
				t.Fatalf("gauge %s = %v (present %v), want 0", kind, v, ok)
			}
		}
	})
	t.Run("sod_full", func(t *testing.T) {
		baseEnv(t, "local")
		env := govEnv(t, govSentinel(t))
		env["TEMPORAL_WORKFLOWS"] = sodwf.WorkflowName
		dropVars(env, hitlVariables...)
		setEnv(t, env)
		c, err := loadGov(t)
		if err != nil {
			t.Fatal(err)
		}
		reg := prometheus.NewRegistry()
		db, err := sql.Open("postgres", "postgres://tenancy_app@127.0.0.1:1/platform?sslmode=disable")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		g, err := buildGovernanceDeps(c, db, nil, newTenantPackReader(c, db, testInstall), reg)
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for k := range g.executors {
			kinds = append(kinds, string(k))
		}
		sort.Strings(kinds)
		if !reflect.DeepEqual(kinds, []string{"kill_recovery"}) {
			t.Fatalf("executors %v", kinds)
		}
		if _, ok := gaugeValue(t, reg, "worker_sod_executor_composed", "qualification_override"); ok {
			t.Fatal("a qualification_override executor gauge is registered")
		}
		if _, ok := g.executors[sod.KindKillRecovery].(killRecoveryExecutor); !ok {
			t.Fatalf("kill executor %T", g.executors[sod.KindKillRecovery])
		}
		for _, kind := range kinds {
			if v, ok := gaugeValue(t, reg, "worker_sod_executor_composed", kind); !ok || v != 1 {
				t.Fatalf("gauge %s = %v (present %v), want 1", kind, v, ok)
			}
		}
		if c.plugins.governance.killTTL != 30*time.Second {
			t.Fatalf("kill TTL %v", c.plugins.governance.killTTL)
		}
		if !g.policySigning || !c.plugins.governance.policySigning {
			t.Fatal("WORKER_POLICY_SIGNING_KEY_FILE is set and the publisher holds no signing key")
		}
		// the publisher verifies stored versions with every installation key.
		if !g.policyKeyring || !c.plugins.governance.policyKeyring {
			t.Fatal("WORKER_POLICY_PUBLIC_KEY_FILE is set and the publisher holds no keyring")
		}
	})
}

// TestPolicySigningKeyModeWarning: a policy signing key file open to group or others is
// reported with the setting's name and the mode, never the path or the key; 0600 is silent. A
// whole start reads the key twice and warns once.
func TestPolicySigningKeyModeWarning(t *testing.T) {
	const line = "worker.policy_signing_key_mode"
	for mode, warned := range map[os.FileMode]bool{0o600: false, 0o400: false, 0o644: true, 0o640: true, 0o604: true} {
		logs := captureLogs(t)
		path := secretFile(t, "k.pem", p256PEM(t, elliptic.P256(), ""))
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		t.Setenv("WORKER_POLICY_SIGNING_KEY_FILE", path)
		warnPolicySigningKeyMode()
		out := logs.String()
		if got := strings.Contains(out, line); got != warned {
			t.Fatalf("mode %04o: warned = %v, want %v (%q)", mode, got, warned, out)
		}
		if warned && !strings.Contains(out, "setting=WORKER_POLICY_SIGNING_KEY_FILE mode=0"+strconv.FormatUint(uint64(mode), 8)) {
			t.Fatalf("mode %04o: the warning does not name the setting and the mode: %q", mode, out)
		}
		if strings.Contains(out, path) || strings.Contains(out, "BEGIN") {
			t.Fatalf("mode %04o: the warning carries the path or the key: %q", mode, out)
		}
	}

	baseEnv(t, "local")
	sentinel := govSentinel(t)
	env := govEnv(t, sentinel)
	env["TEMPORAL_WORKFLOWS"] = sodwf.WorkflowName
	dropVars(env, hitlVariables...)
	if err := os.Chmod(env["WORKER_POLICY_SIGNING_KEY_FILE"], 0o644); err != nil {
		t.Fatal(err)
	}
	setEnv(t, env)
	logs := captureLogs(t)
	c, err := loadGov(t)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("postgres", "postgres://tenancy_app@127.0.0.1:1/platform?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	g, err := buildGovernanceDeps(c, db, nil, newTenantPackReader(c, db, testInstall), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if n := strings.Count(out, line); !g.policySigning || n != 1 {
		t.Fatalf("a start with a 0644 key file warned %d times (signing key composed: %v), want once: %q", n, g.policySigning, out)
	}
	if strings.Contains(out, env["WORKER_POLICY_SIGNING_KEY_FILE"]) || strings.Contains(out, sentinel) || strings.Contains(out, "BEGIN") {
		t.Fatalf("the log carries the key path or the key: %q", out)
	}
}

// TestGovernanceUnrequestedUnchanged (F1): without the governance workflows nothing new is read
// or registered: the registry, deps and metrics are main's.
func TestGovernanceUnrequestedUnchanged(t *testing.T) {
	baseEnv(t, "staging")
	env := pluginEnv(t)
	env["TEMPORAL_WORKFLOWS"] = hybridretention.WorkflowName
	setEnv(t, env)
	c, err := loadGov(t)
	if err != nil {
		t.Fatal(err)
	}
	if c.plugins.hitl || c.plugins.sod || c.plugins.governance != (governanceConfig{}) || c.packsDefault {
		t.Fatalf("governance configured although unrequested: %+v", c.plugins)
	}
	reg := prometheus.NewRegistry()
	deps, err := buildPluginDeps(c, reg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(deps.close)
	if deps.hitlActs != nil || deps.sodActs != nil {
		t.Fatalf("governance activities built: %+v", deps)
	}
	r, err := registry(c, deps)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Names(); !reflect.DeepEqual(got, []string{hybridretention.WorkflowName}) {
		t.Fatalf("registry %v", got)
	}
	families, _ := reg.Gather()
	for _, f := range families {
		if strings.HasPrefix(f.GetName(), "worker_hitl_") || strings.HasPrefix(f.GetName(), "worker_sod_") {
			t.Fatalf("governance metric %s registered although unrequested", f.GetName())
		}
	}
	if g, err := buildGovernanceDeps(c, nil, nil, tenantPackReader{}, reg); err != nil || g.hitlActs != nil || g.sodActs != nil || g.executors != nil {
		t.Fatalf("buildGovernanceDeps unrequested: %+v %v", g, err)
	}
}

type stubHITL struct {
	outcome string
	err     error
}

func (s stubHITL) ApprovalState(context.Context, string, string) (string, error) {
	return hitlwf.StatePending, nil
}
func (s stubHITL) ExpireApproval(context.Context, string, string) (string, error) {
	return hitlwf.StateExpired, nil
}
func (s stubHITL) ResumeApproval(context.Context, string, string) (string, error) {
	return s.outcome, s.err
}

type stubSoD struct {
	outcome string
	err     error
}

func (s stubSoD) ChangeState(context.Context, string, string) (string, error)  { return "pending", nil }
func (s stubSoD) ExpireChange(context.Context, string, string) (string, error) { return "expired", nil }
func (s stubSoD) ExecuteChange(context.Context, string, string) (string, error) {
	return s.outcome, s.err
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func governanceRegistry(t *testing.T) *exectemporal.Registry {
	t.Helper()
	r, err := registry(config{plugins: pluginConfig{hitl: true, sod: true}}, &pluginDeps{hitlActs: stubHITL{}, sodActs: stubSoD{}, close: func() {}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestGovernanceWorkflowNamesPinned (F11): with both requested the registry holds exactly the
// two names control-api starts (the same exec constants, started through hitlwf.Client and
// sodwf.Client in cmd/control-api), under agp.identity; a requested workflow without
// activities is a start error.
func TestGovernanceWorkflowNamesPinned(t *testing.T) {
	want := []string{"agp.identity.HITLApprovalWorkflow", "agp.identity.MakerCheckerWorkflow"}
	// Requested by name in TEMPORAL_WORKFLOWS, through the start path.
	baseEnv(t, "local")
	setEnv(t, govEnv(t, govSentinel(t)))
	c, deps, err := startWorker(t)
	if err != nil {
		t.Fatal(err)
	}
	started, err := registry(c, deps)
	if err != nil {
		t.Fatal(err)
	}
	if got := started.Names(); !c.plugins.hitl || !c.plugins.sod || !reflect.DeepEqual(sortedCopy(got), want) {
		t.Fatalf("started registry %v (hitl %v sod %v), want %v", got, c.plugins.hitl, c.plugins.sod, want)
	}
	r := governanceRegistry(t)
	got := sortedCopy(r.Names())
	if !reflect.DeepEqual(got, want) || hitlwf.WorkflowName != want[0] || sodwf.WorkflowName != want[1] {
		t.Fatalf("registry %v, want %v", got, want)
	}
	plan, err := r.Entitled(kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, "agp.identity": kernel.PackEnabled}, nil)
	if err != nil || len(plan) != 2 {
		t.Fatalf("plan %v %v", plan, err)
	}
	for _, d := range plan {
		if d.Pack != "agp.identity" {
			t.Fatalf("%s pack %s", d.Name, d.Pack)
		}
	}
	raw, err := os.ReadFile("../control-api/mount_governance.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, start := range []string{"hitlwf.Client{Starter: d.starter(d.temporal.taskQueue)", "sodwf.Client{Starter: d.starter(d.temporal.taskQueue)"} {
		if !strings.Contains(string(raw), start) {
			t.Fatalf("control-api no longer starts %q", start)
		}
	}
	for name, deps := range map[string]*pluginDeps{"hitl": {sodActs: stubSoD{}}, "sod": {hitlActs: stubHITL{}}} {
		if _, err := registry(config{plugins: pluginConfig{hitl: true, sod: true}}, deps); err == nil {
			t.Fatalf("%s without activities registered", name)
		}
	}
}

// TestGovernanceQueueMatchesControlAPI (F11): the worker's default queue is control-api's, and
// both read TEMPORAL_TASK_QUEUE.
func TestGovernanceQueueMatchesControlAPI(t *testing.T) {
	if defaultTaskQueue != "platform-workflows" {
		t.Fatalf("worker default queue %q", defaultTaskQueue)
	}
	main, err := os.ReadFile("../control-api/main.go")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile("../control-api/config.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), `queue = "platform-workflows"`) || !strings.Contains(string(main), "cfg.temporalTaskQueue") ||
		!strings.Contains(string(cfg), `getenv("TEMPORAL_TASK_QUEUE")`) {
		t.Fatal("control-api's governance start queue drifted from the worker's")
	}
	baseEnv(t, "local")
	t.Setenv("TEMPORAL_TASK_QUEUE", "")
	c, err := loadConfig()
	if err != nil || c.taskQueue != "platform-workflows" {
		t.Fatalf("worker queue %q %v", c.taskQueue, err)
	}
	t.Setenv("TEMPORAL_TASK_QUEUE", "governance-q")
	if c, err = loadConfig(); err != nil || c.taskQueue != "governance-q" {
		t.Fatalf("worker queue %q %v", c.taskQueue, err)
	}
}

// TestGovernancePluginsPackGated (F12): with agp.identity off neither workflow is in the plan.
func TestGovernancePluginsPackGated(t *testing.T) {
	r := governanceRegistry(t)
	for name, tc := range map[string]struct {
		ents kernel.Entitlements
		want int
	}{
		"identity_off":      {kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, "agp.identity": kernel.PackOff}, 0},
		"identity_absent":   {kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled}, 0},
		"identity_licensed": {kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, "agp.identity": kernel.PackLicensed}, 0},
		"temporal_off":      {kernel.Entitlements{exectemporal.PackID: kernel.PackOff, "agp.identity": kernel.PackEnabled}, 0},
		"identity_on":       {kernel.Entitlements{exectemporal.PackID: kernel.PackEnabled, "agp.identity": kernel.PackEnabled}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			plan, err := r.Entitled(tc.ents, nil)
			if err != nil && tc.want > 0 {
				t.Fatal(err)
			}
			if len(plan) != tc.want {
				t.Fatalf("plan %v, want %d workflows", plan, tc.want)
			}
		})
	}
}

// TestHITLGatewayAuthorizer (F13): local and ci send the resumed call with no Authorization
// header; every other environment refuses before any request is sent.
func TestHITLGatewayAuthorizer(t *testing.T) {
	for _, environment := range []string{"local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"} {
		t.Run(environment, func(t *testing.T) {
			var hits atomic.Int32
			var auth atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				auth.Store(r.Header.Get("Authorization") + "|" + r.Header.Get(hitl.TokenHeader))
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			gw, err := hitl.NewHTTPGateway(srv.URL+"/v1/tool-gateway/invoke", srv.Client(), hitlGatewayAuthorizer(environment))
			if err != nil {
				t.Fatal(err)
			}
			status, err := gw.Invoke(context.Background(), testTenant, []byte(`{}`), "hitl1.token")
			if localOrCI(environment) {
				if err != nil || status != http.StatusOK || hits.Load() != 1 || auth.Load() != "|hitl1.token" {
					t.Fatalf("status %d err %v hits %d headers %v", status, err, hits.Load(), auth.Load())
				}
				return
			}
			if !errors.Is(err, errNoToolGatewayIdentity) || hits.Load() != 0 {
				t.Fatalf("err %v hits %d", err, hits.Load())
			}
		})
	}
}

// ctxStruct finds the context value of type want (the services keep their actor under an
// unexported key; the value's exported fields are read through reflection, read-only).
func ctxStruct(ctx context.Context, want reflect.Type) (reflect.Value, bool) {
	v := reflect.ValueOf(ctx)
	for i := 0; i < 64 && v.IsValid(); i++ {
		for v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return reflect.Value{}, false
		}
		if val := v.FieldByName("val"); val.IsValid() && val.Kind() == reflect.Interface && !val.IsNil() && val.Elem().Type() == want {
			return val.Elem(), true
		}
		v = v.FieldByName("Context")
	}
	return reflect.Value{}, false
}

type seenActor struct{ PrincipalID, Role, RequestID, TraceID, SpanID, IdempotencyKey, Environment, Tenant string }

func actorOf(t *testing.T, ctx context.Context, typ reflect.Type) seenActor {
	t.Helper()
	v, ok := ctxStruct(ctx, typ)
	if !ok {
		t.Fatalf("no %s on the context", typ)
	}
	field := func(name string) string {
		if f := v.FieldByName(name); f.IsValid() {
			return f.String()
		}
		return ""
	}
	a := seenActor{PrincipalID: field("PrincipalID"), Role: field("Role"), RequestID: field("RequestID"), TraceID: field("TraceID"),
		SpanID: field("SpanID"), IdempotencyKey: field("IdempotencyKey"), Environment: field("Environment")}
	if scope, ok := tenancy.FromContext(ctx); ok {
		a.Tenant = scope.TenantID
	}
	return a
}

var hexTrace, hexSpan = regexp.MustCompile(`^[0-9a-f]{32}$`), regexp.MustCompile(`^[0-9a-f]{16}$`)

func checkExecutorActor(t *testing.T, a seenActor, key string) {
	t.Helper()
	if a.PrincipalID != sodExecutorPrincipal || a.Role != "operator" || !types.Valid(types.PrincipalID(a.RequestID)) ||
		!hexTrace.MatchString(a.TraceID) || strings.Trim(a.TraceID, "0") == "" || !hexSpan.MatchString(a.SpanID) ||
		strings.Trim(a.SpanID, "0") == "" || a.IdempotencyKey != key || a.Tenant != testTenant {
		t.Fatalf("executor actor %+v, want key %s", a, key)
	}
}

func tenantCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), testTenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

type killCall struct {
	op, id string
	ctx    context.Context
	in     kill.ReenableInput
}

type fakeRecoverer struct {
	calls  []killCall
	ackErr error
}

func (f *fakeRecoverer) Acknowledge(ctx context.Context, id string) (kill.KillRecoveryViewV1, error) {
	f.calls = append(f.calls, killCall{op: "ack", id: id, ctx: ctx})
	return kill.KillRecoveryViewV1{}, f.ackErr
}

func (f *fakeRecoverer) Reenable(ctx context.Context, id string, in kill.ReenableInput) (kill.KillRecoveryViewV1, bool, error) {
	f.calls = append(f.calls, killCall{op: "reenable", id: id, ctx: ctx, in: in})
	return kill.KillRecoveryViewV1{}, true, nil
}

func killChange() sod.ChangeRequest {
	checker := govChecker
	return sod.ChangeRequest{ID: govChangeID, TenantID: testTenant, Kind: sod.KindKillRecovery, State: sod.StateApproved, CheckerPrincipalID: &checker,
		Payload: map[string]any{"kill_id": govKillID, "scope": "tool", "scope_id": "payments.refund.execute"}}
}

// TestKillRecoveryExecutor (F14, F15): acknowledge then re-enable with the payload's scope,
// keys :ack/:reenable, the operator actor; an acknowledge error skips the re-enable.
func TestKillRecoveryExecutor(t *testing.T) {
	t.Run("order", func(t *testing.T) {
		f := &fakeRecoverer{}
		if err := (killRecoveryExecutor{svc: f}).Execute(tenantCtx(t), killChange()); err != nil {
			t.Fatal(err)
		}
		if len(f.calls) != 2 || f.calls[0].op != "ack" || f.calls[1].op != "reenable" || f.calls[0].id != govKillID || f.calls[1].id != govKillID {
			t.Fatalf("calls %+v", f.calls)
		}
		ack := actorOf(t, f.calls[0].ctx, reflect.TypeOf(kill.Actor{}))
		re := actorOf(t, f.calls[1].ctx, reflect.TypeOf(kill.Actor{}))
		if ack.IdempotencyKey != "sod-exec:"+govChangeID+":ack" || re.IdempotencyKey != "sod-exec:"+govChangeID+":reenable" {
			t.Fatalf("keys %q %q", ack.IdempotencyKey, re.IdempotencyKey)
		}
	})
	t.Run("reenable_body", func(t *testing.T) {
		f := &fakeRecoverer{}
		if err := (killRecoveryExecutor{svc: f}).Execute(tenantCtx(t), killChange()); err != nil {
			t.Fatal(err)
		}
		in := f.calls[1].in
		if in.Scope == nil || *in.Scope != "tool" || in.ScopeID == nil || *in.ScopeID != "payments.refund.execute" || in.Evidence != nil {
			t.Fatalf("reenable input %+v", in)
		}
	})
	t.Run("ack_error", func(t *testing.T) {
		boom := errors.New("ack refused")
		f := &fakeRecoverer{ackErr: boom}
		if err := (killRecoveryExecutor{svc: f}).Execute(tenantCtx(t), killChange()); !errors.Is(err, boom) || len(f.calls) != 1 {
			t.Fatalf("err %v calls %+v", err, f.calls)
		}
	})
	for name, tc := range map[string]struct {
		edit func(*sod.ChangeRequest)
		want error
	}{
		"bad_id":       {func(c *sod.ChangeRequest) { c.Payload["kill_id"] = "kill-1" }, sod.ErrInvalid},
		"wrong_kind":   {func(c *sod.ChangeRequest) { c.Kind = sod.KindPolicyChange }, sod.ErrPrecondition},
		"not_approved": {func(c *sod.ChangeRequest) { c.State = "rejected" }, sod.ErrPrecondition},
		"no_checker":   {func(c *sod.ChangeRequest) { c.CheckerPrincipalID = nil }, sod.ErrPrecondition},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRecoverer{}
			change := killChange()
			tc.edit(&change)
			if err := (killRecoveryExecutor{svc: f}).Execute(tenantCtx(t), change); !errors.Is(err, tc.want) || len(f.calls) != 0 {
				t.Fatalf("err %v calls %+v", err, f.calls)
			}
		})
	}
	t.Run("actor", func(t *testing.T) {
		f := &fakeRecoverer{}
		if err := (killRecoveryExecutor{svc: f}).Execute(tenantCtx(t), killChange()); err != nil {
			t.Fatal(err)
		}
		checkExecutorActor(t, actorOf(t, f.calls[0].ctx, reflect.TypeOf(kill.Actor{})), "sod-exec:"+govChangeID+":ack")
		checkExecutorActor(t, actorOf(t, f.calls[1].ctx, reflect.TypeOf(kill.Actor{})), "sod-exec:"+govChangeID+":reenable")
		// The real kill service admits the operator actor and stops only at its (absent) database.
		err := (killRecoveryExecutor{svc: kill.NewService(nil, nil)}).Execute(tenantCtx(t), killChange())
		if !errors.Is(err, kill.ErrUnavailable) {
			t.Fatalf("real kill service: %v, want unavailable (authorized)", err)
		}
	})
}

// TestFileSecretsReread (F16): every Get re-reads the file; unmapped, missing, empty and
// oversized files are errors without bytes.
func TestFileSecretsReread(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token-key")
	write := func(v string) {
		if err := os.WriteFile(path, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := fileSecrets{hitl.TokenKeySecretName: path, "empty": filepath.Join(dir, "empty"), "big": filepath.Join(dir, "big"), "missing": filepath.Join(dir, "nope")}
	write(strings.Repeat("a", 40) + "\n")
	if v, err := s.Get(context.Background(), hitl.TokenKeySecretName); err != nil || string(v) != strings.Repeat("a", 40) {
		t.Fatalf("first read %q %v", v, err)
	}
	write(strings.Repeat("b", 40))
	if v, err := s.Get(context.Background(), hitl.TokenKeySecretName); err != nil || string(v) != strings.Repeat("b", 40) {
		t.Fatalf("rotated read %q %v", v, err)
	}
	if err := os.WriteFile(s["empty"], []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s["big"], []byte(strings.Repeat("c", maxSecretFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"unmapped", "empty", "big", "missing"} {
		if v, err := s.Get(context.Background(), name); err == nil || v != nil || strings.Contains(err.Error(), "ccc") {
			t.Fatalf("%s: %q %v", name, v, err)
		}
	}
}

// TestGovernanceMetrics: resume and execute outcomes are counted by label (error on an
// activity error); the executor gauges follow the composition (TestGovernanceConfigAccepted).
func TestGovernanceMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	m, err := newGovernanceMetrics(reg, pluginConfig{hitl: true, sod: true})
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("activity failed")
	for _, s := range []stubHITL{{outcome: hitlwf.ResumeResumed}, {outcome: hitlwf.ResumeFailed}, {err: boom}, {outcome: hitlwf.ResumeResumed}} {
		_, err := (countingHITL{Activities: s, resumes: m.resumes}).ResumeApproval(context.Background(), testTenant, govChangeID)
		if !errors.Is(err, s.err) {
			t.Fatalf("error %v", err)
		}
	}
	for _, s := range []stubSoD{{outcome: sodwf.ExecExecuted}, {outcome: sodwf.ExecRecorded}, {outcome: sodwf.ExecFailed}, {err: boom}, {outcome: sodwf.ExecFailed}} {
		_, _ = (countingSoD{Activities: s, executes: m.executes}).ExecuteChange(context.Background(), testTenant, govChangeID)
	}
	want := map[string]float64{"worker_hitl_resume_total/resumed": 2, "worker_hitl_resume_total/failed": 1, "worker_hitl_resume_total/error": 1,
		"worker_sod_execute_total/executed": 1, "worker_sod_execute_total/recorded": 1, "worker_sod_execute_total/failed": 2, "worker_sod_execute_total/error": 1}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, f := range families {
		if f.GetType().String() != "COUNTER" {
			continue
		}
		for _, metric := range f.GetMetric() {
			got[f.GetName()+"/"+metric.GetLabel()[0].GetValue()] = metric.GetCounter().GetValue()
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("counters %v, want %v", got, want)
	}
}

// TestGovernanceCredentialAllowlist: each plugin reads exactly an enumerated set of
// *_FILE credentials, and governance.go names no other file variable.
func TestGovernanceCredentialAllowlist(t *testing.T) {
	files := func(names []string) []string {
		var out []string
		for _, n := range names {
			if strings.HasSuffix(n, "_FILE") {
				out = append(out, n)
			}
		}
		sort.Strings(out)
		return out
	}
	for name, tc := range map[string]struct{ got, want []string }{
		"hitl":   {files(append(append([]string{}, hitlVariables...), valkeyVariables...)), []string{"WORKER_HITL_TOKEN_KEY_FILE", "WORKER_VALKEY_PASSWORD_FILE", "WORKER_VALKEY_TLS_CA_FILE"}},
		"sod":    {files(sodVariables), []string{"WORKER_KILL_SIGNING_KEY_FILE", "WORKER_MAKER_CHECKER_FILE", "WORKER_POLICY_PUBLIC_KEY_FILE", "WORKER_POLICY_SIGNING_KEY_FILE"}},
		"kill":   {files(append(append([]string{}, killVariables...), valkeyVariables...)), []string{"WORKER_KILL_SIGNING_KEY_FILE", "WORKER_VALKEY_PASSWORD_FILE", "WORKER_VALKEY_TLS_CA_FILE"}},
		"valkey": {files(valkeyVariables), []string{"WORKER_VALKEY_PASSWORD_FILE", "WORKER_VALKEY_TLS_CA_FILE"}},
	} {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Fatalf("%s credentials %v, want %v", name, tc.got, tc.want)
		}
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "governance.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	shape := regexp.MustCompile(`^[A-Z][A-Z0-9_]*_FILE$`)
	ast.Inspect(f, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if v, err := strconv.Unquote(lit.Value); err == nil && shape.MatchString(v) {
				seen[v] = true
			}
		}
		return true
	})
	var got []string
	for k := range seen {
		got = append(got, k)
	}
	sort.Strings(got)
	want := []string{"WORKER_HITL_TOKEN_KEY_FILE", "WORKER_KILL_SIGNING_KEY_FILE", "WORKER_MAKER_CHECKER_FILE", "WORKER_POLICY_PUBLIC_KEY_FILE", "WORKER_POLICY_SIGNING_KEY_FILE",
		"WORKER_VALKEY_PASSWORD_FILE", "WORKER_VALKEY_TLS_CA_FILE"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("governance.go file credentials %v, want %v", got, want)
	}
}
