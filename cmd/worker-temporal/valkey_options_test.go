package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	hitlwf "github.com/pingalert/agent-guard/internal/exec/temporal/hitl"
	sodwf "github.com/pingalert/agent-guard/internal/exec/temporal/sod"
	"github.com/pingalert/agent-guard/internal/shared/valkey"
)

// workerValkeyCAFile writes a runtime-generated CA certificate (public material only) to a temporary file.
func workerValkeyCAFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "valkey test CA"}, IsCA: true,
		BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "valkey-ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// newValkeyVariables are WORKER_VALKEY_* options; each subtest starts with them unset.
var newValkeyVariables = []string{"WORKER_VALKEY_USERNAME", "WORKER_VALKEY_TLS", "WORKER_VALKEY_TLS_CA_FILE", "WORKER_VALKEY_TLS_SERVER_NAME",
	"WORKER_VALKEY_POOL_SIZE"}

func clearValkeyOptions(t *testing.T) {
	t.Helper()
	for _, name := range newValkeyVariables {
		t.Setenv(name, "")
	}
}

// hitlOnlyEnv is the HITL workflow's complete environment (the hitl_local case of TestGovernanceConfigAccepted).
func hitlOnlyEnv(t *testing.T) map[string]string {
	t.Helper()
	baseEnv(t, "local")
	clearValkeyOptions(t)
	env := govEnv(t, govSentinel(t))
	env["TEMPORAL_WORKFLOWS"] = hitlwf.WorkflowName
	dropVars(env, sodVariables...)
	return env
}

// TestWorkerValkeyTLSConfig (F18): WORKER_VALKEY_USERNAME, _TLS, _TLS_CA_FILE, _TLS_SERVER_NAME and _POOL_SIZE reach
// the one client the HITL token store and the kill publisher share; they are stray without a workflow that uses
// Valkey, and refused when invalid, naming the variable.
func TestWorkerValkeyTLSConfig(t *testing.T) {
	caFile := workerValkeyCAFile(t)
	t.Run("options_reach_the_client", func(t *testing.T) {
		env := hitlOnlyEnv(t)
		env["WORKER_VALKEY_USERNAME"], env["WORKER_VALKEY_TLS"], env["WORKER_VALKEY_TLS_CA_FILE"] = "worker", "enabled", caFile
		env["WORKER_VALKEY_TLS_SERVER_NAME"], env["WORKER_VALKEY_POOL_SIZE"] = "valkey.test", "4"
		setEnv(t, env)
		c, err := loadGov(t)
		if err != nil {
			t.Fatal(err)
		}
		g := c.plugins.governance
		want := valkey.Options{Username: "worker", TLS: valkey.TLSConfig{Enabled: true, CAFile: caFile, ServerName: "valkey.test"}, PoolSize: 4}
		if g.valkey != want {
			t.Fatalf("worker options %+v, want %+v", g.valkey, want)
		}
		client, err := g.valkeyClient("fixture-password")
		if err != nil {
			t.Fatal(err)
		}
		if client.TLS() != want.TLS || !client.Authenticated() {
			t.Fatalf("client TLS %+v", client.TLS())
		}
		if again, _ := g.valkeyClient("fixture-password"); again != client {
			t.Fatal("the token store and the kill publisher got two pools")
		}
	})
	for _, name := range newValkeyVariables {
		t.Run("stray_"+name, func(t *testing.T) {
			baseEnv(t, "local")
			clearValkeyOptions(t)
			env := pluginEnv(t)
			env[name] = "enabled"
			setEnv(t, env)
			if _, err := loadGov(t); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("%s set with neither governance workflow: %v", name, err)
			}
		})
	}
	for name, bad := range map[string]string{"WORKER_VALKEY_TLS": "yes", "WORKER_VALKEY_POOL_SIZE": "0", "WORKER_VALKEY_TLS_SERVER_NAME": "valkey.test"} {
		t.Run("invalid_"+name, func(t *testing.T) {
			env := hitlOnlyEnv(t)
			env[name] = bad
			setEnv(t, env)
			if _, err := loadGov(t); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("%s=%s: %v", name, bad, err)
			}
		})
	}
}

// TestWorkerValkeyBootPing (F24): with an unreachable Valkey the worker still composes, and its boot check logs one
// WARN valkey.boot_ping_failed with the prefix and the class only.
func TestWorkerValkeyBootPing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	var buf bytes.Buffer
	governanceConfig{valkeyAddr: closed}.pingValkeyAtBoot(context.Background(), "fixture-password", slog.New(slog.NewJSONHandler(&buf, nil)))
	out := buf.String()
	if strings.Count(out, "valkey.boot_ping_failed") != 1 || !strings.Contains(out, `"prefix":"WORKER_"`) || !strings.Contains(out, `"class":"unavailable"`) ||
		strings.Contains(out, closed) || strings.Contains(out, "fixture-password") {
		t.Fatalf("boot check log %q", out)
	}

	env := hitlOnlyEnv(t)
	env["WORKER_VALKEY_ADDR"] = closed
	setEnv(t, env)
	var mu sync.Mutex
	var composed bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(lockedWriter{&mu, &composed}, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	if _, _, err := startWorker(t); err != nil {
		t.Fatalf("the worker refused to compose with Valkey down: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(composed.String(), "valkey.boot_ping_failed"); n != 1 || !strings.Contains(composed.String(), `"prefix":"WORKER_"`) {
		t.Fatalf("composition logged valkey.boot_ping_failed %d times: %q", n, composed.String())
	}
}

// TestChartWorkerValkeyTLS (F19, F27): with the kill executors on and valkey.tls on an external Valkey, the worker
// renders WORKER_VALKEY_TLS=enabled, the CA file resolving to ca.crt of the read-only valkey-tls-ca Secret volume, the
// server name and the ACL user; nothing renders by default or with kill off; TLS without valkey.tls.caSecretName fails.
func TestChartWorkerValkeyTLS(t *testing.T) {
	killChart := govChart(t, killOn)
	base := []string{"--set", "temporal.enabled=true", "--set-string", "temporal.worker.image=" + testImage,
		"--set", "temporal.entitledPacks={agp.identity,agp.hybrid}", "--set", "temporal.worker.workflows={" + sodwf.WorkflowName + "}"}
	tls := []string{"--set", "valkey.tls.enabled=true", "--set", "valkey.tls.caSecretName=valkey-ca", "--set", "valkey.tls.serverName=valkey.example.internal",
		"--set", "valkey.username=worker"}
	worker := func(t *testing.T, chart string, set ...string) manifest {
		t.Helper()
		docs, _, err := helmTemplateChart(t, chart, "staging", set...)
		if err != nil {
			t.Fatal(err)
		}
		d := find(docs, "Deployment", "worker-temporal")
		if d == nil {
			t.Fatal("no worker-temporal Deployment")
		}
		return d
	}
	newVars := func(env map[string]interface{}) map[string]interface{} {
		out := map[string]interface{}{}
		for _, name := range newValkeyVariables {
			if v, ok := env[name]; ok {
				out[name] = v
			}
		}
		return out
	}
	d := worker(t, killChart, base...)
	if got := newVars(containerEnv(d)); len(got) != 0 || podVolumes(d)["valkey-tls-ca"] != nil || podMounts(d)["valkey-tls-ca"] != nil {
		t.Fatalf("default render: %v", got)
	}
	d = worker(t, chartDir, append(append([]string{}, base...), tls...)...)
	if got := newVars(containerEnv(d)); len(got) != 0 || containerEnv(d)["WORKER_VALKEY_ADDR"] != nil {
		t.Fatalf("kill off renders Valkey settings: %v", got)
	}
	d = worker(t, killChart, append(append([]string{}, base...), tls...)...)
	want := map[string]interface{}{"WORKER_VALKEY_USERNAME": "worker", "WORKER_VALKEY_TLS": "enabled",
		"WORKER_VALKEY_TLS_CA_FILE": "/var/run/secrets/valkey-tls-ca/ca.crt", "WORKER_VALKEY_TLS_SERVER_NAME": "valkey.example.internal"}
	if got := newVars(containerEnv(d)); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("TLS render %v, want %v", got, want)
	}
	vol, mount := podVolumes(d)["valkey-tls-ca"], podMounts(d)["valkey-tls-ca"]
	if dig(vol, "secret", "secretName") != "valkey-ca" || fmt.Sprint(dig(vol, "secret", "items")) != "[map[key:ca.crt path:ca.crt]]" {
		t.Fatalf("valkey-tls-ca volume %v", vol)
	}
	if mount["mountPath"] != "/var/run/secrets/valkey-tls-ca" || mount["readOnly"] != true {
		t.Fatalf("valkey-tls-ca mount %v", mount)
	}
	if path := containerEnv(d)["WORKER_VALKEY_TLS_CA_FILE"].(string); path != mount["mountPath"].(string)+"/ca.crt" {
		t.Fatalf("CA file %s is not the mounted item", path)
	}
	if _, stderr, err := helmTemplateChart(t, killChart, "staging", append(append([]string{}, base...), "--set", "valkey.tls.enabled=true")...); err == nil ||
		!strings.Contains(err.Error()+stderr, "valkey.tls.caSecretName") {
		t.Fatalf("TLS without caSecretName: %v", err)
	}
}
