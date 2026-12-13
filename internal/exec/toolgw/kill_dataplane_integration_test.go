//go:build integration

package toolgw

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"gopkg.in/yaml.v3"
)

// integration: the data-plane Tool Gateway configured from the
// environment the data-plane chart renders consumes kill snapshots delivered over mutual TLS
// from an httptest control plane. The chart's TOOLGW_KILL_* and HYBRID_* values are used
// as rendered; only container paths are re-rooted under temporary directories (holding the
// same files the chart mounts), the source URL is pointed at the test control plane (the
// chart renders hybrid.controlEndpoint) and the Valkey address at a closed port (the data
// plane's own Valkey never holds a snapshot, so the poller reads the delivered file).

// chartToolGwEnv renders deploy/helm/dataplane and returns tool-gw's literal env values;
// secretKeyRef values are returned as "secret:<name>/<key>".
func chartToolGwEnv(t *testing.T, sets ...string) map[string]string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Fatal("helm is required to render the data-plane chart")
	}
	_, file, _, _ := runtime.Caller(0)
	chart := filepath.Join(filepath.Dir(file), "..", "..", "..", "deploy", "helm", "dataplane")
	args := []string{"template", "dp", chart, "--namespace", "hybrid-dp", "-s", "templates/tool-gw.yaml",
		"--set", "hybrid.tenantID=" + tenantA, "--set", "hybrid.dataplaneID=dp-kill-it", "--set", "mtls.localInsecureSelfSigned=true"}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	out, err := exec.Command(helm, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var doc struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Env []struct {
								Name      string `yaml:"name"`
								Value     string `yaml:"value"`
								ValueFrom *struct {
									SecretKeyRef *struct {
										Name string `yaml:"name"`
										Key  string `yaml:"key"`
									} `yaml:"secretKeyRef"`
								} `yaml:"valueFrom"`
							} `yaml:"env"`
						} `yaml:"containers"`
					} `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if doc.Kind != "Deployment" || doc.Metadata.Name != "tool-gw" {
			continue
		}
		env := map[string]string{}
		for _, e := range doc.Spec.Template.Spec.Containers[0].Env {
			env[e.Name] = e.Value
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
				env[e.Name] = "secret:" + e.ValueFrom.SecretKeyRef.Name + "/" + e.ValueFrom.SecretKeyRef.Key
			}
		}
		return env
	}
	t.Fatal("the data-plane chart rendered no tool-gw Deployment")
	return nil
}

// TestDataplaneToolGwConsumesKillSnapshot (spec failure row): a delivered snapshot killing
// agent A denies A (403 kill_switch, before any side effect) while agent B passes; once the
// delivered snapshot is older than TTL + skew (control plane unreachable) every call is 503.
func TestDataplaneToolGwConsumesKillSnapshot(t *testing.T) {
	f := newKillFabric(t)
	ctl := newKillControl(t)
	env := chartToolGwEnv(t, "kill.keyId="+f.keyID, "kill.ttlSeconds=2", "kill.skewSeconds=1")
	if env["AGP_TOOLS_ENABLED"] != "true" || env["AGP_HYBRID_ENABLED"] != "true" || env["TOOLGW_KILL_SOURCE_URL"] != "https://control-api.hybrid-control.svc.cluster.local:8443" ||
		env["TOOLGW_KILL_VALKEY_PASSWORD"] != "secret:valkey-credentials/password" || env["HYBRID_TENANT_ID"] != tenantA {
		t.Fatalf("rendered env %v", env)
	}
	// Re-root the chart's container paths under temporary directories with the mounted files.
	root := t.TempDir()
	reroot := func(path string) string { return filepath.Join(root, filepath.FromSlash(path)) }
	write := func(path string, raw []byte) {
		if err := os.MkdirAll(filepath.Dir(reroot(path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(reroot(path), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(env["TOOLGW_KILL_PUBLIC_KEY_FILE"], f.pubPEM)
	write(env["HYBRID_MTLS_CA_FILE"], ctl.pki.caPEM)
	write(env["HYBRID_MTLS_CERT_FILE"], ctl.pki.clientCertPEM)
	write(env["HYBRID_MTLS_KEY_FILE"], ctl.pki.clientKeyPEM)
	if err := os.MkdirAll(reroot(env["TOOLGW_KILL_FALLBACK_DIR"]), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"TOOLGW_KILL_PUBLIC_KEY_FILE", "HYBRID_MTLS_CA_FILE", "HYBRID_MTLS_CERT_FILE", "HYBRID_MTLS_KEY_FILE", "TOOLGW_KILL_FALLBACK_DIR"} {
		env[k] = reroot(env[k])
	}
	env["TOOLGW_KILL_SOURCE_URL"] = ctl.srv.URL // the test control plane in place of hybrid.controlEndpoint
	env["TOOLGW_KILL_VALKEY_ADDR"] = "127.0.0.1:1"
	env["TOOLGW_KILL_VALKEY_PASSWORD"] = "fixture-password"
	getenv := func(k string) string { return env[k] }

	fetcher, err := killFetcherFromEnv(getenv)
	if err != nil || fetcher == nil {
		t.Fatalf("kill fetcher from the chart env = %v, %v", fetcher, err)
	}
	f.engage(t, tenantA, kill.ScopeAgent, agentA)
	ctl.serve(http.StatusOK, encodedSnapshot(t, f, tenantA))
	if err = fetcher.FetchOnce(context.Background()); err != nil {
		t.Fatalf("delivery = %v", err)
	}

	call := func(agent string) (int, *harness) {
		h := newHarness(t, trustedAgent(tenantA, agent), allowAllPolicy()) // the kill switch is the only deciding check
		if err := installKillFromEnv(getenv); err != nil {
			t.Fatalf("kill poller from the chart env = %v", err)
		}
		if _, ok := current().kill.(SharedKillPoller); !ok {
			t.Fatalf("kill hook = %T", current().kill)
		}
		rec := post(t, h.gw, invocation(agentEnvelope(agent, ""), 1, readArgs, false))
		return rec.Code, h
	}
	code, h := call(agentA)
	if code != http.StatusForbidden || h.sideEffects() != 0 {
		t.Fatalf("killed agent A = %d, effects %d", code, h.sideEffects())
	}
	if out := h.recorder.outcomes(); len(out) == 0 || out[len(out)-1] != "denied:kill_switch" {
		t.Fatalf("audit = %v", out)
	}
	if code, h = call(agentB); code != http.StatusOK || h.sideEffects() != 2 {
		t.Fatalf("agent B = %d, effects %d", code, h.sideEffects())
	}

	// The control plane goes away: no newer delivery, so the file ages past TTL + skew (2s+1s).
	ctl.serve(http.StatusServiceUnavailable, nil)
	if err = fetcher.FetchOnce(context.Background()); err == nil {
		t.Fatal("unavailable control plane reported a delivery")
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
	}
	for _, agent := range []string{agentA, agentB} {
		if code, h = call(agent); code != http.StatusServiceUnavailable || h.sideEffects() != 0 {
			t.Fatalf("expired snapshot, agent %s = %d effects %d", agent, code, h.sideEffects())
		}
	}
	if !strings.HasPrefix(env["TOOLGW_KILL_FALLBACK_DIR"], root) {
		t.Fatal("fallback dir not re-rooted")
	}

}
