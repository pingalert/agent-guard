package toolgw

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/prometheus/client_golang/prometheus"
)

// TestKillPollerFromEnvRefreshes: the poller tool-gw builds from TOOLGW_KILL_* refreshes every
// tenant's snapshot in the background, so calls wait on no network for kill state.
func TestKillPollerFromEnvRefreshes(t *testing.T) {
	f := newKillFabric(t)
	keyFile := filepath.Join(t.TempDir(), "kill-public.pem")
	if err := os.WriteFile(keyFile, f.pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"AGP_TOOLS_ENABLED": "true", "TOOLGW_KILL_VALKEY_ADDR": "127.0.0.1:1", "TOOLGW_KILL_VALKEY_PASSWORD": "fixture-password",
		"TOOLGW_KILL_KEY_ID": f.keyID, "TOOLGW_KILL_PUBLIC_KEY_FILE": keyFile, "TOOLGW_KILL_FALLBACK_DIR": f.dir,
	}
	poller, err := killPollerFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(poller.Close)
	if !poller.Refreshing() {
		t.Fatal("tool-gw's kill poller does not refresh in the background")
	}
}

// TestKillPollerMetricsRegistered: the poller installKillFromEnv installs has its collectors registered
// by RegisterKillPollerMetrics, which tool-gw's build calls on its own registry.
func TestKillPollerMetricsRegistered(t *testing.T) {
	f := newKillFabric(t)
	keyFile := filepath.Join(t.TempDir(), "kill-public.pem")
	if err := os.WriteFile(keyFile, f.pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"AGP_TOOLS_ENABLED": "true", "TOOLGW_KILL_VALKEY_ADDR": "127.0.0.1:1", "TOOLGW_KILL_VALKEY_PASSWORD": "fixture-password",
		"TOOLGW_KILL_KEY_ID": f.keyID, "TOOLGW_KILL_PUBLIC_KEY_FILE": keyFile, "TOOLGW_KILL_FALLBACK_DIR": f.dir,
	}
	installTestHooks(t)
	t.Cleanup(func() {
		if p := envKillPoller.Swap(nil); p != nil {
			p.Close()
		}
	})
	if err := installKillFromEnv(func(k string) string { return env[k] }); err != nil {
		t.Fatal(err)
	}
	if err := RegisterKillPollerMetrics(nil); err != nil {
		t.Fatalf("nil registry: %v", err)
	}
	reg := prometheus.NewRegistry()
	if err := RegisterKillPollerMetrics(reg); err != nil {
		t.Fatal(err)
	}
	_, _ = envKillPoller.Load().Check(context.Background(), kill.Subject{TenantID: tenantA})
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, mf := range families {
		got[mf.GetName()] = true
	}
	for _, name := range []string{"kill_snapshot_inline_polls_total", "kill_snapshot_refreshers", "kill_decisions_total", "kill_snapshot_polls_total"} {
		if !got[name] {
			t.Fatalf("%s not on the registry (got %v)", name, got)
		}
	}
}
