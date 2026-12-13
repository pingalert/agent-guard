package toolgw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKillPollerReadsValkeyOptions (F18): the kill poller builds its Valkey store on the shared client with tool-gw's
// TOOLGW_VALKEY_* options; an invalid one makes killPollerFromEnv fail naming the variable, so agp.tools denies all.
func TestKillPollerReadsValkeyOptions(t *testing.T) {
	f := newKillFabric(t)
	keyFile := filepath.Join(t.TempDir(), "kill-public.pem")
	if err := os.WriteFile(keyFile, f.pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "valkey-ca.crt")
	if err := os.WriteFile(caFile, f.pubPEM, 0o600); err != nil { // a PEM block, but no certificate
		t.Fatal(err)
	}
	valid := map[string]string{
		"AGP_TOOLS_ENABLED": "true", "TOOLGW_KILL_VALKEY_ADDR": "127.0.0.1:1", "TOOLGW_KILL_VALKEY_PASSWORD": "fixture-password",
		"TOOLGW_KILL_KEY_ID": f.keyID, "TOOLGW_KILL_PUBLIC_KEY_FILE": keyFile, "TOOLGW_KILL_FALLBACK_DIR": f.dir,
	}
	env := func(over map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := over[k]; ok {
				return v
			}
			return valid[k]
		}
	}
	for _, over := range []map[string]string{nil, {"TOOLGW_VALKEY_TLS": "enabled", "TOOLGW_VALKEY_USERNAME": "tool-gw", "TOOLGW_VALKEY_POOL_SIZE": "4"}} {
		if poller, err := killPollerFromEnv(env(over)); err != nil || poller == nil {
			t.Fatalf("options %v: %v", over, err)
		}
	}
	for _, c := range []struct {
		over   map[string]string
		naming string
	}{
		{map[string]string{"TOOLGW_VALKEY_TLS": "bogus"}, "TOOLGW_VALKEY_TLS"},
		{map[string]string{"TOOLGW_VALKEY_TLS": "enabled", "TOOLGW_VALKEY_TLS_CA_FILE": caFile}, "TOOLGW_VALKEY_TLS_CA_FILE"},
		{map[string]string{"TOOLGW_VALKEY_POOL_SIZE": "300"}, "TOOLGW_VALKEY_POOL_SIZE"},
		{map[string]string{"TOOLGW_VALKEY_USERNAME": "tool-gw", "TOOLGW_KILL_VALKEY_PASSWORD": ""}, "TOOLGW_KILL_VALKEY_PASSWORD"},
	} {
		if _, err := killPollerFromEnv(env(c.over)); err == nil || !strings.Contains(err.Error(), c.naming) {
			t.Fatalf("options %v: %v, want an error naming %s", c.over, err, c.naming)
		}
	}
	installTestHooks(t)
	if err := installKillFromEnv(env(map[string]string{"TOOLGW_VALKEY_TLS": "bogus"})); err == nil {
		t.Fatal("an invalid TOOLGW_VALKEY_TLS reported no error")
	}
	if _, ok := current().kill.(denyAllKill); !ok {
		t.Fatalf("kill hook = %T, want denyAllKill", current().kill)
	}
}
