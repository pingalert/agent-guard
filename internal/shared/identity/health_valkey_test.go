package identity_test

import (
	"context"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

// TestSetupStatusOverValkeyStore: over the Valkey session store (a RESP fake), a fact never written reads as not
// recorded (unknown, the state ok), and the facts written by the login and SCIM recorders read back as ok.
func TestSetupStatusOverValkeyStore(t *testing.T) {
	addr, stop := startRESP(t, "valkey-pass")
	t.Cleanup(stop)
	store, err := identity.NewValkeyStore(addr, "valkey-pass", "it:")
	if err != nil {
		t.Fatal(err)
	}
	ok := func(context.Context) error { return nil }
	status := func() identity.SetupStatus {
		t.Helper()
		s, done := identity.NewHealthStatus(identity.HealthConfig{Store: store, Discovery: ok, BootstrapTracked: true}).Status(context.Background())
		if !done {
			t.Fatal("no status")
		}
		return s
	}
	fresh := status()
	if fresh.State != identity.StateOK {
		t.Fatalf("fresh install state %s", fresh.State)
	}
	for _, c := range fresh.Checks[1:] {
		if c.Status != identity.StatusUnknown {
			t.Fatalf("fresh install %s = %s, want unknown", c.Check, c.Status)
		}
	}
	at := time.Now().UTC().Format(time.RFC3339Nano)
	for key, value := range map[string]string{identity.HealthLastLoginKey: at, identity.HealthLastGroupsKey: at,
		identity.HealthLastLoginBootstrapKey: at} {
		if err := store.PutOpaque(context.Background(), key, value, identity.HealthTTL); err != nil {
			t.Fatal(err)
		}
	}
	identity.NewSCIMHealth(store, nil).Synced(context.Background())
	for _, c := range status().Checks {
		if c.Status != identity.StatusOK {
			t.Fatalf("recorded %s = %s, want ok", c.Check, c.Status)
		}
	}
}
