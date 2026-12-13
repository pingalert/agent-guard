//go:build integration

package csrf

import (
	"context"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Same pinned image as the P0 identity integration suite.
const valkeyImage = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"

// TestMissingCSRFCookieRejectedValkey runs the CSRF fixture against the
// production session store (Valkey) so rejection-without-mutation is proven
// on the real persistence path, not only the in-memory double.
func TestMissingCSRFCookieRejectedValkey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	password := randomToken(t)
	name := "cx-sec-csrf-valkey-" + randomToken(t)[:12]
	valkey, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Name:         name,
			Image:        valkeyImage,
			ExposedPorts: []string{"6379/tcp"},
			Cmd:          []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
			WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(45 * time.Second),
		},
		Started: true,
	})
	if valkey != nil {
		t.Cleanup(func() { _ = valkey.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := valkey.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := valkey.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	store, err := identity.NewValkeyStore(host+":"+port.Port(), password, "cxsec:")
	if err != nil {
		t.Fatal(err)
	}
	// Bounded readiness probe through the store itself: the container log line
	// can precede the host port-forward becoming usable.
	deadline := time.Now().Add(30 * time.Second)
	for {
		err = store.PutOpaque(ctx, "ready", "1", time.Minute)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey store not ready: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	runCSRFSuite(t, store, func() int { return -1 })
}
