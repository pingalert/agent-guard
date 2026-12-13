//go:build integration

package replay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/valkey"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// The pinned Valkey of docker-compose.test.yml and the other integration tests.
const valkeyImage = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"

// TestClaimOnValkey: against the pinned Valkey 9.1.2 a key is fresh once, replayed while it lives,
// gone after its PX ttl (fresh again), and two keys are independent; 32 concurrent claims of one
// fresh key give exactly one fresh answer (SET NX is atomic).
func TestClaimOnValkey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	secret := make([]byte, 18)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(secret)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Image: valkeyImage, ExposedPorts: []string{"6379/tcp"},
		Cmd:        []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(60 * time.Second),
	}, Started: true})
	if container != nil {
		t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := container.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort(host, port.Port())
	// The mapped port can lag the container's readiness on a loaded host (startHITLValkey's wait).
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		conn, derr := net.DialTimeout("tcp", addr, time.Second)
		if derr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey not reachable: %v", derr)
		}
	}
	client, err := valkey.New(valkey.Config{Addr: addr, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	store, err := New(Config{Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if fresh, err := store.Claim(ctx, tokKey, 1500*time.Millisecond); err != nil || !fresh {
		t.Fatalf("first claim = %t %v", fresh, err)
	}
	if fresh, err := store.Claim(ctx, tokKey, 1500*time.Millisecond); err != nil || fresh {
		t.Fatalf("second claim = %t %v, want replayed", fresh, err)
	}
	if fresh, err := store.Claim(ctx, dpopKey, time.Minute); err != nil || !fresh {
		t.Fatalf("another key = %t %v, want fresh", fresh, err)
	}
	ttl, err := client.Do(ctx, "PTTL", keyPrefix+dpopKey)
	if n, ok := ttl.Int(); err != nil || !ok || n <= 55000 || n > 60000 {
		t.Fatalf("PTTL = %+v %v, want about 60000", ttl, err)
	}
	raced := "dpop:" + strings.Repeat("ab", 32)
	results, errs := make([]bool, 32), make([]error, 32)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = store.Claim(ctx, raced, time.Minute)
		}()
	}
	wg.Wait()
	fresh := 0
	for i, ok := range results {
		if errs[i] != nil {
			t.Fatalf("concurrent claim %d: %v", i, errs[i])
		}
		if ok {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatalf("%d of 32 concurrent claims fresh, want exactly 1", fresh)
	}
	time.Sleep(2 * time.Second)
	if fresh, err := store.Claim(ctx, tokKey, time.Minute); err != nil || !fresh {
		t.Fatalf("claim after the ttl = %t %v, want fresh", fresh, err)
	}
}
