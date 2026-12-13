//go:build integration

package object

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestObjectStoreReplicaMatchesSourceDigest replicates one tenant between two real,
// independent MinIO fixtures (source-built RELEASE.2025-09-07T16-13-09Z, KMS SSE) through
// the P0 Store and proves the replica digest equals an independently computed source
// digest, that erasures propagate, and that other tenants never cross.
//
// Scale is set by OBJECT_REPLICA_SCALE_OBJECTS (default 24 per tenant). When
// OBJECT_REPLICA_RESULT names a file, a sanitized result (no endpoints or credentials) is
// written there for scripts/dr/object_store_replicate.sh and the quarterly drill.
func TestObjectStoreReplicaMatchesSourceDigest(t *testing.T) {
	objects := 24
	if raw := os.Getenv("OBJECT_REPLICA_SCALE_OBJECTS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 5000 {
			t.Fatalf("OBJECT_REPLICA_SCALE_OBJECTS must be 1..5000")
		}
		objects = n
	}
	primary, replica := startReplicaMinIO(t), startReplicaMinIO(t)
	src := fixtureStore(t, primary)
	dst := fixtureStore(t, replica)

	started := time.Now()
	for i := 0; i < objects; i++ {
		body := []byte(fmt.Sprintf(`{"record":%d,"payload":"gold-%06d"}`, i, i*7919))
		if err := src.Put(ObjectRef{TenantID: tenantA, Key: fmt.Sprintf("payloads/gold/%05d.json", i), SHA256: sha256HexOf(body), Encryption: "AES256"}, body); err != nil {
			t.Fatal(err)
		}
	}
	other := []byte("tenant b must never be replicated by a tenant A pass")
	if err := src.Put(ObjectRef{TenantID: replTenantB, Key: "payloads/b.json", SHA256: sha256HexOf(other), Encryption: "AES256"}, other); err != nil {
		t.Fatal(err)
	}
	seeded := time.Since(started)

	r := &ObjectStoreReplicator{Source: src, Replica: dst, SourceName: "primary", ReplicaName: "dr-replica", Enabled: true}
	first, err := r.Replicate(context.Background(), tenantA)
	if err != nil {
		t.Fatalf("replicate: %v", err)
	}
	want := independentDigest(t, src, tenantA)
	if first.Digest != want || first.Objects != objects || first.Copied != objects {
		t.Fatalf("first pass digest=%s want=%s objects=%d copied=%d", first.Digest, want, first.Objects, first.Copied)
	}
	if got := independentDigest(t, dst, tenantA); got != want {
		t.Fatalf("replica digest %s != source digest %s", got, want)
	}
	if keys, err := dst.ListTenant(replTenantB); err != nil || len(keys) != 0 {
		t.Fatalf("tenant B reached the replica: %v %v", keys, err)
	}
	stored, _ := TenantKey(tenantA, ReplicaManifestKey)
	_, raw, err := dst.Get(tenantA, stored)
	var written ReplicaManifest
	if err != nil || json.Unmarshal(raw, &written) != nil || written.Digest != want {
		t.Fatalf("replica manifest: %v %s", err, raw)
	}

	// Erasure at the source (GDPR delete) propagates on the next pass.
	erasedKey, _ := TenantKey(tenantA, "payloads/gold/00000.json")
	if err := src.Delete(tenantA, erasedKey); err != nil {
		t.Fatal(err)
	}
	second, err := r.Replicate(context.Background(), tenantA)
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if second.Pruned != 1 || second.Copied != 0 || second.Objects != objects-1 || second.Digest != independentDigest(t, src, tenantA) {
		t.Fatalf("second pass = %+v", second)
	}
	if _, _, err := dst.Get(tenantA, erasedKey); !errors.Is(err, ErrNotFound) {
		t.Fatal("erased object survived on the replica")
	}
	if second.Digest != independentDigest(t, dst, tenantA) {
		t.Fatal("replica digest diverged after prune")
	}

	if path := os.Getenv("OBJECT_REPLICA_RESULT"); path != "" {
		result := map[string]any{
			"schema": "ObjectStoreReplicaDrillV1", "result": "pass",
			"store":            "two independent source-built MinIO RELEASE.2025-09-07T16-13-09Z fixtures (local Docker)",
			"objects_per_pass": objects, "seed_seconds": seeded.Seconds(),
			"first_pass":  map[string]any{"digest": first.Digest, "objects": first.Objects, "copied": first.Copied, "pruned": first.Pruned, "rpo_s": first.RPOSeconds, "src": first.Src, "dst": first.Dst},
			"second_pass": map[string]any{"digest": second.Digest, "objects": second.Objects, "copied": second.Copied, "pruned": second.Pruned, "rpo_s": second.RPOSeconds},
			"manifest":    second,
			"checks":      []string{"replica_digest_equals_independent_source_digest", "tenant_b_never_replicated", "manifest_written_to_replica", "source_erasure_pruned_from_replica"},
		}
		out, _ := json.MarshalIndent(result, "", "  ")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// startReplicaMinIO runs the source-built MinIO fixture from DR_MINIO_IMAGE (a private,
// lock-verified tag loaded by scripts/dr/*.sh) or, if unset, the shared fixture tag.
func startReplicaMinIO(t *testing.T) minioFixture {
	t.Helper()
	image := os.Getenv("DR_MINIO_IMAGE")
	if image == "" {
		image = fixtureImage
	}
	if !strings.HasPrefix(image, "ent-harness/minio-fixture:") || exec.Command("docker", "image", "inspect", image).Run() != nil {
		t.Fatalf("source-built MinIO fixture image %q is not loaded", image)
	}
	access, secret := "fixture"+hexString(8), hexString(24)
	kms := make([]byte, 32)
	if _, err := rand.Read(kms); err != nil {
		t.Fatal(err)
	}
	name := "agent-guard-replica-" + hexString(6)
	envFile := filepath.Join(t.TempDir(), "minio.env")
	if err := os.WriteFile(envFile, []byte("MINIO_ROOT_USER="+access+"\nMINIO_ROOT_PASSWORD="+secret+"\nMINIO_KMS_SECRET_KEY=object-store:"+base64.StdEncoding.EncodeToString(kms)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--env-file", envFile, "-p", "127.0.0.1::9000", image, "server", "/data", "--address", ":9000").CombinedOutput(); err != nil {
		t.Fatalf("start minio: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	port := publishedPort(t, name)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if response, err := http.Get("http://127.0.0.1:" + port + "/minio/health/live"); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("minio not ready")
		}
		time.Sleep(200 * time.Millisecond)
	}
	return minioFixture{port: port, access: access, secret: secret}
}

func fixtureStore(t *testing.T, fixture minioFixture) *Store {
	t.Helper()
	store, err := New("http://127.0.0.1:"+fixture.port, "tenant-objects", fixture.access, fixture.secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsurePrivateBucket(); err != nil {
		t.Fatal(err)
	}
	return store
}

// independentDigest re-reads every object with the plain P0 Get and hashes it, without
// using any replicator code path except the shared ManifestDigest encoding.
func independentDigest(t *testing.T, store *Store, tenant string) string {
	t.Helper()
	keys, err := store.ListTenant(tenant)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "tenants/" + tenant + "/"
	var entries []ReplicaEntry
	for _, key := range keys {
		if len(key) > len(prefix) && key[len(prefix):] == ReplicaManifestKey {
			continue
		}
		_, body, err := store.Get(tenant, key)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, ReplicaEntry{Key: key[len(prefix):], SHA256: sha256HexOf(body), Size: int64(len(body))})
	}
	return ManifestDigest(entries)
}
