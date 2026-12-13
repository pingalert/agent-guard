package object

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

const replTenantB = "01999999-0000-7000-8000-000000000002"

// memStore is an in-memory ListingStore keyed by full tenant-prefixed keys.
type memStore struct {
	mu      sync.Mutex
	objects map[string][]byte
	calls   int
	listErr error
	lists   int
	corrupt bool // Put stores different bytes than it was given
}

func replSHA(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func newMem() *memStore { return &memStore{objects: map[string][]byte{}} }

func (m *memStore) Put(ref ObjectRef, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	key, err := TenantKey(ref.TenantID, ref.Key)
	if err != nil {
		return err
	}
	if ref.Encryption != "AES256" && ref.Encryption != "aws:kms" {
		return fmt.Errorf("object store rejected")
	}
	stored := append([]byte(nil), body...)
	if m.corrupt && !strings.Contains(key, "/_replication/") {
		stored = append(stored, '!')
	}
	m.objects[key] = stored
	return nil
}

func (m *memStore) Get(tenantID, key string) (ObjectRef, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	body, ok := m.objects[key]
	if !ok || !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return ObjectRef{}, nil, ErrNotFound
	}
	return ObjectRef{TenantID: tenantID, Key: key, SHA256: replSHA(body), Size: int64(len(body)), Encryption: "AES256"}, append([]byte(nil), body...), nil
}

func (m *memStore) ListTenant(tenantID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.lists++
	if m.listErr != nil {
		return nil, m.listErr
	}
	var keys []string
	for key := range m.objects {
		if strings.HasPrefix(key, "tenants/"+tenantID+"/") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

func (m *memStore) Delete(tenantID, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return ErrNotFound
	}
	delete(m.objects, key)
	return nil
}

func seedMem(t *testing.T, m *memStore, tenant, relative, body string) string {
	t.Helper()
	if err := m.Put(ObjectRef{TenantID: tenant, Key: relative, Encryption: "AES256"}, []byte(body)); err != nil {
		t.Fatal(err)
	}
	key, _ := TenantKey(tenant, relative)
	return key
}

func steppingClock(start time.Time, step time.Duration) func() time.Time {
	var mu sync.Mutex
	now := start
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		current := now
		now = now.Add(step)
		return current
	}
}

// TestReplicateWritesDigestManifest: the replica ends identical to the source tenant
// prefix (new and stale objects copied, orphans pruned so erasures propagate), other
// tenants are untouched, and the digest manifest is returned and written to the replica.
func TestReplicateWritesDigestManifest(t *testing.T) {
	src, dst := newMem(), newMem()
	seedMem(t, src, tenantA, "datasets/gold/manifest.json", `{"v":1}`)
	seedMem(t, src, tenantA, "payloads/r1.json", "record one")
	same := seedMem(t, src, tenantA, "payloads/r2.json", "record two")
	seedMem(t, src, replTenantB, "payloads/b.json", "tenant b source")
	seedMem(t, dst, tenantA, "payloads/r2.json", "record two")
	seedMem(t, dst, tenantA, "payloads/r1.json", "stale record one")
	orphan := seedMem(t, dst, tenantA, "payloads/erased.json", "erased at source")
	foreign := seedMem(t, dst, replTenantB, "payloads/b-replica.json", "tenant b replica")

	r := &ObjectStoreReplicator{Source: src, Replica: dst, SourceName: "primary", ReplicaName: "dr-replica", Enabled: true,
		Now: steppingClock(time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC), time.Second)}
	manifest, err := r.Replicate(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	want := []ReplicaEntry{
		{Key: "datasets/gold/manifest.json", SHA256: replSHA([]byte(`{"v":1}`)), Size: 7},
		{Key: "payloads/r1.json", SHA256: replSHA([]byte("record one")), Size: 10},
		{Key: "payloads/r2.json", SHA256: replSHA([]byte("record two")), Size: 10},
	}
	if fmt.Sprint(manifest.Entries) != fmt.Sprint(want) || manifest.Digest != ManifestDigest(want) || len(manifest.Digest) != 64 {
		t.Fatalf("entries/digest = %v %s", manifest.Entries, manifest.Digest)
	}
	if manifest.Schema != "ObjectStoreReplicaManifestV1" || manifest.TenantID != tenantA || manifest.Src != "primary" || manifest.Dst != "dr-replica" ||
		!manifest.Enabled || manifest.Objects != 3 || manifest.Copied != 2 || manifest.Pruned != 1 || manifest.RPOSeconds < 1 {
		t.Fatalf("manifest = %+v", manifest)
	}
	for _, e := range want {
		key, _ := TenantKey(tenantA, e.Key)
		if _, body, err := dst.Get(tenantA, key); err != nil || replSHA(body) != e.SHA256 {
			t.Fatalf("replica %s: %v", e.Key, err)
		}
	}
	if _, _, err := dst.Get(tenantA, orphan); !errors.Is(err, ErrNotFound) {
		t.Fatal("orphan (erased at source) survived on the replica")
	}
	if _, body, err := dst.Get(replTenantB, foreign); err != nil || string(body) != "tenant b replica" {
		t.Fatal("replication touched another tenant")
	}
	if _, _, err := dst.Get(tenantA, "tenants/"+tenantA+"/payloads/b.json"); !errors.Is(err, ErrNotFound) {
		t.Fatal("tenant B object copied under tenant A")
	}
	stored, _ := TenantKey(tenantA, ReplicaManifestKey)
	_, raw, err := dst.Get(tenantA, stored)
	if err != nil {
		t.Fatalf("manifest not written to replica: %v", err)
	}
	var written ReplicaManifest
	if err := json.Unmarshal(raw, &written); err != nil || written.Digest != manifest.Digest || written.RPOSeconds != manifest.RPOSeconds {
		t.Fatalf("written manifest = %s", raw)
	}
	if _, _, err := dst.Get(tenantA, same); err != nil {
		t.Fatal(err)
	}
	// A second pass is a no-op copy that keeps its own manifest out of the digest.
	again, err := r.Replicate(context.Background(), tenantA)
	if err != nil || again.Copied != 0 || again.Pruned != 0 || again.Digest != manifest.Digest {
		t.Fatalf("second pass = %+v %v", again, err)
	}
	if raw, _ := json.Marshal(manifest); strings.Contains(string(raw), "secret") || !strings.Contains(string(raw), `"rpo_s"`) {
		t.Fatalf("manifest wire form: %s", raw)
	}
}

func TestReplicateNoopWhenDisabled(t *testing.T) {
	src, dst := newMem(), newMem()
	seedMem(t, src, tenantA, "payloads/r1.json", "record one")
	src.calls = 0
	r := &ObjectStoreReplicator{Source: src, Replica: dst, SourceName: "primary", ReplicaName: "dr-replica", Enabled: false}
	manifest, err := r.Replicate(context.Background(), tenantA)
	if err != nil {
		t.Fatalf("disabled replication must be a no-op, got %v", err)
	}
	if manifest.Enabled || manifest.Digest != "" || manifest.Objects != 0 || src.calls != 0 || dst.calls != 0 {
		t.Fatalf("disabled replication touched a store: manifest=%+v src=%d dst=%d", manifest, src.calls, dst.calls)
	}
	var nilReplicator *ObjectStoreReplicator
	if m, err := nilReplicator.Replicate(context.Background(), tenantA); err != nil || m.Enabled {
		t.Fatalf("nil replicator: %+v %v", m, err)
	}
}

// TestReplicateFailsClosed: a replica that does not match the source is an error (never a
// passing manifest); bad tenants are rejected before any store call; listing is retried a
// bounded number of times; enabled replication without stores is an error.
func TestReplicateFailsClosed(t *testing.T) {
	src, dst := newMem(), newMem()
	seedMem(t, src, tenantA, "payloads/r1.json", "record one")
	dst.corrupt = true
	r := &ObjectStoreReplicator{Source: src, Replica: dst, SourceName: "primary", ReplicaName: "dr-replica", Enabled: true}
	if _, err := r.Replicate(context.Background(), tenantA); !errors.Is(err, ErrReplicaDigestMismatch) {
		t.Fatalf("corrupt replica: %v", err)
	}
	stored, _ := TenantKey(tenantA, ReplicaManifestKey)
	if _, _, err := dst.Get(tenantA, stored); !errors.Is(err, ErrNotFound) {
		t.Fatal("a manifest was written for a mismatched replica")
	}

	for _, bad := range []string{"", "tenant-a", "01999999-0000-7000-8000-00000000000A", "../" + tenantA} {
		src, dst := newMem(), newMem()
		r := &ObjectStoreReplicator{Source: src, Replica: dst, Enabled: true}
		if _, err := r.Replicate(context.Background(), bad); err == nil || src.calls+dst.calls != 0 {
			t.Fatalf("tenant %q accepted (calls %d)", bad, src.calls+dst.calls)
		}
	}

	flaky := newMem()
	flaky.listErr = errors.New("503 slow down")
	r = &ObjectStoreReplicator{Source: flaky, Replica: newMem(), Enabled: true}
	if _, err := r.Replicate(context.Background(), tenantA); err == nil || flaky.lists != maxReplicaAttempts {
		t.Fatalf("list retries = %d err=%v, want %d attempts then error", flaky.lists, err, maxReplicaAttempts)
	}

	if _, err := (&ObjectStoreReplicator{Enabled: true}).Replicate(context.Background(), tenantA); err == nil {
		t.Fatal("enabled replication without stores must fail")
	}

	big := newMem()
	big.objects["tenants/"+tenantA+"/payloads/huge.bin"] = make([]byte, maxReplicaObject)
	r = &ObjectStoreReplicator{Source: big, Replica: newMem(), Enabled: true}
	if _, err := r.Replicate(context.Background(), tenantA); !errors.Is(err, ErrReplicaObjectTooLarge) {
		t.Fatalf("object at the read limit must fail closed, got %v", err)
	}
}

func TestManifestDigestIsOrderIndependentAndBound(t *testing.T) {
	a := []ReplicaEntry{{Key: "a", SHA256: strings.Repeat("1", 64), Size: 1}, {Key: "b", SHA256: strings.Repeat("2", 64), Size: 2}}
	b := []ReplicaEntry{a[1], a[0]}
	if ManifestDigest(a) != ManifestDigest(b) {
		t.Fatal("digest depends on order")
	}
	c := []ReplicaEntry{a[0], {Key: "b", SHA256: strings.Repeat("2", 64), Size: 3}}
	if ManifestDigest(a) == ManifestDigest(c) {
		t.Fatal("digest ignores size")
	}
	// Recorded vector shared with scripts/dr/object_store_replicate_test.py.
	if got := ManifestDigest(a); got != "52dd8338808c791ce5c94dec323fc4ee63c4788d03cf072c148d7d6d8ed97f52" {
		t.Fatalf("digest = %s", got)
	}
}

// TestStoreListAndDelete exercises the additive Store.ListTenant/Delete against a fake
// S3 endpoint: signed ListObjectsV2 with pagination under the tenant prefix, and DELETE
// refusing any key outside the caller's tenant before a request is sent.
func TestStoreListAndDelete(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=access/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			if r.URL.Query().Get("prefix") != "tenants/"+tenantA+"/" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.URL.Query().Get("continuation-token") == "" {
				fmt.Fprintf(w, `<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>page 2</NextContinuationToken><Contents><Key>tenants/%s/a.json</Key></Contents></ListBucketResult>`, tenantA)
				return
			}
			fmt.Fprintf(w, `<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>tenants/%s/b.json</Key></Contents><Contents><Key>tenants/%s/x.json</Key></Contents></ListBucketResult>`, tenantA, replTenantB)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	store, err := New(server.URL, "tenant-objects", "access", "secret")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := store.ListTenant(tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(keys) != fmt.Sprintf("[tenants/%s/a.json tenants/%s/b.json]", tenantA, tenantA) {
		t.Fatalf("keys = %v (a foreign key in a listing must be dropped)", keys)
	}
	if err := store.Delete(tenantA, "tenants/"+tenantA+"/a.json"); err != nil {
		t.Fatal(err)
	}
	before := len(requests)
	if err := store.Delete(tenantA, "tenants/"+replTenantB+"/x.json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign delete: %v", err)
	}
	if _, err := store.ListTenant("not-a-tenant"); err == nil {
		t.Fatal("invalid tenant listed")
	}
	if len(requests) != before {
		t.Fatalf("foreign delete or invalid list reached the store: %v", requests[before:])
	}
	if !strings.Contains(requests[1], "continuation-token=page%202") {
		t.Fatalf("pagination request = %s", requests[1])
	}
}
