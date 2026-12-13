package object

// Object-store replication. Additive only: the P0 ObjectStore interface,
// Store.Put/Get and presigning are unchanged. This file adds the listing/deleting methods
// replication needs (Store.ListTenant, Store.Delete) and ObjectStoreReplicator, which
// mirrors one tenant prefix from a source store to a replica store through those methods
// and proves the result with a digest manifest.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
)

var (
	ErrReplicaDigestMismatch = errors.New("replica digest does not match source")
	ErrReplicaObjectTooLarge = errors.New("object exceeds the replication read limit")
	errReplicaRejected       = errors.New("replication rejected")
)

const (
	// ReplicaManifestKey is the tenant-relative key of the manifest written to the replica.
	// The reserved "_replication/" prefix is excluded from copy, prune and digest.
	ReplicaManifestKey = "_replication/manifest.json"
	replicaReserved    = "_replication/"
	// maxReplicaObject mirrors Store.Get's 8 MiB read limit: an object that reaches it
	// could have been truncated, so replication refuses it instead of copying a prefix.
	maxReplicaObject   = 8 << 20
	maxReplicaAttempts = 3
)

// ListingStore is an ObjectStore that can also enumerate and delete within one tenant prefix.
type ListingStore interface {
	ObjectStore
	ListTenant(tenantID string) ([]string, error)
	Delete(tenantID, key string) error
}

// ReplicaEntry is one replicated object: tenant-relative key, SHA-256 and size.
type ReplicaEntry struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ReplicaManifest is the verified result of one replication pass. rpo_s is the measured
// window between the source listing and verified completion, i.e. the most recent source
// writes this pass may not include.
type ReplicaManifest struct {
	Schema      string         `json:"schema"`
	TenantID    string         `json:"tenant_id"`
	Enabled     bool           `json:"enabled"`
	Src         string         `json:"src"`
	Dst         string         `json:"dst"`
	Digest      string         `json:"digest"`
	RPOSeconds  int64          `json:"rpo_s"`
	Objects     int            `json:"objects"`
	Copied      int            `json:"copied"`
	Pruned      int            `json:"pruned"`
	StartedAt   time.Time      `json:"started_at"`
	CompletedAt time.Time      `json:"completed_at"`
	Entries     []ReplicaEntry `json:"entries"`
}

// ManifestDigest is SHA-256 over the sorted lines "key NUL sha256 NUL size LF"; it is
// independent of store names, endpoints and credentials, so source and replica compare.
func ManifestDigest(entries []ReplicaEntry) string {
	sorted := append([]ReplicaEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	h := sha256.New()
	for _, e := range sorted {
		fmt.Fprintf(h, "%s\x00%s\x00%d\n", e.Key, e.SHA256, e.Size)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ObjectStoreReplicator mirrors a tenant prefix from Source to Replica. SourceName and
// ReplicaName are operator labels (never endpoints or credentials). Disabled is a no-op.
type ObjectStoreReplicator struct {
	Source      ListingStore
	Replica     ListingStore
	SourceName  string
	ReplicaName string
	Enabled     bool
	Now         func() time.Time
}

func (r *ObjectStoreReplicator) clock() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// Replicate copies new/changed objects, prunes replica objects absent at the source (so
// erasures propagate), then re-reads the replica and fails with ErrReplicaDigestMismatch
// unless its digest equals the source digest. Only a verified pass writes the manifest.
func (r *ObjectStoreReplicator) Replicate(ctx context.Context, tenantID string) (ReplicaManifest, error) {
	if r == nil || !r.Enabled {
		return ReplicaManifest{Schema: "ObjectStoreReplicaManifestV1", TenantID: tenantID, Entries: []ReplicaEntry{}}, nil
	}
	if !canonicalTenantID(tenantID) || r.Source == nil || r.Replica == nil {
		return ReplicaManifest{}, errReplicaRejected
	}
	prefix := "tenants/" + tenantID + "/"
	started := r.clock()
	sourceKeys, err := listWithRetry(ctx, r.Source, tenantID)
	if err != nil {
		return ReplicaManifest{}, err
	}
	sourceSet := map[string]bool{}
	var source []ReplicaEntry
	copied := 0
	for _, key := range sourceKeys {
		if err := ctx.Err(); err != nil {
			return ReplicaManifest{}, err
		}
		ref, body, err := getWithRetry(r.Source, tenantID, key)
		if errors.Is(err, ErrNotFound) {
			continue // deleted after listing; the next pass prunes it
		}
		if err != nil {
			return ReplicaManifest{}, err
		}
		relative := strings.TrimPrefix(key, prefix)
		sourceSet[key] = true
		entry := ReplicaEntry{Key: relative, SHA256: digestHex(body), Size: int64(len(body))}
		source = append(source, entry)
		_, existing, err := getWithRetry(r.Replica, tenantID, key)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return ReplicaManifest{}, err
		}
		if err == nil && digestHex(existing) == entry.SHA256 {
			continue
		}
		encryption := ref.Encryption
		if encryption != "AES256" && encryption != "aws:kms" {
			encryption = "AES256"
		}
		if err := retry(func() error {
			return r.Replica.Put(ObjectRef{TenantID: tenantID, Key: relative, SHA256: entry.SHA256, Size: entry.Size, Encryption: encryption}, body)
		}); err != nil {
			return ReplicaManifest{}, err
		}
		copied++
	}
	replicaKeys, err := listWithRetry(ctx, r.Replica, tenantID)
	if err != nil {
		return ReplicaManifest{}, err
	}
	pruned := 0
	for _, key := range replicaKeys {
		if sourceSet[key] {
			continue
		}
		if err := retry(func() error {
			if err := r.Replica.Delete(tenantID, key); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			return nil
		}); err != nil {
			return ReplicaManifest{}, err
		}
		pruned++
	}
	// Verify from the replica's own bytes, not from what was sent.
	verifyKeys, err := listWithRetry(ctx, r.Replica, tenantID)
	if err != nil {
		return ReplicaManifest{}, err
	}
	var replica []ReplicaEntry
	for _, key := range verifyKeys {
		_, body, err := getWithRetry(r.Replica, tenantID, key)
		if err != nil {
			return ReplicaManifest{}, ErrReplicaDigestMismatch
		}
		replica = append(replica, ReplicaEntry{Key: strings.TrimPrefix(key, prefix), SHA256: digestHex(body), Size: int64(len(body))})
	}
	digest := ManifestDigest(source)
	if ManifestDigest(replica) != digest {
		return ReplicaManifest{}, ErrReplicaDigestMismatch
	}
	sort.Slice(source, func(i, j int) bool { return source[i].Key < source[j].Key })
	if source == nil {
		source = []ReplicaEntry{}
	}
	completed := r.clock()
	manifest := ReplicaManifest{
		Schema: "ObjectStoreReplicaManifestV1", TenantID: tenantID, Enabled: true,
		Src: r.SourceName, Dst: r.ReplicaName, Digest: digest,
		RPOSeconds: int64(math.Ceil(completed.Sub(started).Seconds())),
		Objects:    len(source), Copied: copied, Pruned: pruned,
		StartedAt: started, CompletedAt: completed, Entries: source,
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return ReplicaManifest{}, err
	}
	if err := retry(func() error {
		return r.Replica.Put(ObjectRef{TenantID: tenantID, Key: ReplicaManifestKey, SHA256: digestHex(raw), Size: int64(len(raw)), Encryption: "AES256"}, raw)
	}); err != nil {
		return ReplicaManifest{}, err
	}
	return manifest, nil
}

// retry repeats an idempotent operation a bounded number of times.
func retry(op func() error) error {
	var err error
	for attempt := 0; attempt < maxReplicaAttempts; attempt++ {
		if err = op(); err == nil {
			return nil
		}
	}
	return err
}

// listWithRetry lists a tenant prefix, dropping the reserved manifest prefix and any key
// outside the tenant (a store must never widen what replication touches).
func listWithRetry(ctx context.Context, store ListingStore, tenantID string) ([]string, error) {
	var keys []string
	err := retry(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var err error
		keys, err = store.ListTenant(tenantID)
		return err
	})
	if err != nil {
		return nil, err
	}
	prefix := "tenants/" + tenantID + "/"
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if strings.HasPrefix(key, prefix) && !strings.HasPrefix(key, prefix+replicaReserved) {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out, nil
}

func getWithRetry(store ListingStore, tenantID, key string) (ObjectRef, []byte, error) {
	var ref ObjectRef
	var body []byte
	missing := false
	err := retry(func() error {
		var err error
		ref, body, err = store.Get(tenantID, key)
		missing = errors.Is(err, ErrNotFound)
		if missing {
			return nil
		}
		return err
	})
	if err != nil {
		return ObjectRef{}, nil, err
	}
	if missing {
		return ObjectRef{}, nil, ErrNotFound
	}
	if len(body) >= maxReplicaObject {
		return ObjectRef{}, nil, ErrReplicaObjectTooLarge
	}
	return ref, body, nil
}

// ListTenant returns every key under tenants/<tenantID>/ (S3 ListObjectsV2, paginated).
// Keys outside the prefix in a response are dropped.
func (s *Store) ListTenant(tenantID string) ([]string, error) {
	if !canonicalTenantID(tenantID) {
		return nil, fmt.Errorf("object key rejected")
	}
	prefix := "tenants/" + tenantID + "/"
	var keys []string
	token := ""
	for page := 0; page < 10000; page++ {
		params := map[string]string{"list-type": "2", "prefix": prefix, "max-keys": "1000"}
		if token != "" {
			params["continuation-token"] = token
		}
		response, err := s.doQuery(http.MethodGet, params)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
		response.Body.Close()
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("object store rejected")
		}
		var result struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
		}
		if err := xml.Unmarshal(raw, &result); err != nil {
			return nil, fmt.Errorf("object store rejected")
		}
		for _, c := range result.Contents {
			if strings.HasPrefix(c.Key, prefix) {
				keys = append(keys, c.Key)
			}
		}
		if !result.IsTruncated {
			return keys, nil
		}
		if result.NextContinuationToken == "" || result.NextContinuationToken == token {
			return nil, fmt.Errorf("object store rejected")
		}
		token = result.NextContinuationToken
	}
	return nil, fmt.Errorf("object store rejected")
}

// Delete removes one object under the caller's tenant prefix; a foreign or malformed key
// is ErrNotFound without a request. Deleting an absent object succeeds (S3 semantics).
func (s *Store) Delete(tenantID, key string) error {
	if !canonicalTenantID(tenantID) || !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return ErrNotFound
	}
	if _, err := normalizeRelative(strings.TrimPrefix(key, "tenants/"+tenantID+"/")); err != nil {
		return ErrNotFound
	}
	response, err := s.do(http.MethodDelete, key, nil, nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusOK {
		return fmt.Errorf("object store rejected")
	}
	return nil
}

// doQuery sends a SigV4-signed bucket-level request with a canonical query string.
func (s *Store) doQuery(method string, params map[string]string) (*http.Response, error) {
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	pairs := make([]string, 0, len(names))
	for _, name := range names {
		pairs = append(pairs, awsEscape(name)+"="+awsEscape(params[name]))
	}
	query := strings.Join(pairs, "&")
	target := s.objectURL("")
	target.RawQuery = query
	request, err := http.NewRequest(method, target.String(), nil)
	if err != nil {
		return nil, err
	}
	amzDate := s.now().UTC().Format("20060102T150405Z")
	payload := digestHex(nil)
	headers := map[string]string{"host": target.Host, "x-amz-content-sha256": payload, "x-amz-date": amzDate}
	request.Header.Set("Authorization", s.authorization(method, target.EscapedPath(), query, headers, payload, amzDate))
	request.Header.Set("x-amz-content-sha256", payload)
	request.Header.Set("x-amz-date", amzDate)
	return s.client.Do(request)
}

func digestHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
