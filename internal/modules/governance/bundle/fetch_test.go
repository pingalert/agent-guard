package bundle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	policybundle "github.com/pingalert/agent-guard/internal/shared/bundle"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// fetch route unit tests (no database): the current-version lookup is replaced
// by an RLS-like in-memory table keyed by the tenant bound to the context (the data-plane
// listener binds it from the client certificate); the database path is in
// fetch_integration_test.go.

// prefixObjects enforces the P0 key shape like object.Store.Get: reads must use the full
// tenants/<tenant>/ key (the bug class).
type prefixObjects struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (p *prefixObjects) Put(ref object.ObjectRef, body []byte) error {
	key, err := object.TenantKey(ref.TenantID, ref.Key)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[key] = bytes.Clone(body)
	return nil
}

func (p *prefixObjects) Get(tenantID, key string) (object.ObjectRef, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, ok := p.m[key]
	if !ok || !strings.HasPrefix(key, "tenants/"+tenantID+"/") {
		return object.ObjectRef{}, nil, object.ErrNotFound
	}
	return object.ObjectRef{TenantID: tenantID, Key: key}, bytes.Clone(body), nil
}

type fetchFixture struct {
	svc                          *Service
	objects                      *prefixObjects
	manifest, signature, archive []byte
	version                      int
}

// newFetchFixture stores one published version (v3) of bundleID for tenant A; tenant B has
// the pack on but no bundle; packOff tenants have agp.hybrid off.
func newFetchFixture(t *testing.T, packOff ...string) *fetchFixture {
	t.Helper()
	s := newSigner(t)
	f := &fetchFixture{objects: &prefixObjects{m: map[string][]byte{}}, archive: []byte("archive-bytes-v3"), version: 3}
	f.manifest = manifestFor(t, tenantA, f.version, f.archive, clock.Add(-hour), clock.Add(hour))
	f.signature = s.sign(t, f.manifest)
	b, err := policybundle.ParseManifest(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	for key, body := range map[string][]byte{b.ObjectKey(): f.archive, b.ManifestKey(): f.manifest, b.SignatureKey(): f.signature} {
		if err := f.objects.Put(object.ObjectRef{TenantID: tenantA, Key: key}, body); err != nil {
			t.Fatal(err)
		}
	}
	msum := sha256.Sum256(f.manifest)
	rows := map[string]map[string]currentBundle{tenantA: {bundleID: {Version: f.version, ManifestSHA256: hex.EncodeToString(msum[:]),
		Digest: b.Digest, Signature: strings.TrimSpace(string(f.signature))}}}
	prev := lookupCurrent
	lookupCurrent = func(ctx context.Context, _ *Service, id string) (currentBundle, error) {
		scope, ok := tenancy.FromContext(ctx)
		if !ok {
			return currentBundle{}, ErrUnavailable
		}
		row, ok := rows[scope.TenantID][id]
		if !ok {
			return currentBundle{}, ErrNotFound // RLS: another tenant's row is invisible
		}
		return row, nil
	}
	t.Cleanup(func() { lookupCurrent = prev })
	f.svc = NewService(nil, WithObjects(f.objects), WithPack(func(ctx context.Context) bool {
		scope, ok := tenancy.FromContext(ctx)
		if !ok {
			return false
		}
		for _, off := range packOff {
			if off == scope.TenantID {
				return false
			}
		}
		return true
	}))
	return f
}

const hour = time.Hour

func fetchAs(t *testing.T, h http.Handler, tenant, path string, header ...string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	if tenant != "" {
		ctx, err := tenancy.WithTenant(req.Context(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		req = req.WithContext(ctx)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// notFoundShape is the 404 body without its per-request id.
func notFoundShape(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d %s, want 404", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	delete(body, "request_id")
	raw, _ := json.Marshal(body)
	return string(raw) + "|" + rec.Header().Get("Content-Type") + "|" + rec.Header().Get("Cache-Control")
}

// TestFetchRouteTenantFromCertificate (spec §1): the current version's exact stored bytes
// for the tenant the data-plane listener bound from the client certificate, with ETag
// (manifest SHA-256) and X-Bundle-Version; a foreign tenant's bundle, an unknown bundle, an
// unknown artifact, no bound tenant and agp.hybrid off are one indistinguishable 404; a
// tenant named anywhere else in the request is ignored; integrity or storage failures 503.
func TestFetchRouteTenantFromCertificate(t *testing.T) {
	f := newFetchFixture(t, tenantB+"-off")
	h := NewFetchHandler(f.svc)
	msum := sha256.Sum256(f.manifest)
	etag := `"` + hex.EncodeToString(msum[:]) + `"`
	base := "/v1/policy-bundles/" + bundleID + "/current/"
	for artifact, want := range map[string][]byte{"manifest": f.manifest, "signature": f.signature, "archive": f.archive} {
		rec := fetchAs(t, h, tenantA, base+artifact, "X-Tenant-ID", tenantB)
		if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), want) {
			t.Fatalf("%s: %d %q", artifact, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("ETag") != etag || rec.Header().Get("X-Bundle-Version") != "3" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s headers %v", artifact, rec.Header())
		}
	}

	want := notFoundShape(t, fetchAs(t, h, tenantB, base+"manifest"))
	offFixture := newFetchFixture(t, tenantA)
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"foreign tenant":    fetchAs(t, h, tenantB, base+"archive"),
		"unknown bundle":    fetchAs(t, h, tenantA, "/v1/policy-bundles/01999999-0000-7000-8000-00000000b0ff/current/manifest"),
		"malformed bundle":  fetchAs(t, h, tenantA, "/v1/policy-bundles/not-a-uuid/current/manifest"),
		"unknown artifact":  fetchAs(t, h, tenantA, base+"key"),
		"no bound tenant":   fetchAs(t, h, "", base+"manifest"),
		"pack off":          fetchAs(t, NewFetchHandler(offFixture.svc), tenantA, base+"manifest"),
		"versions path":     fetchAs(t, h, tenantA, "/v1/policy-bundles/"+bundleID+"/versions/3"),
		"publish path":      fetchAs(t, h, tenantA, "/v1/policy-bundles"),
		"trailing artifact": fetchAs(t, h, tenantA, base+"manifest/extra"),
	} {
		if got := notFoundShape(t, rec); got != want {
			t.Fatalf("%s 404 differs: %s vs %s", name, got, want)
		}
	}
	if rec := fetchAs(t, h, tenantA, base+"manifest?tenant_id="+tenantB); rec.Code != http.StatusBadRequest {
		t.Fatalf("query = %d, want 400", rec.Code)
	}

	// Integrity: a stored object that no longer matches the published row is 503, never served.
	b, _ := policybundle.ParseManifest(f.manifest)
	for name, key := range map[string]string{"archive": b.ObjectKey(), "manifest": b.ManifestKey(), "signature": b.SignatureKey()} {
		t.Run("tampered "+name, func(t *testing.T) {
			g := newFetchFixture(t)
			if err := g.objects.Put(object.ObjectRef{TenantID: tenantA, Key: key}, []byte("tampered")); err != nil {
				t.Fatal(err)
			}
			if rec := fetchAs(t, NewFetchHandler(g.svc), tenantA, base+name); rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("tampered %s = %d", name, rec.Code)
			}
		})
	}
	missing := newFetchFixture(t)
	missing.objects.m = map[string][]byte{}
	if rec := fetchAs(t, NewFetchHandler(missing.svc), tenantA, base+"archive"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing object = %d", rec.Code)
	}
	noObjects := NewService(nil, WithPack(func(context.Context) bool { return true }))
	if rec := fetchAs(t, NewFetchHandler(noObjects), tenantA, base+"manifest"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no object store = %d", rec.Code)
	}
	lookupCurrent = func(context.Context, *Service, string) (currentBundle, error) {
		return currentBundle{}, errors.New("db down")
	}
	if rec := fetchAs(t, h, tenantA, base+"manifest"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("lookup failure = %d", rec.Code)
	}
	// The data-plane route is a separate constructor: the human-listener handler never
	// serves it.
	if rec := fetchAs(t, NewHandler(f.svc), tenantA, base+"manifest"); rec.Code != http.StatusNotFound {
		t.Fatalf("NewHandler served the fetch route: %d", rec.Code)
	}
}
