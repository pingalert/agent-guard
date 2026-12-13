package kill

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// GET /v1/kill/snapshot on the data-plane mTLS listener.

type mapSource struct {
	mu    sync.Mutex
	items map[string][]byte
	err   error
	calls []string
}

func (m *mapSource) Fetch(_ context.Context, tenant string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, tenant)
	if m.err != nil {
		return nil, m.err
	}
	raw, ok := m.items[tenant]
	if !ok {
		return nil, ErrNotPublished
	}
	return raw, nil
}

func snapshotAs(t *testing.T, h http.Handler, tenant, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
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

// TestKillSnapshotRoute (spec §1): the bound tenant's signed snapshot bytes exactly as the
// source holds them (never re-signed or re-encoded); no snapshot, a source error, an
// oversized value or no source is 503; no bound tenant or another path is 404; a query is
// 400; the tenant comes only from the context, never the request.
func TestKillSnapshotRoute(t *testing.T) {
	stored := []byte(`{"schema":"ent-harness.kill.snapshot.v1","tenant_id":"` + tenantA + `","signature":"exact bytes, not re-encoded"}`)
	src := &mapSource{items: map[string][]byte{tenantA: stored}}
	h := NewSnapshotHandler(src)
	rec := snapshotAs(t, h, tenantA, "/v1/kill/snapshot")
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), stored) {
		t.Fatalf("snapshot = %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers %v", rec.Header())
	}
	if got := snapshotAs(t, h, tenantB, "/v1/kill/snapshot"); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("no snapshot for B = %d", got.Code)
	}
	if last := src.calls[len(src.calls)-1]; last != tenantB {
		t.Fatalf("source read for %s, want the bound tenant", last)
	}
	for name, c := range map[string]struct {
		h      http.Handler
		tenant string
		target string
		status int
	}{
		"source error":    {NewSnapshotHandler(&mapSource{err: errors.New("valkey down")}), tenantA, "/v1/kill/snapshot", 503},
		"store error":     {NewSnapshotHandler(&mapSource{err: ErrStoreUnavailable}), tenantA, "/v1/kill/snapshot", 503},
		"oversized":       {NewSnapshotHandler(&mapSource{items: map[string][]byte{tenantA: make([]byte, maxSnapshotBytes+1)}}), tenantA, "/v1/kill/snapshot", 503},
		"empty":           {NewSnapshotHandler(&mapSource{items: map[string][]byte{tenantA: {}}}), tenantA, "/v1/kill/snapshot", 503},
		"nil source":      {NewSnapshotHandler(nil), tenantA, "/v1/kill/snapshot", 503},
		"no bound tenant": {h, "", "/v1/kill/snapshot", 404},
		"other path":      {h, tenantA, "/v1/kill/snapshot/" + tenantB, 404},
		"query tenant":    {h, tenantA, "/v1/kill/snapshot?tenant_id=" + tenantB, 400},
	} {
		if got := snapshotAs(t, c.h, c.tenant, c.target); got.Code != c.status {
			t.Fatalf("%s = %d %s, want %d", name, got.Code, got.Body.String(), c.status)
		}
	}
	post := httptest.NewRequest(http.MethodPost, "/v1/kill/snapshot", nil)
	ctx, _ := tenancy.WithTenant(post.Context(), tenantA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, post.WithContext(ctx))
	if rec.Code == 200 {
		t.Fatal("POST served the snapshot")
	}
}
