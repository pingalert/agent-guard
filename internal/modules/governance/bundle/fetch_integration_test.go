//go:build integration

package bundle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestFetchRouteIntegration: PostgreSQL 18.6 with the real migrations, the
// RLS-bound app role and an object store enforcing the tenant key prefix. Bundles published
// through Publish are served by NewFetchHandler: "current" is the tenant's highest version,
// the bytes are the stored ones, and another tenant (RLS hides the row), an unknown bundle and
// the pack off are the same 404. Nothing on this route writes.
func TestFetchRouteIntegration(t *testing.T) {
	fx := startPostgres(t)
	trusted := newSigner(t)
	objects := &prefixObjects{m: map[string][]byte{}}
	packOn := map[string]bool{tenantA: true, tenantB: true}
	svc := NewService(fx.app, WithClock(func() time.Time { return clock }), WithObjects(objects),
		WithSecrets(secrets.NewLocalStub(map[string][]byte{SecretPrefix + "bundle-2026a": trusted.pem})),
		WithPack(func(ctx context.Context) bool {
			scope, ok := tenancy.FromContext(ctx)
			return ok && packOn[scope.TenantID]
		}))
	var latest input
	for v := 1; v <= 2; v++ {
		latest = signedInput(t, trusted, tenantA, v)
		if _, err := svc.Publish(actorCtx(t, tenantA, "admin", "fetch-it-v"+string(rune('0'+v))), latest.publishInput()); err != nil {
			t.Fatalf("publish v%d: %v", v, err)
		}
	}
	h := NewFetchHandler(svc)
	base := "/v1/policy-bundles/" + bundleID + "/current/"
	msum := sha256.Sum256(latest.manifest)
	for artifact, want := range map[string][]byte{"manifest": latest.manifest, "signature": latest.signature, "archive": latest.archive} {
		rec := fetchAs(t, h, tenantA, base+artifact)
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want) {
			t.Fatalf("%s: %d %q", artifact, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Bundle-Version") != "2" || rec.Header().Get("ETag") != `"`+hex.EncodeToString(msum[:])+`"` {
			t.Fatalf("%s headers %v", artifact, rec.Header())
		}
	}
	unknown := notFoundShape(t, fetchAs(t, h, tenantA, "/v1/policy-bundles/01999999-0000-7000-8000-00000000b0ff/current/manifest"))
	if got := notFoundShape(t, fetchAs(t, h, tenantB, base+"manifest")); got != unknown {
		t.Fatalf("foreign tenant 404 %s differs from unknown %s", got, unknown)
	}
	packOn[tenantA] = false
	if got := notFoundShape(t, fetchAs(t, h, tenantA, base+"manifest")); got != unknown {
		t.Fatalf("pack off 404 %s differs from unknown %s", got, unknown)
	}
	packOn[tenantA] = true
	var rows int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM policy_bundles`).Scan(&rows); err != nil || rows != 2 {
		t.Fatalf("rows = %d (%v)", rows, err)
	}
	// A published row whose stored object disagrees is never served (503).
	b := signedInput(t, trusted, tenantA, 3)
	if _, err := svc.Publish(actorCtx(t, tenantA, "admin", "fetch-it-v3"), b.publishInput()); err != nil {
		t.Fatal(err)
	}
	key := "tenants/" + tenantA + "/bundles/" + tenantA + "/" + bundleID + "/3.tar.zst"
	objects.mu.Lock()
	objects.m[key] = []byte("swapped")
	objects.mu.Unlock()
	if rec := fetchAs(t, h, tenantA, base+"archive"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("swapped archive = %d", rec.Code)
	}
}
