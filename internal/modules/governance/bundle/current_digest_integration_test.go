//go:build integration

package bundle

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestCurrentPolicyDigest against PostgreSQL 18.6 with the real migrations
// and the RLS-bound app role: the tenant's current published policy digest is the highest
// version of its single bundle_id; none is ErrNotFound; two bundle_ids are ErrConflict; another
// tenant's bundles are invisible.
func TestCurrentPolicyDigest(t *testing.T) {
	fx := startPostgres(t)
	const (
		tenantNone  = "01999999-0000-7000-8000-000000000a01"
		tenantOne   = "01999999-0000-7000-8000-000000000a02"
		tenantTwo   = "01999999-0000-7000-8000-000000000a03"
		bundleOther = "01999999-0000-7000-8000-00000000b002"
		tenantStale = "01999999-0000-7000-8000-000000000a04"
		tenantLapse = "01999999-0000-7000-8000-000000000a05"
	)
	seedExpiring := func(tenant, bundle string, version int, digit, expires string) {
		t.Helper()
		id := "01999999-0000-7000-8000-0000000c" + tenant[len(tenant)-2:] + bundle[len(bundle)-1:] + string(rune('0'+version))
		if _, err := fx.admin.Exec(`INSERT INTO policy_bundles (id, tenant_id, bundle_id, version, digest, manifest_sha256, not_before, expires_at,
			entitlements, policy_paths, signing_key_id, signature, object_key, published_by, idempotency_key, request_sha256, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, now() - interval '1 hour', now() + $9::interval, '{agp.core}', '{policies/x.rego}', 'bundle-2026a', 'sig',
			$7, $2, $8, $6, now())`,
			id, tenant, bundle, version, "sha256:"+strings.Repeat(digit, 64), strings.Repeat("e", 64),
			"bundles/"+tenant+"/"+bundle+"/"+strconv.Itoa(version)+".tar.zst", "seed-"+id, expires); err != nil {
			t.Fatalf("seed %s %s v%d: %v", tenant, bundle, version, err)
		}
	}
	seed := func(tenant, bundle string, version int, digit string) {
		t.Helper()
		seedExpiring(tenant, bundle, version, digit, "1 day")
	}
	seed(tenantOne, bundleID, 1, "1")
	seed(tenantOne, bundleID, 3, "3")
	seed(tenantOne, bundleID, 2, "2")
	seed(tenantTwo, bundleID, 1, "4")
	seed(tenantTwo, bundleOther, 1, "5")
	// tenantStale's highest version has expired while a lower one is still valid.
	seedExpiring(tenantStale, bundleID, 1, "6", "1 day")
	seedExpiring(tenantStale, bundleID, 2, "7", "-1 minute")
	// tenantLapse's only version has expired.
	seedExpiring(tenantLapse, bundleID, 1, "8", "-1 second")
	svc := NewService(fx.app)
	digest := func(tenant string) (string, error) {
		ctx, err := tenancy.WithTenant(context.Background(), tenant)
		if err != nil {
			t.Fatal(err)
		}
		return svc.CurrentPolicyDigest(ctx)
	}
	t.Run("none", func(t *testing.T) {
		if got, err := digest(tenantNone); !errors.Is(err, ErrNotFound) || got != "" {
			t.Fatalf("no bundle = %q, %v", got, err)
		}
	})
	t.Run("highest_version", func(t *testing.T) {
		if got, err := digest(tenantOne); err != nil || got != "sha256:"+strings.Repeat("3", 64) {
			t.Fatalf("current = %q, %v", got, err)
		}
	})
	t.Run("expired_highest_refuses_and_does_not_fall_back", func(t *testing.T) {
		// The spec rule is "the highest version" with no fall-back clause, and the security lead
		// decided to refuse: the valid lower version is not picked either.
		if got, err := digest(tenantStale); !errors.Is(err, ErrBundleExpired) || got != "" {
			t.Fatalf("expired highest = %q, %v", got, err)
		}
		if got, err := digest(tenantLapse); !errors.Is(err, ErrBundleExpired) || got != "" {
			t.Fatalf("only version expired = %q, %v", got, err)
		}
	})
	t.Run("ambiguous", func(t *testing.T) {
		if got, err := digest(tenantTwo); !errors.Is(err, ErrConflict) || got != "" {
			t.Fatalf("two bundle ids = %q, %v", got, err)
		}
	})
	t.Run("other_tenant", func(t *testing.T) {
		// tenantNone sees neither tenantOne's nor tenantTwo's rows (RLS), and tenantOne's answer
		// is not influenced by tenantTwo's second bundle_id.
		if got, err := digest(tenantNone); !errors.Is(err, ErrNotFound) {
			t.Fatalf("foreign bundles visible: %q, %v", got, err)
		}
		if got, err := digest(tenantOne); err != nil || got != "sha256:"+strings.Repeat("3", 64) {
			t.Fatalf("tenant digest mixed with another tenant's: %q, %v", got, err)
		}
	})
}
