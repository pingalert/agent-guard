package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// VersionOwner denies before the database: pack off is 404, a missing tenant scope is 401
// and a malformed version id is 404, none of them reaching Postgres.
func TestVersionOwnerDeniesBeforeDatabase(t *testing.T) {
	before := touchedDB.Load()
	if _, err := unitService(t, false).VersionOwner(unitContext(t, "admin"), "01999999-0000-7000-8000-0000000000c1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pack-off owner = %v, want not found", err)
	}
	enabled := unitService(t, true)
	if _, err := enabled.VersionOwner(context.Background(), "01999999-0000-7000-8000-0000000000c1"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unscoped owner = %v, want unauthenticated", err)
	}
	for _, bad := range []string{"", "not-a-uuid", "01999999-0000-4000-8000-0000000000c1", "01999999-0000-7000-8000-0000000000C1"} {
		if _, err := enabled.VersionOwner(unitContext(t, "admin"), types.AgentVersionID(bad)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("owner of %q = %v, want not found", bad, err)
		}
	}
	if touchedDB.Load() != before {
		t.Fatal("a denied owner lookup reached the database")
	}
}
