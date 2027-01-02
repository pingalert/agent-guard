package main

// The boot seed's failure, retry, skip and warning paths (P0-4), over a Cache on a MemoryStore.

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// seedStore fails SeedIfEmpty from its failAt-th call on (0: never).
type seedStore struct {
	*rolemap.MemoryStore
	mu     sync.Mutex
	calls  int
	failAt int
}

func (s *seedStore) SeedIfEmpty(ctx context.Context, tenantID string, doc rolemap.Document) (bool, error) {
	s.mu.Lock()
	s.calls++
	fail := s.failAt > 0 && s.calls >= s.failAt
	s.mu.Unlock()
	if fail {
		return false, rolemap.ErrUnavailable
	}
	return s.MemoryStore.SeedIfEmpty(ctx, tenantID, doc)
}

const (
	seedTenantC = "01900000-0000-7000-8000-00000000000c"
	seedTenantD = "01900000-0000-7000-8000-00000000000d"
)

// TestSeedRoleMappingsFailsClosed: a failure stops the boot with an error that names the variable and no tenant; a
// rerun seeds only what is missing; an id that is not a UUIDv7 is skipped and counted; a seed without admin (and
// without a bootstrap group), or without a change-approver group, is written and warned about once.
func TestSeedRoleMappingsFailsClosed(t *testing.T) {
	ctx := context.Background()
	admins := rolemap.Document{Groups: map[string]string{"admins": "admin", "ops": "operator"}}
	tenants := []string{tenantA, tenantB, seedTenantC, seedTenantD}
	boot := func(store rolemap.Store, seed rolemap.Document, noAdmin bool, list func(context.Context) ([]string, error)) (*bytes.Buffer, error) {
		var buf bytes.Buffer
		d := &deps{cfg: config{roleMapSeed: &seed, roleMapSeedNoAdmin: noAdmin, roleMapSeedNoChecker: !mapsRole(seed, checkerRole)},
			roleMaps: rolemap.NewCache(store, "", rolemap.CacheTTL, nil), tenantIDs: list}
		return &buf, d.seedRoleMappings(ctx, slog.New(slog.NewJSONHandler(&buf, nil)))
	}
	listed := func(ids ...string) func(context.Context) ([]string, error) {
		return func(context.Context) ([]string, error) { return ids, nil }
	}
	refused := func(step string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "CONTROL_API_ROLE_MAP_FILE") {
			t.Fatalf("%s: %v, want a boot error naming CONTROL_API_ROLE_MAP_FILE", step, err)
		}
		for _, id := range tenants {
			if strings.Contains(err.Error(), id) {
				t.Fatalf("%s: the boot error carries a tenant id: %v", step, err)
			}
		}
	}

	// (a) The tenant list fails.
	_, err := boot(rolemap.NewMemoryStore(""), admins, false, func(context.Context) ([]string, error) { return nil, errors.New("down") })
	refused("tenants unavailable", err)

	// (b) The store is down.
	down := rolemap.NewMemoryStore("")
	down.Fail = rolemap.ErrUnavailable
	_, err = boot(down, admins, false, listed(tenants...))
	refused("store down", err)

	// (c) The store fails on the third tenant; the rerun seeds the rest, each tenant exactly once.
	mem := rolemap.NewMemoryStore("")
	_, err = boot(&seedStore{MemoryStore: mem, failAt: 3}, admins, false, listed(tenants...))
	refused("failure on the third tenant", err)
	if _, err = boot(&seedStore{MemoryStore: mem}, admins, false, listed(tenants...)); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	for _, id := range tenants {
		if h, err := mem.History(ctx, id, 10, 0); err != nil || len(h) != 1 || h[0].Source != rolemap.SourceSeed {
			t.Fatalf("tenant %s after the rerun: %d revisions (%v), want one seed", id, len(h), err)
		}
	}

	// (d) An id that is not a UUIDv7 is skipped and counted; the others are seeded.
	skip := rolemap.NewMemoryStore("")
	logs, err := boot(skip, admins, false, listed("tenant-not-a-uuid", tenantA))
	if err != nil || !strings.Contains(logs.String(), `"msg":"role_mapping.seed_skipped"`) || !strings.Contains(logs.String(), `"tenants":1`) {
		t.Fatalf("non-UUIDv7 tenant: %v, logs %s", err, logs)
	}
	if _, found, _ := skip.Latest(ctx, "tenant-not-a-uuid"); found {
		t.Fatal("a non-UUIDv7 tenant was seeded")
	}
	if _, found, _ := skip.Latest(ctx, tenantA); !found {
		t.Fatal("the valid tenant beside it was not seeded")
	}

	// (e) A seed without admin and no bootstrap group: written, and warned about once, without ids.
	bare := rolemap.NewMemoryStore("")
	logs, err = boot(bare, rolemap.Document{Groups: map[string]string{"ops": "operator"}}, true, listed(tenantA, tenantB))
	if err != nil || strings.Count(logs.String(), `"msg":"role_mapping.seed_no_admin"`) != 1 || strings.Contains(logs.String(), tenantA) {
		t.Fatalf("seed without admin: %v, logs %s", err, logs)
	}
	if _, found, _ := bare.Latest(ctx, tenantB); !found {
		t.Fatal("the seed without admin was not written")
	}
	if logs, _ = boot(rolemap.NewMemoryStore(""), admins, false, listed(tenantA)); strings.Contains(logs.String(), "seed_no_admin") {
		t.Fatalf("a seed with an admin warned: %s", logs)
	}

	// (f) A seed that maps no group to change-approver: written, and warned about once, without ids; a seed with a
	// change-approver group logs no such line.
	noChecker := rolemap.NewMemoryStore("")
	logs, err = boot(noChecker, admins, false, listed(tenantA, tenantB))
	if err != nil || strings.Count(logs.String(), `"msg":"role_mapping.seed_no_checker"`) != 1 || strings.Contains(logs.String(), tenantA) {
		t.Fatalf("seed without a change-approver: %v, logs %s", err, logs)
	}
	if _, found, _ := noChecker.Latest(ctx, tenantB); !found {
		t.Fatal("the seed without a change-approver was not written")
	}
	withChecker := rolemap.Document{Groups: map[string]string{"admins": "admin", "approvers": "change-approver"}}
	if logs, _ = boot(rolemap.NewMemoryStore(""), withChecker, false, listed(tenantA)); strings.Contains(logs.String(), "seed_no_checker") {
		t.Fatalf("a seed with a change-approver warned: %s", logs)
	}
}
