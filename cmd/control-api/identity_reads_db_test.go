package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

// readsFixture inserts, as the owner: tenantA's active user user(1), inactive user user(2), active groups
// group(1) "ops" and group(3) "Admins" holding user(1), inactive group(2) holding user(1), active group(4) holding
// nobody; tenantB's active user user(9) and active group group(9) whose members (crafted, cross-tenant) hold user(1).
func readsFixture(t *testing.T, admin *sql.DB) (user, group func(int) string) {
	t.Helper()
	user = func(n int) string { return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-00000000f1%02x", n) }
	group = func(n int) string { return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-00000000f2%02x", n) }
	insert := func(tenant, id, kind, userName, name string, active bool, members ...string) {
		t.Helper()
		if members == nil {
			members = []string{}
		}
		if _, err := admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active, members)
			VALUES ($1, $2, $7, $3, $4, $5, $6, $8::uuid[])`, id, tenant, kind, userName, name, active, "ext-"+id, pq.Array(members)); err != nil {
			t.Fatal(err)
		}
	}
	insert(tenantA, user(1), "user", "avery", "Avery Stone", true)
	insert(tenantA, user(2), "user", "gone", "Gone Person", false)
	insert(tenantA, group(1), "group", "", "ops", true, user(1))
	insert(tenantA, group(2), "group", "", "Retired", false, user(1))
	insert(tenantA, group(3), "group", "", "Admins", true, user(1), user(2))
	insert(tenantA, group(4), "group", "", "Empty", true)
	insert(tenantB, user(9), "user", "other", "Other Tenant", true)
	insert(tenantB, group(9), "group", "", "Other tenant group", true, user(1), user(9))
	return user, group
}

func scopeOf(t *testing.T, tenant string) (context.Context, tenancy.Scope) {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	scope, _ := tenancy.FromContext(ctx)
	return ctx, scope
}

// TestGroupsOfIsTenantScoped proves the person read's SQL against a real Postgres (one container, every migration
// applied), in four parts run in order:
//   - groups: GroupsOf returns the tenant's active groups holding the user, by display name (byte order), never an
//     inactive group or another tenant's group whose members name the user;
//   - person: Person finds the tenant's active user only, not an inactive user, a group or another tenant's user;
//   - read failures: a closed pool, a context with no tenant and a scope that is not a UUID are ErrUnavailable with
//     no result, never "not found" or an empty list;
//   - limit: a user in exactly MaxPersonGroups active groups gets them all; one more is ErrTooManyGroups (last: it
//     adds rows).
//
// groups and person hold both as tenancy_app (forced row-level security) and as the owner, a superuser whom
// row-level security does not bind, so the explicit tenant predicate is proved on its own; and as tenancy_app the
// reads see rows only through BindTx. It needs Docker and is skipped under -short.
func TestGroupsOfIsTenantScoped(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker: Postgres testcontainer")
	}
	admin, appDSN, app := cxPostgres(t)
	user, group := readsFixture(t, admin)
	ctxA, scopeA := scopeOf(t, tenantA)
	ctxB, scopeB := scopeOf(t, tenantB)
	pools := []struct {
		name string
		db   *sql.DB
	}{{"tenancy_app", app}, {"owner", admin}}

	t.Run("groups", func(t *testing.T) {
		for _, pool := range pools {
			svc := directory.NewService(pool.db)
			groups, err := svc.GroupsOf(ctxA, scopeA, user(1))
			if err != nil || fmt.Sprint(groups) != fmt.Sprint([]directory.Person{{PrincipalID: group(3), DisplayName: "Admins"}, {PrincipalID: group(1), DisplayName: "ops"}}) {
				t.Fatalf("%s: tenantA groups of user 1 = %v %v, want Admins and ops only", pool.name, groups, err)
			}
			if groups, err = svc.GroupsOf(ctxB, scopeB, user(9)); err != nil || len(groups) != 1 || groups[0].PrincipalID != group(9) {
				t.Fatalf("%s: tenantB groups of user 9 = %v %v", pool.name, groups, err)
			}
			if groups, err = svc.GroupsOf(ctxB, scopeB, user(1)); err != nil || len(groups) != 1 || groups[0].PrincipalID != group(9) {
				t.Fatalf("%s: tenantB groups naming tenantA's user = %v %v, want tenantB's own group only", pool.name, groups, err)
			}
		}
	})

	t.Run("person", func(t *testing.T) {
		for _, pool := range pools {
			svc := directory.NewService(pool.db)
			p, found, err := svc.Person(ctxA, scopeA, user(1))
			if err != nil || !found || p.PrincipalID != user(1) || p.UserName != "avery" || p.DisplayName != "Avery Stone" {
				t.Fatalf("%s: tenantA user 1 = %+v %v %v", pool.name, p, found, err)
			}
			for _, id := range []string{user(2), group(1), user(9), group(9)} {
				if p, found, err := svc.Person(ctxA, scopeA, id); err != nil || found {
					t.Fatalf("%s: tenantA read of %s = %+v %v %v, want not found", pool.name, id, p, found, err)
				}
			}
		}
	})

	t.Run("read failures", func(t *testing.T) {
		closed, err := sql.Open("postgres", appDSN)
		if err != nil {
			t.Fatal(err)
		}
		_ = closed.Close()
		for _, c := range []struct {
			name  string
			db    *sql.DB
			ctx   context.Context
			scope tenancy.Scope
		}{
			{"begin failure (closed pool)", closed, ctxA, scopeA},
			{"bind failure (no tenant in the context)", app, context.Background(), scopeA},
			{"query failure (scope not a uuid)", app, ctxA, tenancy.Scope{TenantID: "placeholder"}},
		} {
			svc := directory.NewService(c.db)
			if p, found, err := svc.Person(c.ctx, c.scope, user(1)); !errors.Is(err, directory.ErrUnavailable) || found || p != (directory.Person{}) {
				t.Errorf("person %s = %+v %v %v, want ErrUnavailable and no person", c.name, p, found, err)
			}
			if groups, err := svc.GroupsOf(c.ctx, c.scope, user(1)); !errors.Is(err, directory.ErrUnavailable) || groups != nil {
				t.Errorf("groups %s = %v %v, want ErrUnavailable and no groups", c.name, groups, err)
			}
		}
	})

	t.Run("limit", func(t *testing.T) {
		if _, err := admin.Exec(`INSERT INTO principals (id, tenant_id, external_id, kind, display_name, active, members)
			SELECT gen_random_uuid(), $1::uuid, 'bulk-' || g, 'group', 'bulk ' || g, true, ARRAY[$2::uuid]
			FROM generate_series(1, $3::int) g`, tenantA, user(2), directory.MaxPersonGroups-1); err != nil {
			t.Fatal(err)
		}
		svc := directory.NewService(app)
		// user 2 is in group 3 and the bulk groups: exactly MaxPersonGroups.
		groups, err := svc.GroupsOf(ctxA, scopeA, user(2))
		if err != nil || len(groups) != directory.MaxPersonGroups {
			t.Fatalf("groups at the limit = %d %v, want %d", len(groups), err, directory.MaxPersonGroups)
		}
		if _, err := admin.Exec(`UPDATE principals SET members = members || $1::uuid WHERE id = $2`, user(2), group(1)); err != nil {
			t.Fatal(err)
		}
		if groups, err = svc.GroupsOf(ctxA, scopeA, user(2)); !errors.Is(err, directory.ErrTooManyGroups) {
			t.Fatalf("groups over the limit = %d %v, want ErrTooManyGroups", len(groups), err)
		}
	})
}
