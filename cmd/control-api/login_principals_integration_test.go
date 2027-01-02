//go:build integration

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

// TestRecordedSignInsOverPostgres proves the statements of identity.PostgresLogins and directory.Names against a real
// Postgres, as tenancy_app (forced row-level security): of many first sign-ins at once one principal stands and all of
// them get it; the person is named through it; and as the owner, whom row-level security does not bind, the explicit
// tenant predicates alone keep another tenant's person with the same subject apart.
func TestRecordedSignInsOverPostgres(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx := context.Background()
	id := func(n int) string { return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-00000000e6%02x", n) }
	for _, p := range [][4]string{{id(1), tenantA, "ruth", "Ruth Placeholder"}, {id(2), tenantB, "zoe", "Zoe Foreign"}} {
		if _, err := admin.ExecContext(ctx, `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active)
			VALUES ($1, $2, $3, 'user', $4, $5, true)`, p[0], p[1], personSubject, p[2], p[3]); err != nil {
			t.Fatal(err)
		}
	}
	logins := identity.NewPostgresLogins(app)
	login := identity.LoginIdentity{TenantID: tenantA, Protocol: "oidc", Issuer: personIssuer, Subject: personSubject}
	const signIns = 8
	got, errs := make([]string, signIns), make([]error, signIns)
	var all sync.WaitGroup
	for i := range signIns {
		all.Add(1)
		go func() {
			defer all.Done()
			got[i], errs[i] = logins.Record(ctx, login, id(16+i))
		}()
	}
	all.Wait()
	for i := range signIns {
		if errs[i] != nil || got[i] != got[0] {
			t.Fatalf("sign-in %d acts as %s (%v), the first as %s", i, got[i], errs[i], got[0])
		}
	}
	other := login
	other.TenantID = tenantB
	if foreign, err := logins.Record(ctx, other, id(64)); err != nil || foreign != id(64) {
		t.Fatalf("tenant B's sign-in acts as %s (%v), want its own principal", foreign, err)
	}
	if recorded, found, err := identity.NewPostgresLogins(admin).Recorded(ctx, tenantA, personIssuer, personSubject); err != nil || !found || recorded != got[0] {
		t.Fatalf("recorded %s %t (%v), want %s", recorded, found, err, got[0])
	}
	// Another person signs in with Ruth's user name before the directory knows them: the record names Ruth's entry, and
	// the person is not shown under Ruth's name.
	holder := identity.LoginIdentity{TenantID: tenantA, Protocol: "oidc", Issuer: "https://other-idp.example", Subject: "holder", UserName: "ruth"}
	if _, err := logins.Record(ctx, holder, id(65)); err != nil {
		t.Fatal(err)
	}
	var entry string
	if err := admin.QueryRowContext(ctx, `SELECT directory_id::text FROM login_principals WHERE subject = 'holder'`).Scan(&entry); err != nil || entry != id(1) {
		t.Fatalf("the sign-in by user name belongs to %s (%v), want %s", entry, err, id(1))
	}
	bound, err := tenancy.WithTenant(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := admin.BeginTx(bound, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	names, err := directory.Names(bound, tx, tenantA, []string{got[0], id(1), id(2), id(64), id(65)})
	if err != nil || len(names) != 2 || names[got[0]] != "Ruth Placeholder" || names[id(1)] != "Ruth Placeholder" {
		t.Fatalf("names %v (%v), want Ruth Placeholder for the sign-in and the entry only", names, err)
	}
}

// TestSignInRecordStaysInItsTenant: as tenancy_app, the role control-api uses, a transaction bound to one tenant can
// record a sign-in for that tenant and for no other.
func TestSignInRecordStaysInItsTenant(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	insert := func(tenant string) error {
		t.Helper()
		tx, err := app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err = tenancy.BindTx(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO login_principals (tenant_id, issuer, subject, protocol, principal_id)
			VALUES ($1, $2, $3, 'oidc', '018f6b2a-7c3e-7a11-9b4d-00000000e901')`, tenant, personIssuer, personSubject); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err = insert(tenantA); err != nil {
		t.Fatalf("a sign-in of the bound tenant: %v", err)
	}
	var state *pq.Error
	if err = insert(tenantB); !errors.As(err, &state) || state.Code != "42501" {
		t.Fatalf("a sign-in recorded for another tenant: %v, want it refused with 42501", err)
	}
	var rows int
	if err = admin.QueryRowContext(ctx, `SELECT count(*) FROM login_principals`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("%d records (%v), want the bound tenant's alone", rows, err)
	}
}

// TestDirectoryEntryOfASignIn proves the statement that finds a sign-in's directory entry, as tenancy_app and as the
// owner, whom row-level security does not bind. Every tenantA case has a tenantB entry that fits as well.
func TestDirectoryEntryOfASignIn(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx := context.Background()
	n := 0
	id := func() string { n++; return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-00000000e7%02x", n) }
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	type entry struct {
		external, user string
		active         bool
	}
	seed := func(tenant, kind string, e entry) string {
		t.Helper()
		row := id()
		exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, display_name, active) VALUES ($1, $2, $3, $4, $5, 'Placeholder Name', $6)`,
			row, tenant, e.external, kind, e.user, e.active)
		return row
	}
	const subject, user = "sub-1", "ruth@corp.example"
	for _, c := range []struct {
		name    string
		entries []entry
		others  []string // subjects of other recorded sign-ins at the same issuer, or at the one before a space
		user    string
		want    int // the index of the entry, -1 for none
	}{
		{"the external id is the subject", []entry{{"sub-1", "other", true}, {"x-2", user, true}}, nil, user, 0},
		{"the external id decides although the entry is inactive", []entry{{"sub-1", user, false}, {"x-2", user, true}}, nil, user, 0},
		{"the only user name, in another case", []entry{{"x-1", "Ruth@Corp.example", true}, {"x-2", "sam@corp.example", true}}, nil, user, 0},
		{"the only user name, inactive", []entry{{"x-1", user, false}}, nil, user, 0},
		{"no entry", []entry{{"x-2", "sam@corp.example", true}}, nil, user, -1},
		{"no user name", []entry{{"x-1", user, true}}, nil, "", -1},
		{"two entries with the user name", []entry{{"x-1", user, false}, {"x-2", user, true}}, nil, user, -1},
		{"the user name of another person's entry", []entry{{"sub-9", user, true}}, []string{"sub-9"}, user, -1},
		{"another sign-in that is not the entry's", []entry{{"x-1", user, true}}, []string{"sub-9"}, user, 0},
		{"the entry's subject signed in at another issuer only", []entry{{"sub-9", user, true}}, []string{"https://other-idp.example sub-9"}, user, 0},
	} {
		for pool, db := range map[string]*sql.DB{"tenancy_app": app, "owner": admin} {
			exec(`DELETE FROM login_principals`)
			exec(`DELETE FROM principals`)
			var ids []string
			for _, e := range c.entries {
				ids = append(ids, seed(tenantA, "user", e))
			}
			seed(tenantA, "group", entry{subject, user, true})
			seed(tenantB, "user", entry{subject, user, true})
			for _, other := range append([]string{"x-1"}, c.others...) {
				tenant := tenantA
				if other == "x-1" { // tenant B's sign-in with that subject is nobody's here
					tenant = tenantB
				}
				issuer, subject, elsewhere := strings.Cut(other, " ")
				if !elsewhere {
					issuer, subject = personIssuer, other
				}
				exec(`INSERT INTO login_principals (tenant_id, issuer, subject, protocol, principal_id) VALUES ($1, $2, $3, 'oidc', $4)`, tenant, issuer, subject, id())
			}
			login := identity.LoginIdentity{TenantID: tenantA, Protocol: "oidc", Issuer: personIssuer, Subject: subject, UserName: c.user}
			candidate := id()
			if got, err := identity.NewPostgresLogins(db).Record(ctx, login, candidate); err != nil || got != candidate {
				t.Fatalf("%s as %s: recorded %s (%v)", c.name, pool, got, err)
			}
			want := ""
			if c.want >= 0 {
				want = ids[c.want]
			}
			var got string
			if err := admin.QueryRowContext(ctx, `SELECT coalesce(directory_id::text, '') FROM login_principals WHERE tenant_id = $1 AND subject = $2`,
				tenantA, subject).Scan(&got); err != nil || got != want {
				t.Fatalf("%s as %s: entry %q (%v), want %q", c.name, pool, got, err, want)
			}
		}
	}

	// A record follows the directory at the next sign-in, and only its entry changes. The entry stays
	// while nobody signs in, whatever name the entry has by then: a deprovision can still find this sign-in by it.
	exec(`DELETE FROM login_principals`)
	exec(`DELETE FROM principals`)
	entryID := seed(tenantA, "user", entry{"x-1", user, true})
	logins := identity.NewPostgresLogins(app)
	login := identity.LoginIdentity{TenantID: tenantA, Protocol: "oidc", Issuer: personIssuer, Subject: subject, UserName: user}
	first := id()
	recorded := func(step string, want string) {
		t.Helper()
		var got, principal string
		if err := admin.QueryRowContext(ctx, `SELECT coalesce(directory_id::text, ''), principal_id::text FROM login_principals`).Scan(&got, &principal); err != nil || got != want || principal != first {
			t.Fatalf("%s: entry %q, principal %s (%v), want entry %q and principal %s", step, got, principal, err, want, first)
		}
	}
	signIn := func(userName string) {
		t.Helper()
		login.UserName = userName
		if got, err := logins.Record(ctx, login, id()); err != nil || got != first {
			t.Fatalf("signs in as %s (%v), want %s", got, err, first)
		}
	}
	if _, err := logins.Record(ctx, login, first); err != nil {
		t.Fatal(err)
	}
	recorded("first sign-in", entryID)
	exec(`UPDATE principals SET user_name = 'ruth.new@corp.example', external_id = 'x-7'`)
	recorded("both names changed, no sign-in", entryID)
	signIn("ruth.new@corp.example")
	recorded("sign-in with the new name", entryID)
	next := seed(tenantA, "user", entry{"x-8", user, true})
	signIn(user)
	recorded("the old name belongs to somebody else", next)
	signIn("nobody@corp.example")
	recorded("no entry: the recorded one stays", next)
	signIn("ruth\x00")
	recorded("a user name no entry can hold", next)

	// The usual order of a rename: the provider renames, the person signs in, and only then does SCIM say so. The link
	// to the entry survives, so a deactivation that follows finds this sign-in. A second tenant's row is not touched.
	exec(`DELETE FROM principals WHERE id = $1`, next)
	exec(`UPDATE principals SET user_name = $1, external_id = 'x-7' WHERE id = $2`, user, entryID)
	signIn(user)
	recorded("before the rename", entryID)
	signIn("ruth.renamed@corp.example")
	recorded("renamed at the provider only", entryID)
	exec(`UPDATE principals SET user_name = 'ruth.renamed@corp.example', active = false WHERE id = $1`, entryID)
	recorded("renamed and deactivated through SCIM", entryID)
}

// loginRunbookSQL is the SQL block under a heading of the SCIM runbook, for tenant, as an operator copies it.
func loginRunbookSQL(t *testing.T, heading, tenant string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbooks", "scim-provisioning.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(raw), "\n### "+heading)
	section, _, _ = strings.Cut(section, "\n### ")
	_, block, opens := strings.Cut(section, "```sql\n")
	block, _, closes := strings.Cut(block, "```")
	if !found || !opens || !closes || strings.Contains(section, "```sql\n"+block+"```sql") {
		t.Fatalf("the runbook has no SQL under %q", heading)
	}
	block = strings.NewReplacer("<tenant>", tenant, "<issuer>", personIssuer, "<subject>", personSubject).Replace(block)
	statements := strings.Split(strings.TrimSpace(block), ";")
	return statements[:len(statements)-1]
}

// TestSignInRecordQueriesOfTheRunbook runs the runbook's two repairs of sign-in records, as an owner of the tables who is
// neither a superuser nor bypasses row-level security, and the read as the application role too. The list has the open
// requests of people without a recorded sign-in, in one tenant; the removal takes one tenant's record.
func TestSignInRecordQueriesOfTheRunbook(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx := context.Background()
	id := func(n int) string { return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-00000000e8%02x", n) }
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	change := func(n int, tenant, maker, state, expires string) {
		exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role, state,
			created_at, expires_at, decided_at, idempotency_key, request_sha256)
			VALUES ($1::uuid, $2, 'policy_change', 'change:' || $1::text, '{}', repeat('a', 64), $3, 'admin', $4, now() - interval '2 hours', now() + $5::interval,
			CASE $4 WHEN 'pending' THEN NULL ELSE now() END, $1::text, repeat('c', 64))`, id(n), tenant, maker, state, expires)
	}
	approval := func(n int, tenant, requester string, kind any) {
		exec(`INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id, environment, args_ref,
			args_sha256, risk_score, requester_principal_id, requester_principal_type, created_at, expires_at, idempotency_key, request_sha256)
			VALUES ($1::uuid, $2::uuid, $1::uuid, 'payments.refund.execute', 1, 'refund', $1::uuid, 'staging', 'tenants/' || $2::text || '/hitl/approvals/' || $1::text || '/invocation.json',
			repeat('b', 64), 40, $3, $4, now(), now() + interval '2 hours', $1::text, repeat('c', 64))`, id(n), tenant, requester, kind)
	}
	recorded, replaced, agent := id(1), id(2), id(3)
	for _, tenant := range []string{tenantA, tenantB} {
		if _, err := identity.NewPostgresLogins(app).Record(ctx, identity.LoginIdentity{TenantID: tenant, Protocol: "oidc", Issuer: personIssuer, Subject: personSubject}, recorded); err != nil {
			t.Fatal(err)
		}
	}
	change(16, tenantA, replaced, "pending", "1 hour")
	change(17, tenantA, recorded, "pending", "1 hour")
	change(18, tenantA, replaced, "expired", "1 hour")
	change(19, tenantA, replaced, "pending", "-1 hour")
	change(20, tenantB, replaced, "pending", "1 hour")
	approval(32, tenantA, replaced, "user")
	approval(33, tenantA, replaced, nil)
	approval(34, tenantA, agent, "agent")
	approval(35, tenantA, recorded, "user")
	approval(36, tenantB, replaced, "user")
	exec(`CREATE ROLE ordinary_owner NOLOGIN NOSUPERUSER NOBYPASSRLS`)
	exec(`GRANT USAGE ON SCHEMA public TO ordinary_owner`)
	for _, table := range []string{"sod_change_requests", "hitl_approval_requests", "login_principals"} {
		exec(`ALTER TABLE ` + table + ` OWNER TO ordinary_owner`)
	}
	exec(`GRANT SELECT ON login_principals, sod_change_requests, hitl_approval_requests TO tenancy_app`)
	operator, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer operator.Close()
	run := func(statements []string) (list []string, removed int64) {
		t.Helper()
		for _, statement := range statements {
			if !strings.HasPrefix(strings.TrimSpace(statement), "SELECT") {
				done, err := operator.ExecContext(ctx, statement)
				if err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(strings.TrimSpace(statement), "DELETE") {
					removed, _ = done.RowsAffected()
				}
				continue
			}
			rows, err := operator.QueryContext(ctx, statement)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var what, request, maker, expires string
				if err = rows.Scan(&what, &request, &maker, &expires); err != nil {
					t.Fatal(err)
				}
				list = append(list, what+" "+request+" "+maker)
			}
			if err = rows.Err(); err != nil {
				t.Fatal(err)
			}
		}
		return list, removed
	}
	want := "change request " + id(16) + " " + replaced + ", approval " + id(32) + " " + replaced + ", approval " + id(33) + " " + replaced
	for _, role := range []string{"tenancy_app", "ordinary_owner"} {
		if _, err = operator.ExecContext(ctx, `SET ROLE `+role); err != nil {
			t.Fatal(err)
		}
		if list, _ := run(loginRunbookSQL(t, "A person had two ids", tenantA)); strings.Join(list, ", ") != want {
			t.Fatalf("as %s the open requests of nobody recorded are %q, want %q", role, strings.Join(list, ", "), want)
		}
	}
	if _, removed := run(loginRunbookSQL(t, "The provider gave a subject to another person", tenantA)); removed != 1 {
		t.Fatalf("the removal took %d records, want 1", removed)
	}
	var left string
	if err = admin.QueryRowContext(ctx, `SELECT string_agg(tenant_id::text, ' ') FROM login_principals`).Scan(&left); err != nil || left != tenantB {
		t.Fatalf("the records left are those of %q (%v), want tenant B's", left, err)
	}
}

// TestLoginsOfAnEntry proves the statement that finds an entry's sign-ins, as tenancy_app and as the owner, whom row-level
// security does not bind. Tenant B holds the same people, entries and sign-ins under other ids.
func TestLoginsOfAnEntry(t *testing.T) {
	admin, _, app := cxPostgres(t)
	ctx := context.Background()
	id := func(tenant string, n int) string {
		return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-0000000%d%04x", 1+strings.Index(tenantA+tenantB, tenant)/len(tenantA), n)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	const entry, other = 1, 2
	for _, tenant := range []string{tenantA, tenantB} {
		exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1, $2, 'sub-now', 'user', 'ruth', false),
			($3, $2, 'sub-other', 'user', 'olga', true), ($4, $2, 'sub-group', 'group', '', true)`, id(tenant, entry), tenant, id(tenant, other), id(tenant, 3))
		for _, l := range []struct {
			n               int
			issuer, subject string
			entry           any
			saml            bool
		}{
			{16, personIssuer, "sub-now", id(tenant, entry), false},
			{17, "https://old", "sub-now", id(tenant, entry), false},
			{18, "https://older", "sub-now", id(tenant, other), false}, // belonged to somebody else: not the entry's business
			{19, "https://oldest", "sub-now", nil, false},              // nobody could tell
			{20, personIssuer, "sub-new", id(tenant, entry), false},
			{21, personIssuer, "sub-before", id(tenant, entry), false},
			{22, personIssuer, "sub-other", id(tenant, entry), false}, // another entry has the subject now
			{23, personIssuer, "sub-group", id(tenant, entry), false}, // a group's external id is nobody's subject
			{21, "https://old", "sub-before", id(tenant, entry), false},
			{16, "https://older", "sub-before", id(tenant, entry), false}, // the same id as a proven sign-in
			{24, "https://old", "sub-other", id(tenant, entry), false},    // at another issuer the subject can be somebody else
			{25, "https://saml", "sub-now", id(tenant, entry), true},      // a NameID is no external id
		} {
			exec(`INSERT INTO login_principals (tenant_id, issuer, subject, protocol, principal_id, directory_id)
				VALUES ($1, $2, $3, CASE WHEN $6 THEN 'saml' ELSE 'oidc' END, $4, $5)`, tenant, l.issuer, l.subject, id(tenant, l.n), l.entry, l.saml)
		}
	}
	// Only tenant B has a user whose external id is sub-new: in tenant A that sign-in is still nobody else's.
	exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1, $2, 'sub-new', 'user', 'nina', true)`, id(tenantB, 4), tenantB)
	ids := func(numbers ...int) (out []string) {
		for _, n := range numbers {
			out = append(out, id(tenantA, n))
		}
		return out
	}
	for name, c := range map[string]struct {
		externalIDs     []string
		theirs, unclear []string
	}{
		"the stored external id":       {[]string{"sub-now"}, ids(16, 17), ids(20, 21, 23, 24, 25)},
		"the stored and a new one":     {[]string{"sub-now", "sub-new"}, ids(16, 17, 20), ids(21, 23, 24, 25)},
		"one that leads to no sign-in": {[]string{"sub-nobody"}, nil, ids(16, 17, 20, 21, 23, 24, 25)},
		"no external id":               {nil, nil, ids(16, 17, 20, 21, 23, 24, 25)},
	} {
		for pool, db := range map[string]*sql.DB{"tenancy_app": app, "owner": admin} {
			got, err := identity.NewPostgresLogins(db).OfEntry(ctx, tenantA, id(tenantA, entry), personIssuer, c.externalIDs)
			if err != nil || !slices.Equal(got.Theirs, c.theirs) || !slices.Equal(got.Unclear, c.unclear) {
				t.Errorf("%s as %s: theirs %v and unclear %v (%v), want %v and %v", name, pool, got.Theirs, got.Unclear, err, c.theirs, c.unclear)
			}
			if got, err = identity.NewPostgresLogins(db).OfEntry(ctx, tenantB, id(tenantA, entry), personIssuer, c.externalIDs); err != nil || len(got.Theirs)+len(got.Unclear) != 0 {
				t.Errorf("%s as %s: tenant B finds %+v (%v) of tenant A's entry", name, pool, got, err)
			}
		}
	}
	exec(`INSERT INTO login_principals (tenant_id, issuer, subject, protocol, principal_id, directory_id)
		SELECT $1, $2, 'many-' || n, 'oidc', ('018f6b2a-7c3e-7a11-9b4d-00000009' || lpad(to_hex(n), 4, '0'))::uuid, $3 FROM generate_series(1, 300) n`, tenantA, personIssuer, id(tenantA, entry))
	if got, err := identity.NewPostgresLogins(app).OfEntry(ctx, tenantA, id(tenantA, entry), personIssuer, []string{"sub-now"}); err != nil || len(got.Theirs) != 2 || len(got.Unclear) != 100 {
		t.Errorf("of 305 unclear sign-ins %d are read beside %d proven ones (%v), want 100 beside 2", len(got.Unclear), len(got.Theirs), err)
	}
}
