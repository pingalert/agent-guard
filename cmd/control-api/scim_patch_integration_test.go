//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const scimOldLogin = "01900000-0000-7000-8000-0000000000f2"

// TestSCIMPatchWithoutPathEndsAccess: over Postgres and Valkey, a deactivation without a path (with the state as text
// and a new user name beside it) deactivates and audits the person once, ends the sessions that hold the stored user name
// or the external id although no login is recorded for them, and stores the new name. The session of somebody else with
// the same user name stays, and so does the one in tenant B, whose client gets 404 and changes nothing.
func TestSCIMPatchWithoutPathEndsAccess(t *testing.T) {
	fx := newSCIMFx(t)
	id := fx.createUser(t, "okta|nopath", "Dana@Example.com")
	fx.createUser(t, "okta|namesake", "namesake@example.com")
	for name, subject := range map[string]string{"by-name": "oidc-subject-without-scim-row", "by-subject": "okta|nopath", "namesake": "okta|namesake", "tenant-b": "okta|nopath"} {
		tenant := tenantA
		if name == "tenant-b" {
			tenant = tenantB
		}
		session := liveSession(name, tenant, scimLoginOne, "csrf-1", "admins")
		session.Subject, session.UserName = subject, "dana@example.com"
		fx.putSession(t, session)
	}
	if resp, body := fx.gateRequest(t, "by-name"); resp.StatusCode != http.StatusOK {
		t.Fatalf("active person's session = %d %s", resp.StatusCode, body)
	}
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"active":"False","userName":"left@example.com"}}]}`
	if r := fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, patch, scimTokenB); r.code != http.StatusNotFound {
		t.Fatalf("tenant B's patch = %d %s", r.code, r.body)
	}
	if active, _, _ := fx.principalRow(t, id); !active {
		t.Fatal("tenant B's patch deactivated tenant A's person")
	}
	if r := fx.scim(t, http.MethodPatch, "/scim/v2/Users/"+id, patch, scimTokenA); r.code != http.StatusOK {
		t.Fatalf("patch = %d %s", r.code, r.body)
	}
	if active, audited, name := fx.principalRow(t, id); active || !audited || name != "left@example.com" {
		t.Fatalf("after a patch without a path active=%v audited=%v name=%q", active, audited, name)
	}
	if n := len(fx.auditRows(t, scimDeprovisioned)); n != 1 {
		t.Fatalf("%d deprovision audit rows, want 1", n)
	}
	for name, want := range map[string]bool{"by-name": false, "by-subject": false, "namesake": true, "tenant-b": true} {
		if live := fx.sessionLive(t, name); live != want {
			t.Errorf("after the deactivation the session %s is live: %v, want %v", name, live, want)
		}
	}
	if resp, body := fx.gateRequest(t, "by-name"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the deactivated person's session = %d %s", resp.StatusCode, body)
	}
}

// oldLoginSessions stores one session of the login of okta|old in each tenant.
func oldLoginSessions(t *testing.T, fx *scimFx) {
	t.Helper()
	fx.mintLogin(t, "okta|old", scimOldLogin)
	for _, s := range []identity.Session{
		liveSession("old-login-a", tenantA, scimOldLogin, "csrf-1", "admins"),
		liveSession("old-login-b", tenantB, scimOldLogin, "csrf-2", "admins"),
	} {
		s.Subject = "okta|old"
		fx.putSession(t, s)
	}
}

// TestSCIMPutReachesTheOldLogin: over Postgres and Valkey, a PUT that brings another external id ends the sessions of
// the login the entry led to, whether the person stays active or not, and stores the id. The same login's session in
// another tenant stays. The one that keeps the person active writes one audit row of a digest and a count.
func TestSCIMPutReachesTheOldLogin(t *testing.T) {
	for _, active := range []string{"true", "false"} {
		fx, _ := newCascadeFx(t)
		id := fx.createUser(t, "okta|old", "dana@example.com")
		oldLoginSessions(t, fx)
		body := strings.Replace(scimUserBody("okta|new", "dana@example.com"), `"active":true`, `"active":`+active, 1)
		if r := fx.scim(t, http.MethodPut, "/scim/v2/Users/"+id, body, scimTokenA); r.code != http.StatusOK || !strings.Contains(r.body, `"active":`+active) || !strings.Contains(r.body, "okta|new") {
			t.Fatalf("PUT active %s = %d %s", active, r.code, r.body)
		}
		if fx.sessionLive(t, "old-login-a") || !fx.sessionLive(t, "old-login-b") {
			t.Fatalf("after a PUT with active %s the old login is live in tenant A: %v, in tenant B: %v", active, fx.sessionLive(t, "old-login-a"), fx.sessionLive(t, "old-login-b"))
		}
		rows := fx.auditRows(t, scimSessionsEndedAction)
		if active == "false" {
			if cascades := fx.cascadeRows(t, id); len(rows) != 0 || len(cascades) != 1 || cascades[0].login.String != scimOldLogin {
				t.Fatalf("a deactivation with a new external id: rows %v, cascades %+v", rows, cascades)
			}
			continue
		}
		if len(rows) != 1 || rows[0]["outcome"] != "names_changed" || !strings.Contains(rows[0]["payload"], scimDigest(id)) || !strings.Contains(rows[0]["payload"], `"1"`) ||
			strings.Contains(rows[0]["payload"], "okta|") || strings.Contains(rows[0]["payload"], "dana@") || strings.Contains(rows[0]["payload"], id) {
			t.Fatalf("audit rows of the ended session = %v", rows)
		}
	}
}

// TestSCIMRenamedWhileInactive: over Postgres and Valkey, a person who is deactivated, gets another external id and user
// name while inactive, is activated and signs in with them loses that session with the next deactivation, and the
// cascade gets the new login.
func TestSCIMRenamedWhileInactive(t *testing.T) {
	fx, _ := newCascadeFx(t)
	id := fx.createUser(t, "okta|old", "dana@example.com")
	oldLoginSessions(t, fx)
	state := func(value string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":` + value + `}]}`
	}
	step := func(method, body string, want int) {
		t.Helper()
		if r := fx.scim(t, method, "/scim/v2/Users/"+id, body, scimTokenA); r.code != want {
			t.Fatalf("%s %s = %d %s", method, body, r.code, r.body)
		}
	}
	step(http.MethodDelete, "", http.StatusNoContent)
	step(http.MethodPut, strings.Replace(scimUserBody("okta|new", "eve@example.com"), `"active":true`, `"active":false`, 1), http.StatusOK)
	step(http.MethodPatch, state("true"), http.StatusOK)
	fx.mintLogin(t, "okta|new", cascadeLogin)
	session := liveSession("new-login-a", tenantA, cascadeLogin, "csrf-3", "admins")
	session.Subject, session.UserName = "okta|new", "eve@example.com"
	fx.putSession(t, session)
	if resp, body := fx.gateRequest(t, session.ID); resp.StatusCode != http.StatusOK {
		t.Fatalf("the activated person's session = %d %s", resp.StatusCode, body)
	}
	step(http.MethodPatch, state("false"), http.StatusOK)
	if fx.sessionLive(t, session.ID) || fx.sessionLive(t, "old-login-a") || !fx.sessionLive(t, "old-login-b") {
		t.Fatalf("live after the second deactivation: new login %v, old login %v, tenant B %v", fx.sessionLive(t, session.ID), fx.sessionLive(t, "old-login-a"), fx.sessionLive(t, "old-login-b"))
	}
	if rows := fx.cascadeRows(t, id); len(rows) != 2 || rows[0].login.String != scimOldLogin || rows[1].login.String != cascadeLogin {
		t.Fatalf("cascades %+v", rows)
	}
}

// runbookQueries are the SQL blocks of the SCIM runbook's section 6, as an operator copies them.
func runbookQueries(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbooks", "scim-provisioning.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(raw), "\n### 6. ")
	section, _, ends := strings.Cut(section, "\n### 7. ")
	var queries []string
	for _, block := range regexp.MustCompile("(?s)```sql\n(.*?)```").FindAllStringSubmatch(section, -1) {
		queries = append(queries, block[1])
	}
	if !found || !ends || len(queries) != 2 {
		t.Fatalf("the runbook's section 6 has %d queries, want those of its steps 2 and 4", len(queries))
	}
	return queries
}

// runQuery runs a runbook query for tenant, statement by statement on one connection, and returns its rows: the user name
// and external id, then the name of each boolean column that is true.
func runQuery(t *testing.T, db *sql.DB, query, tenant string) []string {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var out []string
	for _, statement := range strings.Split(strings.ReplaceAll(query, "<tenant>", tenant), ";") {
		if statement = strings.TrimSpace(statement); statement == "" {
			continue
		}
		if !strings.HasPrefix(statement, "SELECT") {
			if _, err := conn.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
			continue
		}
		rows, err := conn.QueryContext(ctx, statement)
		if err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id, external, name string
			flags := make([]bool, len(columns)-3)
			into := []any{&id, &external, &name}
			for i := range flags {
				into = append(into, &flags[i])
			}
			if err := rows.Scan(into...); err != nil {
				t.Fatal(err)
			}
			row := name + " " + strings.Replace(external, id, "its-own-id", 1)
			for i, flag := range flags {
				if column := columns[i+3]; flag && column != "active" {
					row += " " + column
				}
			}
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
	}
	return out
}

// TestSCIMRunbookQueriesFindWhoKeptAccess: the two queries of the runbook's section 6, as the document has them, run as
// the application role and as the owner over Postgres. The first lists the tenant's active users. The second lists one
// user for each reason, and neither lists a healthy user or one of the other tenant, where the same people exist. A user
// repaired as the section says is gone from the second.
func TestSCIMRunbookQueriesFindWhoKeptAccess(t *testing.T) {
	queries := runbookQueries(t)
	fx, _ := newCascadeFx(t)
	store := scim.NewPostgresStore(fx.app)
	call := func(token, method, path, body string, want int) string {
		t.Helper()
		r := fx.scim(t, method, "/scim/v2/Users"+path, body, token)
		if r.code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, r.code, r.body, want)
		}
		return r.body
	}
	// replace does what an earlier release did with an update that sent the user's id and no external id.
	replace := func(id string) {
		t.Helper()
		if _, err := fx.admin.Exec(`UPDATE principals SET external_id = id::text WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	for i, person := range []string{"healthy", "left", "halfway", "repaired"} {
		fx.mintLogin(t, "okta|"+person, fmt.Sprintf("01900000-0000-7000-8000-0000000001%02d", i))
	}
	ids := map[string]string{}
	for tenant, token := range map[string]string{tenantA: scimTokenA, tenantB: scimTokenB} {
		add := func(person string) string {
			var created struct{ ID string }
			if err := json.Unmarshal([]byte(call(token, http.MethodPost, "", scimUserBody("okta|"+person, person+"@example.com"), http.StatusCreated)), &created); err != nil {
				t.Fatal(err)
			}
			ids[tenant+person] = created.ID
			return "/" + created.ID
		}
		add("healthy")
		call(token, http.MethodDelete, add("left"), "", http.StatusNoContent)
		add("halfway")
		if err := store.Disable(context.Background(), tenant, ids[tenant+"halfway"]); err != nil {
			t.Fatal(err)
		}
		add("swapped")
		replace(ids[tenant+"swapped"])
		call(token, http.MethodDelete, add("unknown"), "", http.StatusNoContent) // no sign-in is recorded for this one
		repaired := add("repaired")
		replace(ids[tenant+"repaired"])
		call(token, http.MethodDelete, repaired, "", http.StatusNoContent)
	}
	check := func(when, tenant string, want ...[]string) {
		t.Helper()
		for role, db := range map[string]*sql.DB{"the application role": fx.app, "the owner": fx.admin} {
			for i, query := range queries {
				if got := runQuery(t, db, query, tenant); !slices.Equal(got, want[i]) {
					t.Errorf("%s, query %d as %s lists\n%q, want\n%q", when, i+1, role, got, want[i])
				}
			}
		}
	}
	active := []string{"healthy@example.com okta|healthy", "swapped@example.com its-own-id"}
	listed := []string{"halfway@example.com okta|halfway not_completed", "repaired@example.com its-own-id replaced no_login",
		"swapped@example.com its-own-id replaced", "unknown@example.com okta|unknown no_login"}
	check("before the repair", tenantA, active, listed)
	path := "/" + ids[tenantA+"repaired"]
	call(scimTokenA, http.MethodPut, path, scimUserBody("okta|repaired", "repaired@example.com"), http.StatusOK)
	call(scimTokenA, http.MethodDelete, path, "", http.StatusNoContent)
	check("after the repair", tenantA, active, slices.Delete(slices.Clone(listed), 1, 2))
	call(scimTokenA, http.MethodDelete, "/"+ids[tenantA+"halfway"], "", http.StatusNoContent)
	check("after the half-finished one is completed", tenantA, active, listed[2:])
	check("in the other tenant", tenantB, active, listed)
}
