//go:build integration

package main

// The SCIM runbook's section 8: what is still held under an id that nothing ties to a present person. The query runs as
// the document has it, over people whom an older release deactivated, before sign-ins were recorded.

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

// markedRunbookSQL are the statements of the SCIM runbook's SQL block below the marker name, for tenant.
func markedRunbookSQL(t *testing.T, name, tenant string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "runbooks", "scim-provisioning.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(raw), "<!-- query: "+name+" -->\n")
	block, _, closes := strings.Cut(strings.TrimPrefix(strings.TrimLeft(block, " "), "```sql\n"), "```")
	if !found || !closes {
		t.Fatalf("the runbook has no query %q", name)
	}
	statements := strings.Split(strings.TrimSpace(strings.ReplaceAll(block, "<tenant>", tenant)), ";")
	return statements[:len(statements)-1]
}

// leaversFx adds to peopleFx the ids by name, so that a list can be read.
type leaversFx struct {
	*peopleFx
	names map[string]string
}

func (f *leaversFx) named(name string) string {
	id := f.id()
	f.names[id] = name
	return id
}

// grant, ask and sponsor store one delegation, approval or agent of login.
func (f *leaversFx) grant(t *testing.T, tenant, login, state, expires string) {
	t.Helper()
	f.exec(t, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, capabilities, environments, not_before, expires_at,
		chain_depth, sponsor_principal_id, state, created_at, revoked_at, idempotency_key)
		VALUES ($1::uuid, $2, $3, $4, '{github.pr.merge}', '{ci}', now() - interval '2 days', now() + $6::interval, 1, $4, $5, now() - interval '2 days',
		CASE $5 WHEN 'revoked' THEN now() END, $1::text)`, f.id(), tenant, login, f.id(), state, expires)
}

func (f *leaversFx) ask(t *testing.T, tenant, login string, kind any, state, resume, expires string) {
	t.Helper()
	f.exec(t, `INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id, environment, args_ref,
		args_sha256, risk_score, requester_principal_id, requester_principal_type, state, decider_principal_id, decided_at, resume_state, resumed_at,
		created_at, expires_at, idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, $1::uuid, 'payments.refund.execute', 1, 'refund', $1::uuid, 'staging', 'tenants/' || $2::text || '/hitl/approvals/' || $1::text || '/invocation.json',
		repeat('b', 64), 40, $3, $4, $5, CASE WHEN $5 IN ('approved', 'denied') THEN $1::uuid END, CASE WHEN $5 <> 'pending' THEN now() END,
		$6, CASE WHEN $6 <> 'waiting' THEN now() END, now() - interval '2 days', now() + $7::interval, $1::text, repeat('c', 64))`,
		f.id(), tenant, login, kind, state, resume, expires)
}

func (f *leaversFx) sponsor(t *testing.T, tenant, agent, login string) {
	t.Helper()
	f.exec(t, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id, qualify_eligible, version, created_at, updated_at, idempotency_key)
		VALUES ($1::uuid, $2, 'agent ' || $1::text, 'hosted', 'hosted', 'enforce', 'required', $3, false, 1, now(), now(), $1::text)`, agent, tenant, login)
}

// user stores a directory user; an inactive one was deactivated by an older release a month ago.
func (f *leaversFx) user(t *testing.T, tenant, name string, active bool) string {
	t.Helper()
	id := f.named(name)
	f.exec(t, `INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active, audited, deactivated_at)
		VALUES ($1, $2, 'okta|' || $3::text, 'user', $3, $4, NOT $4, CASE WHEN NOT $4 THEN now() - interval '30 days' END)`, id, tenant, name, active)
	return id
}

// covered is the row of an older release's deactivation: it knew one login.
func (f *leaversFx) covered(t *testing.T, tenant, user, login string) {
	t.Helper()
	f.exec(t, `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at, login_principal_id, sessions_revoked, created_at)
		SELECT $1, $2, id, deactivated_at, $4, 0, deactivated_at FROM principals WHERE id = $3`, f.id(), tenant, user, login)
}

// again deactivates an inactive user a second time, by an older release, under login.
func (f *leaversFx) again(t *testing.T, tenant, user, login string) {
	t.Helper()
	f.exec(t, `UPDATE principals SET deactivated_at = now() - interval '20 days' WHERE id = $1`, user)
	f.covered(t, tenant, user, login)
}

// wantIDs checks that ids, one a line, are the ones of the want rows that login holds: its grants or its agents.
func (f *leaversFx) wantIDs(t *testing.T, what, query, tenant, login string, ids sql.NullString, want int) {
	t.Helper()
	listed := strings.Fields(ids.String)
	var held int
	if err := f.admin.QueryRow(query, tenant, login, pq.Array(listed)).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held != want || len(listed) != want {
		t.Errorf("the %s ids of %s are %q: %d of them are its own, want %d", what, f.names[login], listed, held, want)
	}
}

// signedIn records a sign-in of today.
func (f *leaversFx) signedIn(t *testing.T, tenant, login string, entry any) {
	t.Helper()
	f.exec(t, `INSERT INTO login_principals (tenant_id, issuer, subject, protocol, principal_id, directory_id) VALUES ($1, $2, 'sub-' || $3::text, 'oidc', $3::uuid, $4)`,
		tenant, cascadeIssuer, login, entry)
}

// list is the runbook's list for tenant as one role: "<what> <user name> <name of the id> <delegations>/<approvals>/<agents>".
func (f *leaversFx) list(t *testing.T, db *sql.DB, tenant string) (list []string, people int) {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, statement := range markedRunbookSQL(t, "held-by-nobody-present", tenant) {
		statement = strings.TrimSpace(statement)
		switch {
		case strings.HasPrefix(statement, "SELECT"):
			if err = conn.QueryRowContext(ctx, statement).Scan(&people); err != nil {
				t.Fatal(err)
			}
		case strings.HasPrefix(statement, "WITH"):
			rows, err := conn.QueryContext(ctx, statement)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var what, login string
				var user, grants, agents sql.NullString
				var held [3]int
				if err = rows.Scan(&what, &user, &login, &held[0], &held[1], &held[2], &grants, &agents); err != nil {
					t.Fatal(err)
				}
				f.wantIDs(t, "delegation", `SELECT count(*) FROM delegations WHERE tenant_id = $1 AND grantor_principal_id = $2 AND state = 'active' AND id::text = ANY($3)`, tenant, login, grants, held[0])
				f.wantIDs(t, "agent", `SELECT count(*) FROM agents WHERE tenant_id = $1 AND sponsor_principal_id = $2 AND state = 'active' AND id::text = ANY($3)`, tenant, login, agents, held[2])
				list = append(list, strings.Join(strings.Fields(fmt.Sprintf("%s %s %s %d/%d/%d", what, user.String, f.names[login], held[0], held[1], held[2])), " "))
			}
			if err = rows.Err(); err != nil {
				t.Fatal(err)
			}
		default:
			if _, err = conn.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	return list, people
}

// want checks the list as both roles, and says for each row that is missing or too many which id it is.
func (f *leaversFx) want(t *testing.T, when, tenant string, people int, want ...string) {
	t.Helper()
	for _, as := range []struct {
		role string
		db   *sql.DB
	}{{"the application role", f.app}, {"the owner", f.admin}} {
		got, count := f.list(t, as.db, tenant)
		if count != people {
			t.Errorf("%s, as %s: the control counts %d people, want %d", when, as.role, count, people)
		}
		for _, row := range want {
			if !slices.Contains(got, row) {
				t.Errorf("%s, as %s: missing %q", when, as.role, row)
			}
		}
		for _, row := range got {
			if !slices.Contains(want, row) {
				t.Errorf("%s, as %s: listed but should not be: %q", when, as.role, row)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s, as %s: %d rows, want %d", when, as.role, len(got), len(want))
		}
	}
}

// TestRunbookListsWhatLeaversStillHold: somebody whom an older release deactivated had two logins and it settled one; the
// list names the other, as both roles, with what it holds. A colleague is on it until they sign in, and what has ended,
// what an agent or a service did, and what another tenant holds under the same ids is not. What a deactivation covered
// and no worker settled is on it as pending, under every login, until the cascade has run; as back when the person has
// come back under a new user. That cascade ends what they hold now, because their new user has another external id.
func TestRunbookListsWhatLeaversStillHold(t *testing.T) {
	f := &leaversFx{peopleFx: newPeopleFx(t), names: map[string]string{}}
	// Ruth left before the upgrade with two logins, of which the old deactivation knew one. Its cascade ran; an agent
	// came to be sponsored by the settled login all the same.
	ruth, settled, missed := f.user(t, tenantA, "ruth", false), f.named("ruth-settled"), f.named("ruth-missed")
	f.hold(t, tenantA, settled)
	f.hold(t, tenantA, missed)
	f.covered(t, tenantA, ruth, settled)
	f.cascade(t, tenantA, ruth)
	f.wantStand(t, "after the old cascade", tenantA, settled, "")
	f.wantStand(t, "after the old cascade", tenantA, missed, "delegation approval agent")
	f.sponsor(t, tenantA, f.id(), settled)
	// Hugo's cascade never ran. He tried to sign in since.
	hugo, hugoLogin := f.user(t, tenantA, "hugo", false), f.named("hugo-login")
	f.hold(t, tenantA, hugoLogin)
	f.covered(t, tenantA, hugo, hugoLogin)
	f.signedIn(t, tenantA, hugoLogin, hugo)
	// Iris is deactivated by this release, with a sign-in at each of two issuers, and no worker runs the cascade.
	iris := f.create(t, tenantA, "okta|iris", "iris")
	irisNow, irisBefore := f.signIn(t, tenantA, cascadeIssuer, "okta|iris", "iris"), f.signIn(t, tenantA, oldIssuer, "okta|iris", "iris")
	f.names[irisNow], f.names[irisBefore] = "iris-now", "iris-before"
	f.hold(t, tenantA, irisNow)
	f.hold(t, tenantA, irisNow) // two of each: the row names every record
	f.hold(t, tenantA, irisBefore)
	f.deactivate(t, tenantA, iris)
	f.wantStand(t, "deactivated without a worker", tenantA, irisNow, "delegation approval agent")
	// Paula's directory id sponsors an agent, and no cascade was ever recorded.
	paula := f.user(t, tenantA, "paula", false)
	f.sponsor(t, tenantA, f.id(), paula)
	// A sign-in of theirs that no deactivation covered is section 7's matter.
	paulaLogin := f.named("paula-login")
	f.hold(t, tenantA, paulaLogin)
	f.signedIn(t, tenantA, paulaLogin, paula)
	// Mona was deactivated twice with one login, and only the first cascade ran.
	mona, monaLogin := f.user(t, tenantA, "mona", false), f.named("mona-login")
	f.covered(t, tenantA, mona, monaLogin)
	f.cascade(t, tenantA, mona)
	f.again(t, tenantA, mona, monaLogin)
	f.hold(t, tenantA, monaLogin)
	// Nora was deactivated, came back with another external id and was deactivated again. No worker ran for either.
	nora := f.create(t, tenantA, "okta|nora-first", "nora")
	noraFirst := f.signIn(t, tenantA, cascadeIssuer, "okta|nora-first", "nora")
	f.deactivate(t, tenantA, nora)
	f.put(t, tenantA, nora, "okta|nora-second", "nora", true, 200)
	noraSecond := f.signIn(t, tenantA, cascadeIssuer, "okta|nora-second", "nora")
	f.deactivate(t, tenantA, nora)
	f.names[noraFirst], f.names[noraSecond] = "nora-first", "nora-second"
	f.hold(t, tenantA, noraFirst)
	f.hold(t, tenantA, noraSecond)
	// Colleagues: Anna has signed in since, Otto has not, and Dora's directory id sponsors an agent.
	anna, otto := f.named("anna-login"), f.named("otto-login")
	f.hold(t, tenantA, anna)
	f.signedIn(t, tenantA, anna, f.user(t, tenantA, "anna", true))
	f.user(t, tenantA, "otto", true)
	f.hold(t, tenantA, otto)
	// Somebody without a directory user has signed in: section 7 lists them as "no user".
	noUser := f.named("no-user")
	f.hold(t, tenantA, noUser)
	f.signedIn(t, tenantA, noUser, nil)
	f.sponsor(t, tenantA, f.id(), f.user(t, tenantA, "dora", true))
	// Three came back and signed in: Rita and Vera under a new user, while the old one still has its deactivation, and Sam
	// under the same one. Only Vera's cascade ran, before she came back.
	rita, vera, sam := f.named("rita-login"), f.named("vera-login"), f.named("sam-login")
	ritaBefore, veraBefore, samEntry := f.user(t, tenantA, "rita-before", false), f.user(t, tenantA, "vera-before", false), f.user(t, tenantA, "sam", false)
	f.covered(t, tenantA, ritaBefore, rita)
	f.covered(t, tenantA, veraBefore, vera)
	f.cascade(t, tenantA, veraBefore)
	f.covered(t, tenantA, samEntry, sam)
	f.exec(t, `UPDATE principals SET active = true, deactivated_at = NULL WHERE id = $1`, samEntry)
	f.signedIn(t, tenantA, rita, f.user(t, tenantA, "rita", true))
	f.signedIn(t, tenantA, vera, f.user(t, tenantA, "vera", true))
	f.signedIn(t, tenantA, sam, samEntry)
	for _, login := range []string{rita, vera, sam} {
		f.hold(t, tenantA, login)
	}
	// What has ended, each under an id of its own, and one call that is approved and has not run.
	f.grant(t, tenantA, f.named("expired-delegation"), "active", "-1 hour")
	f.grant(t, tenantA, f.named("revoked-delegation"), "revoked", "1 day")
	f.ask(t, tenantA, f.named("expired-approval"), "user", "pending", "waiting", "-1 hour")
	f.ask(t, tenantA, f.named("denied-approval"), "user", "denied", "waiting", "1 hour")
	f.ask(t, tenantA, f.named("resumed-approval"), "user", "approved", "resumed", "1 hour")
	f.ask(t, tenantA, f.named("approved-to-run"), nil, "approved", "waiting", "1 hour")
	deleted, suspended := f.id(), f.id()
	f.sponsor(t, tenantA, deleted, f.named("deleted-agent"))
	f.exec(t, `UPDATE agents SET deleted_at = now() WHERE id = $1`, deleted)
	f.sponsor(t, tenantA, suspended, f.named("suspended-agent"))
	f.exec(t, `UPDATE agents SET state = 'suspended_pending_sponsor', suspended_at = now(), sponsor_grace_until = now() + interval '1 day', suspension_cascade_id = $2 WHERE id = $1`, suspended, f.id())
	// An agent passed a delegation on, and a service asked for an approval: neither is a person. But an agent whose sponsor
	// is an agent has nobody who answers for it.
	agent := f.named("an-agent")
	f.sponsor(t, tenantA, agent, anna)
	f.grant(t, tenantA, agent, "active", "1 day")
	lead := f.named("lead-agent")
	f.sponsor(t, tenantA, lead, anna)
	f.sponsor(t, tenantA, f.id(), lead)
	f.ask(t, tenantA, f.named("a-service"), "service", "pending", "waiting", "1 hour")
	// Tenant B: the same ids signed in there, one belongs to somebody deactivated there, and one is a user of it, an
	// agent of it or holds something only there.
	elsewhere, guest, robot := f.named("only-in-b"), f.user(t, tenantB, "b-user", true), f.named("b-agent")
	f.signedIn(t, tenantB, missed, nil)
	f.signedIn(t, tenantB, otto, nil)
	f.covered(t, tenantB, f.user(t, tenantB, "b-left", false), missed)
	f.hold(t, tenantB, elsewhere)
	f.sponsor(t, tenantA, f.id(), guest)
	f.sponsor(t, tenantB, robot, guest)
	f.grant(t, tenantA, robot, "active", "1 day")

	rest := []string{"left paula paula 0/0/1", "left ruth ruth-settled 0/0/1", "pending hugo hugo-login 1/1/1",
		"pending mona mona-login 1/1/1", "pending nora nora-first 1/1/1", "pending nora nora-second 1/1/1", "unknown lead-agent 0/0/1",
		"unknown approved-to-run 0/1/0", "unknown b-user 0/0/1", "unknown b-agent 1/0/0"}
	back := "back rita-before rita-login 1/1/1"
	waiting := []string{back, "pending iris iris-now 2/2/2", "pending iris iris-before 1/1/1"}
	f.want(t, "after the upgrade", tenantA, 14, slices.Concat([]string{"unknown ruth-missed 1/1/1", "unknown otto-login 1/1/1"}, waiting, rest)...)
	f.want(t, "in the other tenant", tenantB, 2, "unknown only-in-b 1/1/1")

	// Otto signs in and is gone from the list. Valkey still had his id, and Ruth's other one.
	ctx := context.Background()
	for subject, login := range map[string]string{"okta|otto": otto, "okta|ruth-before": missed} {
		if err := f.sessions.PutOpaque(ctx, identity.LoginPrincipalKey(cascadeIssuer, subject), login, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if login := f.signIn(t, tenantA, cascadeIssuer, "okta|otto", "otto"); login != otto {
		t.Fatalf("otto signs in as %s, want %s", login, otto)
	}
	f.want(t, "after a colleague signed in", tenantA, 14, slices.Concat([]string{"unknown ruth-missed 1/1/1"}, waiting, rest)...)
	// The step with the login subject finishes Ruth's.
	f.put(t, tenantA, ruth, "okta|ruth-before", "ruth", false, 200)
	f.cascade(t, tenantA, ruth)
	f.want(t, "after the operator finished one", tenantA, 14, slices.Concat(waiting, rest)...)
	// A worker that runs the workflows takes the rows that waited: also Rita's, and with it what she holds
	// now: her sign-in belongs to her new user by the name only.
	f.cascade(t, tenantA, iris)
	f.want(t, "after a waiting cascade ran", tenantA, 14, slices.Concat([]string{back}, rest)...)
	f.cascade(t, tenantA, ritaBefore)
	f.wantStand(t, "after the old cascade of somebody who came back", tenantA, rita, "")
	f.want(t, "after every waiting cascade ran", tenantA, 14, rest...)
}
