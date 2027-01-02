//go:build integration

package main

// What a deactivation reaches when a person has several logins, told in the order in which it happens: the provider
// renames, people sign in, SCIM follows, the entry is deactivated, and the worker's cascade runs over the row. Every
// sign-in goes through the real records, every request through the SCIM routes, and each story is lived in two tenants
// with the same subjects and names: the person of tenant B is never deactivated and must keep everything. The two people
// act under one id, because the session store's key of a sign-in has no tenant.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/modules/governance/deprovision"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const oldIssuer = "https://old-idp.example.invalid"

// everything is what stand reports for a login that nothing was taken from.
const everything = "session delegation approval agent"

type peopleFx struct {
	*scimFx
	worker *deprovision.WorkflowActivities
	ring   *decisionlog.VerdictKeyring
	logins *identity.PostgresLogins
	// held names the rows of each login: "<tenant> <login>" to the ids of its session, grant, request and agent.
	held map[string][4]string
	n    int
}

func newPeopleFx(t *testing.T) *peopleFx {
	t.Helper()
	base, _ := newCascadeFx(t)
	seed := sha256.Sum256([]byte("deactivation test evidence"))
	signer, err := decisionlog.ParseVerdictSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	worker := deprovision.NewWorkflowActivities(base.app, deprovision.WithDelegations(delegation.NewService(base.app)), deprovision.WithApprovals(hitl.NewService(base.app)),
		deprovision.WithAgents(agent.NewService(base.app)), deprovision.WithEnvironment("ci"), deprovision.WithSigner(signer))
	return &peopleFx{scimFx: base, worker: worker, ring: decisionlog.OneKeyVerdictKeyring(signer.PublicKey()),
		logins: identity.NewPostgresLogins(base.app), held: map[string][4]string{}}
}

func (f *peopleFx) id() string {
	f.n++
	return fmt.Sprintf("018f6b2a-7c3e-7a11-9b4d-0000000f%04x", f.n)
}

func (f *peopleFx) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.admin.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func tokenOf(tenant string) string {
	if tenant == tenantB {
		return scimTokenB
	}
	return scimTokenA
}

func body(external, user string, active bool) string {
	return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":%q,"userName":%q,"active":%t}`, external, user, active)
}

func (f *peopleFx) create(t *testing.T, tenant, external, user string) string {
	t.Helper()
	r := f.scim(t, http.MethodPost, "/scim/v2/Users", body(external, user, true), tokenOf(tenant))
	var made struct{ ID string }
	if r.code != http.StatusCreated || json.Unmarshal([]byte(r.body), &made) != nil {
		t.Fatalf("create %s = %d %s", user, r.code, r.body)
	}
	return made.ID
}

func (f *peopleFx) put(t *testing.T, tenant, entry, external, user string, active bool, want int) {
	t.Helper()
	if r := f.scim(t, http.MethodPut, "/scim/v2/Users/"+entry, body(external, user, active), tokenOf(tenant)); r.code != want {
		t.Fatalf("PUT externalId %s, userName %s, active %t = %d %s, want %d", external, user, active, r.code, r.body, want)
	}
}

func (f *peopleFx) deactivate(t *testing.T, tenant, entry string) {
	t.Helper()
	if r := f.scim(t, http.MethodDelete, "/scim/v2/Users/"+entry, "", tokenOf(tenant)); r.code != http.StatusNoContent {
		t.Fatalf("DELETE = %d %s", r.code, r.body)
	}
}

// signIn is a sign-in at issuer as the identity service does it: the id that the session store holds for the subject, else
// a new one, is proposed to the records, and the recorded one is kept in the store. It returns the login the person acts
// as, with a live session that holds subject and userName.
func (f *peopleFx) signIn(t *testing.T, tenant, issuer, subject, userName string) string {
	t.Helper()
	ctx := context.Background()
	candidate, known, err := identity.LookupLoginPrincipal(ctx, f.sessions, issuer, subject)
	if err != nil {
		t.Fatal(err)
	}
	if !known {
		candidate = f.id()
	}
	login, err := f.logins.Record(ctx, identity.LoginIdentity{TenantID: tenant, Protocol: "oidc", Issuer: issuer, Subject: subject, UserName: userName}, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.sessions.PutOpaque(ctx, identity.LoginPrincipalKey(issuer, subject), login, time.Hour); err != nil {
		t.Fatal(err)
	}
	s := liveSession("session-"+f.id(), tenant, login, "csrf", "admins")
	s.Subject, s.UserName = subject, userName
	f.putSession(t, s)
	held := f.held[tenant+" "+login]
	held[0] = s.ID
	f.held[tenant+" "+login] = held
	return login
}

// hold gives login a delegation it granted, an approval it asked for and an agent it sponsors.
func (f *peopleFx) hold(t *testing.T, tenant, login string) {
	t.Helper()
	held := f.held[tenant+" "+login]
	held[1], held[2], held[3] = f.id(), f.id(), f.id()
	f.exec(t, `INSERT INTO delegations (id, tenant_id, grantor_principal_id, grantee_principal_id, capabilities, environments, not_before, expires_at,
		chain_depth, sponsor_principal_id, state, created_at, idempotency_key)
		VALUES ($1::uuid, $2, $3, $4, '{github.pr.merge}', '{ci}', now() - interval '1 hour', now() + interval '1 day', 1, $4, 'active', now(), $1::text)`,
		held[1], tenant, login, f.id())
	f.exec(t, `INSERT INTO hitl_approval_requests (id, tenant_id, agent_run_id, capability, tool_version, resource_type, resource_id, environment, args_ref,
		args_sha256, risk_score, requester_principal_id, requester_principal_type, created_at, expires_at, idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, $1::uuid, 'payments.refund.execute', 1, 'refund', $1::uuid, 'staging', 'tenants/' || $2::text || '/hitl/approvals/' || $1::text || '/invocation.json',
		repeat('b', 64), 40, $3, 'user', now(), now() + interval '2 hours', $1::text, repeat('c', 64))`, held[2], tenant, login)
	f.exec(t, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id, qualify_eligible, version, created_at, updated_at, idempotency_key)
		VALUES ($1::uuid, $2, 'agent ' || $1::text, 'hosted', 'hosted', 'enforce', 'required', $3, false, 1, now(), now(), $1::text)`, held[3], tenant, login)
	f.held[tenant+" "+login] = held
}

// stand lists what login still has: its live session and what of its delegation, approval and agent is in force.
func (f *peopleFx) stand(t *testing.T, tenant, login string) string {
	t.Helper()
	held := f.held[tenant+" "+login]
	var left []string
	if f.sessionLive(t, held[0]) {
		left = append(left, "session")
	}
	for _, c := range [][3]string{
		{"delegation", `SELECT state = 'active' FROM delegations WHERE id = $1`, held[1]},
		{"approval", `SELECT state = 'pending' FROM hitl_approval_requests WHERE id = $1`, held[2]},
		{"agent", `SELECT state = 'active' FROM agents WHERE id = $1`, held[3]},
	} {
		var live bool
		if c[2] == "" {
			continue
		}
		if err := f.admin.QueryRow(c[1], c[2]).Scan(&live); err != nil {
			t.Fatal(err)
		}
		if live {
			left = append(left, c[0])
		}
	}
	return strings.Join(left, " ")
}

func (f *peopleFx) wantStand(t *testing.T, when, tenant, login, want string) {
	t.Helper()
	if got := f.stand(t, tenant, login); got != want {
		t.Errorf("%s: the login has %q left, want %q", when, got, want)
	}
}

// cascade runs the worker over every pending row of entry, as the workflow does.
func (f *peopleFx) cascade(t *testing.T, tenant, entry string) {
	t.Helper()
	ctx := context.Background()
	pending, err := deprovision.Pending(ctx, f.app, tenant, entry)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range pending {
		begin, err := f.worker.BeginCascade(ctx, tenant, id)
		if err != nil || begin.State != deprovisionwf.StatePending || begin.Superseded {
			t.Fatalf("begin %+v %v", begin, err)
		}
		for _, step := range deprovisionwf.CascadeSteps {
			after := ""
			for done := false; !done; {
				page, err := f.worker.RunStepPage(ctx, tenant, id, step, after)
				if err != nil {
					t.Fatalf("%s: %v", step, err)
				}
				after, done = page.Last, page.Done
			}
		}
		if state, err := f.worker.CompleteCascade(ctx, tenant, id, deprovisionwf.StateCompleted); err != nil || state != deprovisionwf.StateCompleted {
			t.Fatalf("complete %s %v", state, err)
		}
	}
}

// records are the signed evidence documents of entry in order: "<version> covers <logins> leaves <unclear logins>", and
// "but back <logins>" when it left covered ones alone.
func (f *peopleFx) records(t *testing.T, entry string) []string {
	t.Helper()
	rows, err := f.admin.Query(`SELECT evidence::text, evidence_sha256, key_id, signature, completed_at FROM principal_deprovision_cascades
		WHERE scim_principal_id = $1 ORDER BY deactivated_at, part`, entry)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var (
			evidence, digest, key, signature string
			at                               time.Time
			ev                               deprovision.Evidence
		)
		if err = rows.Scan(&evidence, &digest, &key, &signature, &at); err != nil {
			t.Fatal(err)
		}
		canonical, err := policyversion.CanonicalJSON([]byte(evidence))
		if err != nil || json.Unmarshal(canonical, &ev) != nil {
			t.Fatal(err)
		}
		if reason := f.ring.VerifyBytes(deprovision.EvidenceDomain, canonical, key, signature, at); !decisionlog.VerdictValid(reason) || scimDigest(string(canonical)) != digest {
			t.Fatalf("the evidence does not verify: %s", reason)
		}
		covers := ev.LoginPrincipalIDs
		if ev.Version == "1" && ev.LoginPrincipalID != nil {
			covers = []string{*ev.LoginPrincipalID}
		}
		one := record(ev.Version, covers, ev.UnclearLoginPrincipalIDs)
		if len(ev.ReturnedLoginPrincipalIDs) > 0 {
			one += fmt.Sprint(" but back ", ev.ReturnedLoginPrincipalIDs)
		}
		out = append(out, one)
	}
	return out
}

func record(version string, covers, leaves []string) string {
	return fmt.Sprint(version, " covers ", covers, " leaves ", leaves)
}

func (f *peopleFx) wantRecords(t *testing.T, when, entry string, want ...string) {
	t.Helper()
	if got := f.records(t, entry); !slices.Equal(got, want) {
		t.Errorf("%s: the evidence is\n%s\nwant\n%s", when, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// toDecide is the runbook's list for tenant, as the application role and as the owner: "<what> <user name> <subject> <holds>".
func (f *peopleFx) toDecide(t *testing.T, tenant string) []string {
	t.Helper()
	var lists [][]string
	for _, db := range []*sql.DB{f.app, f.admin} {
		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		list := []string{}
		for _, statement := range loginRunbookSQL(t, "7. Finish a deactivation that left sign-ins to you", tenant) {
			statement = strings.ReplaceAll(statement, personIssuer, cascadeIssuer)
			if !strings.HasPrefix(strings.TrimSpace(statement), "WITH") {
				if _, err = conn.ExecContext(context.Background(), statement); err != nil {
					t.Fatal(err)
				}
				continue
			}
			rows, err := conn.QueryContext(context.Background(), statement)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var what, subject, issuer, login string
				var user, external, entry, now sql.NullString
				var first time.Time
				var holds int
				if err = rows.Scan(&what, &user, &external, &entry, &subject, &issuer, &login, &first, &now, &holds); err != nil {
					t.Fatal(err)
				}
				if time.Since(first) > time.Hour || time.Since(first) < -time.Hour {
					t.Errorf("the first sign-in of %s was at %s", subject, first)
				}
				list = append(list, fmt.Sprintf("%s %s %s %d", what, user.String, subject, holds))
			}
			if err = rows.Err(); err != nil {
				t.Fatal(err)
			}
		}
		_ = conn.Close()
		lists = append(lists, list)
	}
	if !slices.Equal(lists[0], lists[1]) {
		t.Fatalf("the application role lists %q, the owner %q", lists[0], lists[1])
	}
	return lists[0]
}

func (f *peopleFx) wantToDecide(t *testing.T, when string, want ...string) {
	t.Helper()
	if got := f.toDecide(t, tenantA); !slices.Equal(got, want) {
		t.Errorf("%s: the runbook lists %q, want %q", when, got, want)
	}
	if got := f.toDecide(t, tenantB); len(got) != 0 {
		t.Errorf("%s: the runbook lists %q in tenant B, want nothing", when, got)
	}
}

// wantUnclear checks what the metric has told since before, and returns the count.
func (f *peopleFx) wantUnclear(t *testing.T, when string, before, want float64) float64 {
	t.Helper()
	got := metricValue(t, f.d.metrics, "control_api_scim_deprovision_logins_total", "result", "unclear")
	if got != before+want {
		t.Errorf("%s: %v unclear logins counted, want %v", when, got-before, want)
	}
	return got
}

// both lives a step in both tenants and returns the two answers, tenant A's first.
func both(step func(tenant string) string) [2]string { return [2]string{step(tenantA), step(tenantB)} }

var tenants = [2]string{tenantA, tenantB}

// TestRenamedAtTheProviderThenDeactivated: the provider renames a person, the person signs in, SCIM renames the entry, and
// the entry is deactivated. When the external id is the subject everything of the login ends. When it is not, nothing
// proves the login: it is left, told, and finished by the runbook's step, without giving the person access back.
func TestRenamedAtTheProviderThenDeactivated(t *testing.T) {
	f := newPeopleFx(t)
	t.Run("the external id is the subject", func(t *testing.T) {
		entry := both(func(tenant string) string { return f.create(t, tenant, "sub-ruth", "ruth@example.com") })
		login := both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "sub-ruth", "ruth@example.com") })
		for i, tenant := range tenants {
			f.hold(t, tenant, login[i])
			if again := f.signIn(t, tenant, cascadeIssuer, "sub-ruth", "ruth.new@example.com"); again != login[i] {
				t.Fatalf("after the rename the person acts as %s, want %s", again, login[i])
			}
			f.put(t, tenant, entry[i], "sub-ruth", "ruth.new@example.com", true, http.StatusOK)
		}
		f.deactivate(t, tenantA, entry[0])
		f.cascade(t, tenantA, entry[0])
		f.wantStand(t, "after the deactivation", tenantA, login[0], "")
		f.wantStand(t, "tenant B", tenantB, login[1], everything)
		f.wantRecords(t, "after the deactivation", entry[0], record("1", login[:1], nil))
		f.wantToDecide(t, "after the deactivation")
	})
	for _, c := range []struct {
		name, subject string
		scimRenames   bool
		left          string // what the login has after the deactivation
	}{
		{"the external id is not the subject", "opaque-1", true, "delegation approval agent"},
		{"deactivated before SCIM renames", "opaque-2", false, everything},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := metricValue(t, f.d.metrics, "control_api_scim_deprovision_logins_total", "result", "unclear")
			external, user := "ext-"+c.subject, c.subject+"@example.com"
			entry := both(func(tenant string) string { return f.create(t, tenant, external, user) })
			both(func(tenant string) string { return f.create(t, tenant, "colleague-"+c.subject, "colleague."+user) })
			login := both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, c.subject, user) })
			for i, tenant := range tenants {
				f.hold(t, tenant, login[i])
				f.signIn(t, tenant, cascadeIssuer, c.subject, "new."+user)
				if c.scimRenames {
					f.put(t, tenant, entry[i], external, "new."+user, true, http.StatusOK)
				}
			}
			now := user
			if c.scimRenames {
				now = "new." + user
			}
			f.deactivate(t, tenantA, entry[0])
			f.cascade(t, tenantA, entry[0])
			f.wantStand(t, "after the deactivation", tenantA, login[0], c.left)
			f.wantRecords(t, "after the deactivation", entry[0], record("2", nil, login[:1]))
			f.wantToDecide(t, "after the deactivation", "decide "+now+" "+c.subject+" 3")
			f.wantUnclear(t, "after the deactivation", before, 1)
			f.wantGate(t, "the session under the provider's name", tenantA, login[0], c.subject, "new."+user, map[bool]string{true: "user_name"}[c.scimRenames])

			// The sign-in says that it is a colleague now. The list still holds what the deactivation left.
			f.signIn(t, tenantA, cascadeIssuer, c.subject, "colleague."+user)
			f.wantToDecide(t, "after a sign-in under a colleague's name", "decide "+now+" "+c.subject+" 3")

			// The operator's step: the login's subject as external id, still inactive, then the old one back.
			f.put(t, tenantA, entry[0], c.subject, now, false, http.StatusOK)
			f.put(t, tenantA, entry[0], external, now, false, http.StatusOK)
			f.cascade(t, tenantA, entry[0])
			f.wantStand(t, "after the operator's step", tenantA, login[0], "")
			f.wantStand(t, "tenant B", tenantB, login[1], everything)
			f.wantRecords(t, "after the operator's step", entry[0], record("2", nil, login[:1]), record("1", login[:1], nil))
			f.wantToDecide(t, "after the operator's step")
			f.wantGate(t, "the settled sign-in under a name no entry has", tenantA, login[0], c.subject, "any."+user, "login")
			f.wantGate(t, "tenant B's person of the same id", tenantB, login[1], c.subject, "any."+user, "")
			if got := f.scim(t, http.MethodGet, "/scim/v2/Users/"+entry[0], "", scimTokenA); !strings.Contains(got.body, `"active":false`) || !strings.Contains(got.body, external) {
				t.Errorf("after the operator's step the entry is %s", got.body)
			}
		})
	}
}

// wantGate asks the login gate about a session of login that holds subject and userName: by is what refuses it, "" when
// it is admitted. Each question is a new session to a new gate, as in the next minute.
func (f *peopleFx) wantGate(t *testing.T, when, tenant, login, subject, userName, by string) {
	t.Helper()
	s := liveSession("gate-"+f.id(), tenant, login, "csrf", "admins")
	s.Subject, s.UserName = subject, userName
	refused, match, err := newSCIMLoginGate(scim.NewPostgresStore(f.app), f.app, nil).Deprovisioned(context.Background(), s)
	if err != nil || match != by && refused || refused != (by != "") {
		t.Errorf("%s: refused %t by %q (%v), want %q", when, refused, match, err, by)
	}
}

// TestSettledLoginNeedsAnActiveEntry: a login that a deactivation settled is refused also when its session leads to no
// entry, until an active entry leads to it or its person's own entry is active again. Any other login that leads to no
// entry is admitted, as before, also the same id in the other tenant.
func TestSettledLoginNeedsAnActiveEntry(t *testing.T) {
	f := newPeopleFx(t)
	entry := both(func(tenant string) string { return f.create(t, tenant, "ext-ida", "ida@example.com") })
	ida := both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "opaque-ida", "ida@example.com") })
	visitor := f.signIn(t, tenantA, cascadeIssuer, "visitor", "visitor@example.com")
	const fresh = "ida.new@example.com"
	f.deactivate(t, tenantA, entry[0])
	f.wantGate(t, "an unclear login", tenantA, ida[0], "opaque-ida", fresh, "")
	f.put(t, tenantA, entry[0], "opaque-ida", "ida@example.com", false, http.StatusOK)
	f.wantGate(t, "between the two steps", tenantA, ida[0], "opaque-ida", fresh, "external_id")
	f.put(t, tenantA, entry[0], "ext-ida", "ida@example.com", false, http.StatusOK)
	f.wantGate(t, "a settled login", tenantA, ida[0], "opaque-ida", fresh, "login")
	f.wantGate(t, "tenant B's person of the same id", tenantB, ida[1], "opaque-ida", fresh, "")
	f.wantGate(t, "a person who never had an entry", tenantA, visitor, "visitor", "visitor@example.com", "")

	// The person comes back before SCIM says so, then with an entry of the name, then with one of the subject.
	f.put(t, tenantA, entry[0], "left-ida", "left.ida@example.com", false, http.StatusOK)
	f.wantGate(t, "back before the entry", tenantA, ida[0], "opaque-ida", fresh, "login")
	back := f.create(t, tenantA, "emp-ida", fresh)
	f.wantGate(t, "back with an entry of the name", tenantA, ida[0], "opaque-ida", fresh, "")
	f.put(t, tenantA, back, "opaque-ida", "other.ida@example.com", true, http.StatusOK)
	f.wantGate(t, "back with an entry of the subject", tenantA, ida[0], "opaque-ida", fresh, "")

	// The same entry is active again; what an earlier deactivation settled says nothing about the next one.
	jon := f.create(t, tenantA, "ext-jon", "jon@example.com")
	login := f.signIn(t, tenantA, cascadeIssuer, "opaque-jon", "jon@example.com")
	f.deactivate(t, tenantA, jon)
	f.put(t, tenantA, jon, "opaque-jon", "jon@example.com", false, http.StatusOK)
	f.put(t, tenantA, jon, "ext-jon", "jon@example.com", false, http.StatusOK)
	f.wantGate(t, "the next settled login", tenantA, login, "opaque-jon", "jon.new@example.com", "login")
	f.put(t, tenantA, jon, "ext-jon", "jon@example.com", true, http.StatusOK)
	f.wantGate(t, "after the reactivation", tenantA, login, "opaque-jon", "jon.new@example.com", "")
	f.deactivate(t, tenantA, jon)
	f.wantGate(t, "unclear in the second deactivation", tenantA, login, "opaque-jon", "jon.new@example.com", "")

	// The operator proves an earlier sign-in: the current one is refused while the entry does not hold its subject.
	sam := f.create(t, tenantA, "sub-sam-1", "sam@example.com")
	f.signIn(t, tenantA, cascadeIssuer, "sub-sam-1", "sam@example.com")
	f.put(t, tenantA, sam, "sub-sam-2", "sam@example.com", true, http.StatusOK)
	current := f.signIn(t, tenantA, cascadeIssuer, "sub-sam-2", "sam@example.com")
	f.deactivate(t, tenantA, sam)
	f.put(t, tenantA, sam, "sub-sam-1", "sam@example.com", false, http.StatusOK)
	f.wantGate(t, "the current sign-in between the two steps", tenantA, current, "sub-sam-2", "sam.new@example.com", "login")

	// A row that an older control API wrote names its one login in the old column.
	lea := f.create(t, tenantA, "ext-lea", "lea@example.com")
	older := f.signIn(t, tenantA, cascadeIssuer, "opaque-lea", "")
	f.deactivate(t, tenantA, lea)
	f.wantGate(t, "before the older row", tenantA, older, "opaque-lea", "lea.new@example.com", "")
	f.exec(t, `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at, login_principal_id, sessions_revoked, created_at, part)
		SELECT $1, tenant_id, id, deactivated_at, $2, 0, now(), 2 FROM principals WHERE id = $3`, f.id(), older, lea)
	f.wantGate(t, "an older row", tenantA, older, "opaque-lea", "lea.new@example.com", "login")
}

// TestUnclearLoginsFinishedOneByOne: an operator finishes two unclear logins, one after the other. Each record names as left
// only what is still left, and so does its audit row.
func TestUnclearLoginsFinishedOneByOne(t *testing.T) {
	f := newPeopleFx(t)
	const user = "zoe@example.com"
	entry := both(func(tenant string) string { return f.create(t, tenant, "ext-zoe", user) })
	first := both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "opaque-zoe-1", user) })
	second := both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "opaque-zoe-2", user) })
	for i, tenant := range tenants {
		f.hold(t, tenant, first[i])
		f.hold(t, tenant, second[i])
	}
	f.deactivate(t, tenantA, entry[0])
	f.wantToDecide(t, "after the deactivation", "decide "+user+" opaque-zoe-1 3", "decide "+user+" opaque-zoe-2 3")
	for _, external := range []string{"opaque-zoe-1", "ext-zoe", "opaque-zoe-2", "ext-zoe"} {
		f.put(t, tenantA, entry[0], external, user, false, http.StatusOK)
	}
	f.cascade(t, tenantA, entry[0])
	f.wantRecords(t, "after both", entry[0], record("2", nil, []string{first[0], second[0]}), record("2", first[:1], second[:1]), record("1", second[:1], nil))
	f.wantToDecide(t, "after both")
	var counted string
	if err := f.admin.QueryRow(`SELECT string_agg(payload_redacted->>'logins' || '+' || (payload_redacted->>'logins_unclear'), ' ' ORDER BY occurred_at)
		FROM audit_events WHERE payload_redacted->>'principal_sha256' = $1 AND payload_redacted->>'logins' IS NOT NULL`, scimDigest(entry[0])).Scan(&counted); err != nil || counted != "0+2 1+1 1+0" {
		t.Errorf("the audit rows count %q (%v), want 0+2 1+1 1+0", counted, err)
	}
	f.wantStand(t, "tenant B", tenantB, first[1], everything)
	f.wantStand(t, "tenant B", tenantB, second[1], everything)
}

// TestSubjectOfAnotherPersonAtTheOldIssuer: two issuers gave the subject 1001, the old one to Anna and the new one to Ben.
// Anna's deactivation does not take the old sign-in for Ben's: it is counted and listed, and only an action by hand ends
// it. And a sign-in of the old issuer whose subject is the external id of a deactivated person, but which belongs to
// somebody who works here, is listed for an action by hand, though no deactivation could count it.
func TestSubjectOfAnotherPersonAtTheOldIssuer(t *testing.T) {
	f := newPeopleFx(t)
	anna := both(func(tenant string) string { return f.create(t, tenant, "1001", "anna@example.com") })
	old := both(func(tenant string) string { return f.signIn(t, tenant, oldIssuer, "1001", "anna@example.com") })
	ben := [2]string{}
	for i, tenant := range tenants {
		f.hold(t, tenant, old[i])
		f.put(t, tenant, anna[i], "2002", "anna@example.com", true, http.StatusOK)
		ben[i] = f.create(t, tenant, "1001", "ben@example.com")
	}
	f.deactivate(t, tenantA, anna[0])
	f.cascade(t, tenantA, anna[0])
	f.wantStand(t, "Anna's sign-in at the old issuer", tenantA, old[0], everything)
	f.wantRecords(t, "Anna", anna[0], record("2", nil, old[:1]))
	unclear := f.wantUnclear(t, "Anna", 0, 1)
	f.wantToDecide(t, "Anna", "decide anna@example.com 1001 3")
	f.put(t, tenantA, anna[0], "1001", "anna@example.com", false, http.StatusConflict)
	f.wantStand(t, "tenant B", tenantB, old[1], everything)
	f.deactivate(t, tenantA, ben[0])
	f.cascade(t, tenantA, ben[0])
	f.wantUnclear(t, "Ben", unclear, 0)
	f.wantRecords(t, "Ben", ben[0], record("1", nil, nil))
	f.wantStand(t, "Anna's approvals after Ben's deactivation", tenantA, old[0], "delegation approval agent")
	f.wantToDecide(t, "Anna and Ben", "by hand ben@example.com 1001 3", "decide anna@example.com 1001 3")
	held := f.held[tenantA+" "+old[0]]
	f.exec(t, fmt.Sprintf(`BEGIN; SET LOCAL session_replication_role = replica; -- a week at once
		UPDATE principals SET deactivated_at = deactivated_at - interval '8 days' WHERE id IN ('%s', '%s');
		UPDATE delegations SET expires_at = now() WHERE id = '%s'; UPDATE hitl_approval_requests SET expires_at = now() WHERE id = '%s';
		UPDATE agents SET sponsor_principal_id = '%s' WHERE id = '%s'; COMMIT`, anna[0], ben[0], held[1], held[2], f.id(), held[3]))
	f.wantToDecide(t, "after the actions by hand, a week later")

	fay := both(func(tenant string) string { return f.create(t, tenant, "ext-fay", "fay@example.com") })
	theirs := both(func(tenant string) string { return f.signIn(t, tenant, oldIssuer, "3003", "fay@example.com") })
	eve := both(func(tenant string) string { return f.create(t, tenant, "3003", "eve@example.com") })
	for i, tenant := range tenants {
		f.hold(t, tenant, theirs[i])
	}
	f.deactivate(t, tenantA, eve[0])
	f.cascade(t, tenantA, eve[0])
	f.wantToDecide(t, "a sign-in of somebody who works here", "by hand eve@example.com 3003 3")
	if got := f.scim(t, http.MethodGet, "/scim/v2/Users/"+fay[0], "", scimTokenA); !strings.Contains(got.body, `"active":true`) {
		t.Errorf("Fay's entry is %s", got.body)
	}
}

// TestNewExternalIDThenDeactivated: a person gets another external id, signs in under it, and is deactivated. The login
// of the external id is covered; the one from before is told. When one request brings the external id and deactivates,
// both are proven, and one cascade with one record settles both. So does a sign-in of the same subject at the issuer's
// earlier address.
func TestNewExternalIDThenDeactivated(t *testing.T) {
	f := newPeopleFx(t)
	entry := both(func(tenant string) string { return f.create(t, tenant, "sub-1", "sam@example.com") })
	first := both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "sub-1", "sam@example.com") })
	var second, old [2]string
	for i, tenant := range tenants {
		f.hold(t, tenant, first[i])
		f.put(t, tenant, entry[i], "sub-2", "sam@example.com", true, http.StatusOK)
		second[i] = f.signIn(t, tenant, cascadeIssuer, "sub-2", "sam@example.com")
		old[i] = f.signIn(t, tenant, oldIssuer, "sub-2", "sam@example.com")
		f.hold(t, tenant, second[i])
		f.hold(t, tenant, old[i])
	}
	f.deactivate(t, tenantA, entry[0])
	f.cascade(t, tenantA, entry[0])
	f.wantStand(t, "the login of the external id", tenantA, second[0], "")
	f.wantStand(t, "the login at the earlier issuer address", tenantA, old[0], "")
	f.wantStand(t, "the login of the earlier external id", tenantA, first[0], "delegation approval agent")
	f.wantRecords(t, "after the deactivation", entry[0], record("2", []string{second[0], old[0]}, first[:1]))
	f.wantToDecide(t, "after the deactivation", "decide sam@example.com sub-1 3")
	for _, login := range []string{first[1], second[1], old[1]} {
		f.wantStand(t, "tenant B", tenantB, login, everything)
	}

	// The next person: the login of the new external id is known, and one request brings it and deactivates.
	entry = both(func(tenant string) string { return f.create(t, tenant, "sub-3", "tess@example.com") })
	first = both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "sub-3", "tess@example.com") })
	second = both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "sub-4", "") })
	for i, tenant := range tenants {
		f.hold(t, tenant, first[i])
		f.hold(t, tenant, second[i])
	}
	f.put(t, tenantA, entry[0], "sub-4", "tess@example.com", false, http.StatusOK)
	f.cascade(t, tenantA, entry[0])
	f.wantStand(t, "the stored external id's login", tenantA, first[0], "")
	f.wantStand(t, "the request's external id's login", tenantA, second[0], "")
	f.wantRecords(t, "one request", entry[0], record("2", []string{first[0], second[0]}, nil))
	for _, login := range []string{first[1], second[1]} {
		f.wantStand(t, "tenant B", tenantB, login, everything)
	}
	var logins string
	if err := f.admin.QueryRow(`SELECT payload_redacted->>'logins' || ' and ' || (payload_redacted->>'logins_unclear') FROM audit_events
		WHERE action = $1 AND payload_redacted->>'principal_sha256' = $2`, scimDeprovisioned, scimDigest(entry[0])).Scan(&logins); err != nil || logins != "2 and 0" {
		t.Errorf("the audit row counts %q logins (%v), want 2 and 0", logins, err)
	}
}

// TestEntryHandedToAnotherPersonThenDeactivated: an entry goes from Anna to Ben and is deactivated as Ben's. Anna's login
// keeps everything and is told; nobody can take it by the runbook's step once Anna has an entry of her own.
func TestEntryHandedToAnotherPersonThenDeactivated(t *testing.T) {
	f := newPeopleFx(t)
	entry := both(func(tenant string) string { return f.create(t, tenant, "sub-anna", "anna@example.com") })
	anna := both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "sub-anna", "anna@example.com") })
	var ben [2]string
	for i, tenant := range tenants {
		f.hold(t, tenant, anna[i])
		f.put(t, tenant, entry[i], "sub-ben", "ben@example.com", true, http.StatusOK)
		ben[i] = f.signIn(t, tenant, cascadeIssuer, "sub-ben", "ben@example.com")
		f.hold(t, tenant, ben[i])
	}
	f.deactivate(t, tenantA, entry[0])
	f.cascade(t, tenantA, entry[0])
	f.wantStand(t, "Ben", tenantA, ben[0], "")
	f.wantStand(t, "Anna", tenantA, anna[0], "delegation approval agent") // the handover ended the session
	f.wantRecords(t, "after the deactivation", entry[0], record("2", ben[:1], anna[:1]))
	f.wantToDecide(t, "after the deactivation", "decide ben@example.com sub-anna 3")

	own := f.create(t, tenantA, "sub-anna", "anna@example.com")
	f.wantToDecide(t, "Anna has an entry of her own")
	f.put(t, tenantA, entry[0], "sub-anna", "ben@example.com", false, http.StatusConflict)
	f.deactivate(t, tenantA, entry[0])
	f.cascade(t, tenantA, entry[0])
	f.wantStand(t, "Anna after Ben's second deactivation", tenantA, anna[0], "delegation approval agent")
	f.wantRecords(t, "after the second deactivation", entry[0], record("2", ben[:1], anna[:1]))
	f.deactivate(t, tenantA, own)
	f.cascade(t, tenantA, own)
	f.wantStand(t, "Anna after her own deactivation", tenantA, anna[0], "")
	f.wantRecords(t, "Anna's own", own, record("1", anna[:1], nil))
	for _, login := range []string{ben[1]} {
		f.wantStand(t, "tenant B", tenantB, login, everything)
	}
	f.wantStand(t, "tenant B's Anna", tenantB, anna[1], "delegation approval agent")
}

// TestReturnedUnderANewEntryThenDeactivated: a person leaves, comes back under a new entry with the same sign-in, and is
// given new rights. Repeating the first deactivation takes nothing; the new entry's own deactivation takes it all.
func TestReturnedUnderANewEntryThenDeactivated(t *testing.T) {
	f := newPeopleFx(t)
	entry := both(func(tenant string) string { return f.create(t, tenant, "sub-vera", "vera@example.com") })
	login := both(func(tenant string) string { return f.signIn(t, tenant, cascadeIssuer, "sub-vera", "vera@example.com") })
	f.hold(t, tenantA, login[0])
	f.hold(t, tenantB, login[1])
	f.deactivate(t, tenantA, entry[0])
	f.cascade(t, tenantA, entry[0])
	f.wantStand(t, "after the first deactivation", tenantA, login[0], "")

	f.put(t, tenantA, entry[0], "left-vera", "left.vera@example.com", false, http.StatusOK) // the provider frees the names
	back := f.create(t, tenantA, "sub-vera", "vera@example.com")
	if again := f.signIn(t, tenantA, cascadeIssuer, "sub-vera", "vera@example.com"); again != login[0] {
		t.Fatalf("the person who came back acts as %s, want %s", again, login[0])
	}
	f.hold(t, tenantA, login[0])
	f.deactivate(t, tenantA, entry[0])
	f.put(t, tenantA, entry[0], "left-vera-2", "left.vera@example.com", false, http.StatusOK)
	f.cascade(t, tenantA, entry[0])
	f.wantStand(t, "after the first entry was deactivated again", tenantA, login[0], everything)
	f.wantRecords(t, "the first entry", entry[0], record("1", login[:1], nil))
	f.wantToDecide(t, "back at work")

	f.deactivate(t, tenantA, back)
	f.cascade(t, tenantA, back)
	f.wantStand(t, "after the new entry's deactivation", tenantA, login[0], "")
	f.wantRecords(t, "the new entry", back, record("1", login[:1], nil))

	// The next time the new entry's external id is not the subject: the sign-in belongs to it by the name only. The first
	// entries settled it once, but not what it has now.
	f.put(t, tenantA, back, "left-vera-3", "left.vera.2@example.com", false, http.StatusOK)
	third := f.create(t, tenantA, "employee-77", "vera@example.com")
	f.signIn(t, tenantA, cascadeIssuer, "sub-vera", "vera@example.com")
	f.hold(t, tenantA, login[0])
	before := f.wantUnclear(t, "so far", 0, 0)
	f.deactivate(t, tenantA, third)
	f.cascade(t, tenantA, third)
	f.wantUnclear(t, "under another external id", before, 1)
	f.wantToDecide(t, "under another external id", "decide vera@example.com sub-vera 3")
	f.put(t, tenantA, third, "sub-vera", "vera@example.com", false, http.StatusOK)
	f.put(t, tenantA, third, "employee-77", "vera@example.com", false, http.StatusOK)
	f.cascade(t, tenantA, third)
	f.wantStand(t, "after the operator's step", tenantA, login[0], "")
	f.wantToDecide(t, "after the operator's step")
	f.wantStand(t, "tenant B", tenantB, login[1], everything)
}

// waiting is the runbook's list of what a worker would do with each sign-in that waits in tenant A, the same as the
// application role and as the owner: "<worker> <deactivated user> <subject> <signs in as> <external id> <active>".
func (f *peopleFx) waiting(t *testing.T) []string {
	t.Helper()
	ctx := context.Background()
	var lists [2][]string
	for i, db := range []*sql.DB{f.app, f.admin} {
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range markedRunbookSQL(t, "waiting-sign-ins", tenantA) {
			if !strings.HasPrefix(strings.TrimSpace(statement), "WITH") {
				if _, err = conn.ExecContext(ctx, statement); err != nil {
					t.Fatal(err)
				}
				continue
			}
			rows, err := conn.QueryContext(ctx, statement)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var worker, old, login string
				var subject, as, id, external sql.NullString
				var active sql.NullBool
				if err = rows.Scan(&worker, &old, &login, &subject, &as, &id, &external, &active); err != nil {
					t.Fatal(err)
				}
				lists[i] = append(lists[i], strings.Join(strings.Fields(fmt.Sprintf("%s %s %s %s %s %t", worker, old, subject.String, as.String, external.String, active.Bool)), " "))
			}
			if err = rows.Err(); err != nil {
				t.Fatal(err)
			}
		}
		_ = conn.Close()
	}
	if !slices.Equal(lists[0], lists[1]) {
		t.Fatalf("the application role lists %q, the owner %q", lists[0], lists[1])
	}
	return lists[0]
}

func (f *peopleFx) wantWaiting(t *testing.T, when string, want ...string) {
	t.Helper()
	if got := f.waiting(t); !slices.Equal(got, want) {
		t.Errorf("%s: the runbook says %q, want %q", when, got, want)
	}
}

// begin runs the first page of the one pending cascade of entry, and no more.
func (f *peopleFx) begin(t *testing.T, tenant, entry string) {
	t.Helper()
	pending, err := deprovision.Pending(context.Background(), f.app, tenant, entry)
	if err != nil || len(pending) == 0 {
		t.Fatalf("pending %v (%v)", pending, err)
	}
	if _, err = f.worker.RunStepPage(context.Background(), tenant, pending[0], deprovisionwf.StepDelegations, ""); err != nil {
		t.Fatal(err)
	}
}

// TestReturnedBeforeTheCascadeRan: nobody ran the cascade of a deactivation, and the person came back under a new entry
// with their subject as external id. The late cascade leaves alone what they hold and says so, and the runbook's list says
// it before. It ends what somebody holds who came back under an entry of the same user name only, or of whom no sign-in is
// recorded since. When the external id was a mistake, the list of section 7 has the login from the correction on, whether
// the cascade has ended or not, and its steps settle the login after all.
func TestReturnedBeforeTheCascadeRan(t *testing.T) {
	f := newPeopleFx(t)
	leave := func(name string) (string, string) { // deactivated, no worker, and the provider frees the names
		entry := f.create(t, tenantA, "sub-"+name, name+"@example.com")
		login := f.signIn(t, tenantA, cascadeIssuer, "sub-"+name, name+"@example.com")
		f.deactivate(t, tenantA, entry)
		f.put(t, tenantA, entry, "left-"+name, "left."+name+"@example.com", false, http.StatusOK)
		return entry, login
	}
	comeBack := func(name, external, login string) string {
		entry := f.create(t, tenantA, external, name+"@example.com")
		if again := f.signIn(t, tenantA, cascadeIssuer, "sub-"+name, name+"@example.com"); again != login {
			t.Fatalf("the person who came back acts as %s, want %s", again, login)
		}
		f.hold(t, tenantA, login)
		return entry
	}
	for _, c := range []struct {
		name  string
		ended bool // the cascade, before the mistake is found
	}{{"noor", true}, {"nils", false}} {
		old, login := leave(c.name)
		f.create(t, tenantB, "sub-"+c.name, c.name+"@example.com")
		elsewhere := f.signIn(t, tenantB, cascadeIssuer, "sub-"+c.name, c.name+"@example.com")
		f.hold(t, tenantB, elsewhere)
		back := comeBack(c.name, "sub-"+c.name, login)
		f.wantWaiting(t, c.name+" is back", "keeps left."+c.name+"@example.com sub-"+c.name+" "+c.name+"@example.com sub-"+c.name+" true")
		left := record("3", []string{login}, nil) + fmt.Sprint(" but back ", []string{login})
		if c.ended {
			f.cascade(t, tenantA, old)
			f.wantRecords(t, "the old entry", old, left)
		} else {
			f.begin(t, tenantA, old)
		}
		f.wantStand(t, c.name+", after the late cascade", tenantA, login, everything)
		f.wantToDecide(t, c.name+", back at work")

		f.put(t, tenantA, back, "employee-"+c.name, "somebody.else."+c.name+"@example.com", true, http.StatusOK) // it was somebody else's entry
		f.wantToDecide(t, c.name+", once the mistake is corrected", "decide left."+c.name+"@example.com sub-"+c.name+" 3")
		f.put(t, tenantA, old, "sub-"+c.name, "left."+c.name+"@example.com", false, http.StatusOK)
		f.put(t, tenantA, old, "left-"+c.name, "left."+c.name+"@example.com", false, http.StatusOK)
		f.wantToDecide(t, c.name+", after the operator's step")
		f.cascade(t, tenantA, old)
		f.wantStand(t, c.name+", after the operator's step", tenantA, login, "")
		f.wantToDecide(t, c.name+", after the further cascade")
		f.wantRecords(t, "the old entry after the operator's step", old, left, record("1", []string{login}, nil))
		f.wantStand(t, "tenant B", tenantB, elsewhere, everything)
	}

	byName, nameLogin := leave("omar")
	comeBack("omar", "employee-78", nameLogin)
	f.wantWaiting(t, "back by the user name only", "ends left.omar@example.com sub-omar omar@example.com employee-78 true")
	f.cascade(t, tenantA, byName)
	f.wantStand(t, "back by the user name only, after the late cascade", tenantA, nameLogin, "session")
	f.wantRecords(t, "the old entry of the same name", byName, record("1", []string{nameLogin}, nil))

	// Pia came back before the upgrade, when sign-ins were not recorded. One sign-in since makes the return provable.
	before, piaLogin := leave("pia")
	comeBack("pia", "sub-pia", piaLogin)
	f.exec(t, `DELETE FROM login_principals WHERE principal_id = $1`, piaLogin)
	f.wantWaiting(t, "back before the upgrade", "no sign-in left.pia@example.com false")
	if again := f.signIn(t, tenantA, cascadeIssuer, "sub-pia", "pia@example.com"); again != piaLogin {
		t.Fatalf("after the upgrade the person acts as %s, want %s", again, piaLogin)
	}
	f.wantWaiting(t, "signed in since the upgrade", "keeps left.pia@example.com sub-pia pia@example.com sub-pia true")
	f.exec(t, `UPDATE login_principals SET protocol = 'saml' WHERE principal_id = $1`, piaLogin)
	f.wantWaiting(t, "a SAML sign-in", "ends left.pia@example.com sub-pia pia@example.com sub-pia true")
	f.exec(t, `UPDATE login_principals SET protocol = 'oidc' WHERE principal_id = $1`, piaLogin)
	f.cascade(t, tenantA, before)
	f.wantStand(t, "signed in since the upgrade, after the late cascade", tenantA, piaLogin, everything)
	f.wantWaiting(t, "when every cascade has ended")
}

// TestColleagueCoveredByMistake: to finish somebody who left, the operator gave their entry a colleague's subject and
// deactivated it. The cascade waits. The colleague's own entry has another external id, so only the user name speaks for
// them, which it would do for somebody who left as well: the late cascade ends what they hold, unless the operator first
// follows the runbook and gives the colleague's entry their subject. Where the old entry still has that subject the answer
// is 409, and a sign-in of the colleague belongs to the old entry: that one gets its right value first. What is kept stays,
// also when the old entry's values are sent once more, and section 7 lists it from then on.
func TestColleagueCoveredByMistake(t *testing.T) {
	f := newPeopleFx(t)
	for _, c := range []struct {
		name               string
		vouched, corrected bool // corrected: the old entry has its right value again, and was deactivated with it
		signsIn            bool // after the mistake
	}{{"lena", false, true, true}, {"mila", true, true, true}, {"nina", true, false, false}, {"olga", true, false, true}} {
		name := c.name
		old := f.create(t, tenantA, "employee-old-"+name, "old."+name+"@example.com")
		theirs := f.signIn(t, tenantA, cascadeIssuer, "sub-old-"+name, "old."+name+"@example.com")
		f.hold(t, tenantA, theirs)
		own := f.create(t, tenantA, "employee-"+name, name+"@example.com")
		login := f.signIn(t, tenantA, cascadeIssuer, "sub-"+name, name+"@example.com")
		subjects := []string{"sub-" + name}
		if c.corrected {
			subjects = append(subjects, "sub-old-"+name)
		}
		for _, subject := range subjects {
			f.put(t, tenantA, old, subject, "old."+name+"@example.com", true, http.StatusOK)
			f.deactivate(t, tenantA, old)
		}
		if c.signsIn {
			f.signIn(t, tenantA, cascadeIssuer, "sub-"+name, name+"@example.com")
		}
		f.hold(t, tenantA, login)
		row := func(worker, external string) string {
			return worker + " old." + name + "@example.com sub-" + name + " " + name + "@example.com " + external + " true"
		}
		leaver := "ends old." + name + "@example.com sub-old-" + name + " old." + name + "@example.com sub-old-" + name + " false"
		want, first := "session", record("2", []string{login}, []string{theirs})
		if c.corrected {
			f.wantWaiting(t, name+", before anybody acts", row("ends", "employee-"+name), leaver)
		} else {
			waits := row("ends", "employee-"+name)
			if c.signsIn {
				waits = "ends old." + name + "@example.com sub-" + name + " old." + name + "@example.com sub-" + name + " false"
			}
			f.wantWaiting(t, name+", before anybody acts", waits)
			f.put(t, tenantA, own, "sub-"+name, name+"@example.com", true, http.StatusConflict)
			f.put(t, tenantA, old, "sub-old-"+name, "old."+name+"@example.com", false, http.StatusOK)
			f.signIn(t, tenantA, cascadeIssuer, "sub-"+name, name+"@example.com")
			f.wantWaiting(t, name+", once the old entry is corrected", row("ends", "employee-"+name), leaver)
		}
		if c.vouched {
			f.put(t, tenantA, own, "sub-"+name, name+"@example.com", true, http.StatusOK)
			want, first = everything, record("3", []string{login}, []string{theirs})+fmt.Sprint(" but back ", []string{login})
			f.wantWaiting(t, name+", with their subject", row("keeps", "sub-"+name), leaver)
		}
		if name == "nina" { // the old value is put back too early: the worker has begun, so it holds all the same
			f.begin(t, tenantA, old)
			f.put(t, tenantA, own, "employee-"+name, name+"@example.com", true, http.StatusOK)
			f.wantWaiting(t, name+", once the worker has begun", row("keeps", "employee-"+name), leaver)
		}
		f.cascade(t, tenantA, old)
		f.wantWaiting(t, name+", after the cascade")
		f.wantStand(t, name+", the colleague", tenantA, login, want)
		f.wantStand(t, name+", who left", tenantA, theirs, "")
		if got := f.records(t, old); len(got) != 2 || got[0] != first {
			t.Errorf("%s: the evidence is %q, want two records, the first %q", name, got, first)
		}
		if c.vouched {
			f.put(t, tenantA, own, "employee-"+name, name+"@example.com", true, http.StatusOK)
			f.put(t, tenantA, old, "sub-old-"+name, "old."+name+"@example.com", false, http.StatusOK) // the resumed sync
			f.deactivate(t, tenantA, old)
			f.cascade(t, tenantA, old)
			f.wantStand(t, name+", with the old external id again", tenantA, login, everything)
			if got := f.toDecide(t, tenantA); !slices.Contains(got, "decide old."+name+"@example.com sub-"+name+" 3") {
				t.Errorf("%s: what was kept is not in section 7's list: %q", name, got)
			}
		}
	}
}

// TestDeactivationWithoutALogin: a person nobody saw sign in counts as none. A sign-in whose entry nobody could tell is in
// the runbook's list while it holds something. Somebody of the same subject who signed in to tenant B only has an id in
// the session store, whose key has no tenant: it counts as covered and nothing of tenant B ends.
func TestDeactivationWithoutALogin(t *testing.T) {
	f := newPeopleFx(t)
	want := func(when string, none, covered float64) {
		t.Helper()
		for result, want := range map[string]float64{"none": none, "covered": covered, "unclear": 0} {
			if got := metricValue(t, f.d.metrics, "control_api_scim_deprovision_logins_total", "result", result); got != want {
				t.Errorf("%s: control_api_scim_deprovision_logins_total{result=%q} = %v, want %v", when, result, got, want)
			}
		}
	}
	never := f.create(t, tenantA, "ext-never", "never@example.com")
	stranger := f.signIn(t, tenantA, cascadeIssuer, "stranger", "stranger@example.com")
	f.deactivate(t, tenantA, never)
	f.cascade(t, tenantA, never)
	f.wantRecords(t, "nobody signed in", never, record("1", nil, nil))
	want("nobody signed in", 1, 0)
	f.wantToDecide(t, "the stranger holds nothing")
	f.hold(t, tenantA, stranger)
	f.wantToDecide(t, "the stranger holds something", "no user  stranger 3")

	entry := both(func(tenant string) string { return f.create(t, tenant, "sub-elsewhere", "elsewhere@example.com") })
	theirs := f.signIn(t, tenantB, cascadeIssuer, "sub-elsewhere", "elsewhere@example.com")
	f.hold(t, tenantB, theirs)
	f.deactivate(t, tenantA, entry[0])
	f.cascade(t, tenantA, entry[0])
	f.wantRecords(t, "signed in to tenant B only", entry[0], record("1", []string{theirs}, nil))
	want("signed in to tenant B only", 1, 1)
	f.wantStand(t, "tenant B", tenantB, theirs, everything)
	if rows := f.cascadeRows(t, entry[1]); len(rows) != 0 {
		t.Errorf("tenant B's person has %d cascades", len(rows))
	}
}

// deprovisioned is what the SCIM service hands to the audit sink for a deactivation of entry with logins.
func deprovisioned(entry string, logins scim.EntryLogins) scim.AuditRecord {
	return scim.AuditRecord{Action: scimDeprovisioned, Result: "disabled", TenantID: tenantA, PrincipalID: entry, ActionID: randomUUIDv7(), User: true,
		Envelope: []byte(`{"version":"1"}`), Logins: logins, Event: []byte(fmt.Sprintf(`{"specversion":"1.0","id":"%s","source":"urn:pingalert:agentguard:identity","type":%q,"subject":"principal",`+
			`"time":"2026-10-07T12:00:00Z","datacontenttype":"application/json","dataschema":"https://schemas.agentguard.pingalert.io/v1/identity-principal-v1.json",`+
			`"tenantid":%q,"idempotencykey":"further","traceparent":"00-0123456789abcdef0123456789abcdef-0123456789abcdef-01","data":{"result":"disabled","revoked_sessions":"0"}}`,
			randomUUIDv7(), scimDeprovisioned, tenantA))}
}

// logLines collects what is logged until the test ends.
func logLines(t *testing.T) *strings.Builder {
	t.Helper()
	logs := &strings.Builder{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return logs
}

// TestFirstRecordsAtOnce: two requests deactivate one person at the same moment and both find nothing recorded. The second
// waits for the first: one event, one audit row of the deactivation, and each login covered once.
func TestFirstRecordsAtOnce(t *testing.T) {
	f := newPeopleFx(t)
	entry := f.create(t, tenantA, "ext-twice", "twice@example.com")
	f.exec(t, `UPDATE principals SET active = false, deactivated_at = now() WHERE id = $1`, entry)
	first, further := f.id(), f.id()
	// Nobody can write an event until both requests are as far as they come.
	hold, err := f.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback() }()
	if _, err = hold.Exec(`LOCK TABLE outbox_events IN EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	sink := scimAuditSink{db: f.app, metrics: f.d.metrics}
	failed := make(chan error, 2)
	for _, logins := range [][]string{{first}, {first, further}} {
		rec := deprovisioned(entry, scim.EntryLogins{Theirs: logins})
		go func() { failed <- sink.Record(context.Background(), rec) }()
	}
	waiting := 0
	for end := time.Now().Add(20 * time.Second); waiting < 2 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if err = f.admin.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if waiting != 2 {
		t.Fatalf("%d requests wait, want both", waiting)
	}
	if err = hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = <-failed; err != nil {
			t.Errorf("one of two first records: %v", err)
		}
	}
	var got string
	if err = f.admin.QueryRow(`SELECT (SELECT count(*) FROM outbox_events WHERE idempotency_key = $1) || ' event, ' ||
		(SELECT count(*) FROM audit_events WHERE action = $2 AND payload_redacted->>'principal_sha256' = $3) || ' deactivation, ' ||
		(SELECT string_agg(l::text, ' ' ORDER BY l) FROM principal_deprovision_cascades c, unnest(c.login_principal_ids) l WHERE c.scim_principal_id = $4)`,
		f.deprovisionKey(t, entry), scimDeprovisioned, scimDigest(entry), entry).Scan(&got); err != nil || got != "1 event, 1 deactivation, "+first+" "+further {
		t.Errorf("two first records leave %s (%v), want one event, one deactivation and each login once", got, err)
	}
}

// TestUnclearLoginsAreToldAfterAnInterruptedAttempt: an attempt commits its record and ends before it counts. The next one
// finds the record, covers nothing new, and tells about the unclear logins; once the person is marked audited, nobody
// repeats it.
func TestUnclearLoginsAreToldAfterAnInterruptedAttempt(t *testing.T) {
	f := newPeopleFx(t)
	entry := f.create(t, tenantA, "ext-cut", "cut@example.com")
	f.exec(t, `UPDATE principals SET active = false, deactivated_at = now() WHERE id = $1`, entry)
	logins := scim.EntryLogins{Theirs: []string{f.id()}, Unclear: []string{f.id()}}
	attempt := func(when string, want float64) {
		t.Helper()
		logs, metrics := logLines(t), newCompositionMetrics()
		if err := (scimAuditSink{db: f.app, metrics: metrics}).Record(context.Background(), deprovisioned(entry, logins)); err != nil {
			t.Fatal(err)
		}
		if got := metricValue(t, metrics, "control_api_scim_deprovision_logins_total", "result", "unclear"); got != want {
			t.Errorf("%s: %v unclear logins are told, want %v", when, got, want)
		}
		if got := strings.Count(logs.String(), "identity.deprovision_logins_unclear"); got != int(want) {
			t.Errorf("%s: %d warnings, want %v", when, got, want)
		}
	}
	attempt("the attempt that ends after its commit", 1)
	attempt("the next attempt", 1)
	f.exec(t, `UPDATE principals SET audited = true WHERE id = $1`, entry)
	attempt("a repeated deactivation", 0)
}

// TestDeprovisionOnAnOlderDatabaseSaysWhy: on a database whose cascades have no room for several logins the deactivation is
// answered 503, the person is inactive, and the log names the kind of cause and no id.
func TestDeprovisionOnAnOlderDatabaseSaysWhy(t *testing.T) {
	f := newPeopleFx(t)
	entry := f.create(t, tenantA, "ext-older", "older@example.com")
	done := f.create(t, tenantA, "sub-done", "done@example.com")
	f.signIn(t, tenantA, cascadeIssuer, "sub-done", "done@example.com")
	f.deactivate(t, tenantA, done)
	f.exec(t, `ALTER TABLE principal_deprovision_cascades DROP COLUMN login_principal_ids CASCADE`)
	for op, id := range map[string]string{"record": entry, "covered": done} {
		logs := logLines(t)
		if r := f.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusServiceUnavailable {
			t.Errorf("%s: DELETE = %d %s, want 503", op, r.code, r.body)
		}
		if want := "msg=identity.deprovision_unrecorded op=" + op + " cause=schema"; !strings.Contains(logs.String(), want) || strings.Contains(logs.String(), id) {
			t.Errorf("%s: logged %q, want %q and no id", op, logs, want)
		}
	}
	if got := f.scim(t, http.MethodGet, "/scim/v2/Users/"+entry, "", scimTokenA); !strings.Contains(got.body, `"active":false`) {
		t.Errorf("the entry is %s", got.body)
	}
}

// TestFurtherLoginsAreRecordedOnce: of several requests at once that prove one login of an inactive person, one records it,
// with one audit row and no second event. The same holds after the outbox lost the first event.
func TestFurtherLoginsAreRecordedOnce(t *testing.T) {
	f := newPeopleFx(t)
	entry := f.create(t, tenantA, "ext-many", "many@example.com")
	login := f.signIn(t, tenantA, cascadeIssuer, "sub-many", "many@example.com")
	f.deactivate(t, tenantA, entry)
	count := func(q string, args ...any) (n int) {
		t.Helper()
		if err := f.admin.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	sink := scimAuditSink{db: f.app, metrics: f.d.metrics}
	prove := func(login string) {
		t.Helper()
		var all sync.WaitGroup
		for range 6 {
			rec := deprovisioned(entry, scim.EntryLogins{Theirs: []string{login}})
			all.Go(func() {
				if err := sink.Record(context.Background(), rec); err != nil {
					t.Error(err)
				}
			})
		}
		all.Wait()
	}
	want := func(when string, parts, further int) {
		t.Helper()
		if n := count(`SELECT count(*) FROM principal_deprovision_cascades WHERE scim_principal_id = $1`, entry); n != parts {
			t.Errorf("%s: %d cascades, want %d", when, n, parts)
		}
		if n := count(`SELECT count(*) FROM audit_events WHERE action = 'identity.principal.logins_deprovisioned' AND payload_redacted->>'principal_sha256' = $1`, scimDigest(entry)); n != further {
			t.Errorf("%s: %d audit rows of further logins, want %d", when, n, further)
		}
	}
	prove(login)
	want("six requests at once", 2, 1)
	if n := count(`SELECT count(*) FROM outbox_events WHERE idempotency_key = $1`, f.deprovisionKey(t, entry)); n != 1 {
		t.Errorf("%d events of one deactivation", n)
	}
	if got := metricValue(t, f.d.metrics, "control_api_scim_deprovision_logins_total", "result", "covered"); got != 1 {
		t.Errorf("covered logins counted %v, want 1", got)
	}
	f.exec(t, `DELETE FROM outbox_events WHERE idempotency_key = $1`, f.deprovisionKey(t, entry))
	prove(f.id())
	want("after the outbox lost the event", 3, 2)
	if n := count(`SELECT count(*) FROM outbox_events WHERE idempotency_key = $1`, f.deprovisionKey(t, entry)); n != 0 {
		t.Errorf("after the outbox lost the event: %d events of a deactivation that was published before", n)
	}
	left, err := sink.Uncovered(context.Background(), tenantA, entry, []string{login, theLast})
	if err != nil || !slices.Equal(left, []string{theLast}) {
		t.Errorf("uncovered %v (%v), want only the login nobody proved", left, err)
	}
	if left, err = sink.Uncovered(context.Background(), tenantB, entry, []string{theLast}); err != nil || len(left) != 0 {
		t.Errorf("tenant B sees %v (%v) of tenant A's person", left, err)
	}
}

const theLast = "018f6b2a-7c3e-7a11-9b4d-0000000effff"
