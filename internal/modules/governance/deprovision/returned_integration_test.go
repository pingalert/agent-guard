//go:build integration

package deprovision

// A cascade that runs late: by then a covered login can belong to an active user again. It is left alone when that is
// proven, and only then.

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"

	"github.com/lib/pq"
)

const returnIssuer = "https://idp.example.invalid"

// activeUser stores an active directory entry of tenant whose external id is external.
func activeUser(t *testing.T, tenant, kind, external string) string {
	t.Helper()
	id := newID(t)
	mustApp(t, tenant, exec(`INSERT INTO principals (id, tenant_id, external_id, kind, user_name, active) VALUES ($1::uuid, $2, $3, $4, 'name-' || $1::text, true)`,
		id, tenant, external, kind))
	return id
}

// signedIn records that login's latest sign-in, with subject, belonged to entry.
func signedIn(t *testing.T, tenant, login, protocol, subject, entry string) {
	t.Helper()
	mustApp(t, tenant, exec(`INSERT INTO login_principals (tenant_id, issuer, subject, protocol, principal_id, directory_id) VALUES ($1, $2, $3, $4, $5, $6)`,
		tenant, returnIssuer, subject, protocol, login, entry))
}

// comeBack gives login an active user of its own with its subject as external id, and a sign-in since. It returns the user.
func comeBack(t *testing.T, tenant, login string) string {
	t.Helper()
	user := activeUser(t, tenant, "user", "sub-"+login)
	signedIn(t, tenant, login, "oidc", "sub-"+login, user)
	return user
}

// leaveAgain deactivates user and records the cascade of it, which covers login.
func leaveAgain(t *testing.T, tenant, user, login string) string {
	t.Helper()
	cascade := newID(t)
	mustApp(t, tenant, func(ctx context.Context, tx *sql.Tx) error {
		var at time.Time
		if err := tx.QueryRowContext(ctx, `UPDATE principals SET active = false, deactivated_at = now() WHERE id = $1 RETURNING deactivated_at`, user).Scan(&at); err != nil {
			return err
		}
		left, err := UncoveredTx(ctx, tx, user, []string{login})
		if err != nil || !slices.Equal(left, []string{login}) {
			t.Errorf("for the new user's own deactivation %v are uncovered (%v), want %s", left, err, login)
		}
		return InsertTx(ctx, tx, Request{ID: cascade, TenantID: tenant, SCIMPrincipalID: user, DeactivatedAt: at, Logins: left, CreatedAt: time.Now().UTC().Add(-time.Hour)})
	})
	return cascade
}

func complete(t *testing.T, a *WorkflowActivities, tenant, cascade string) string {
	t.Helper()
	if got, err := runWorkflow(t, a, tenant, cascade); err != nil || got.Outcome != deprovisionwf.StateCompleted {
		t.Fatalf("the workflow ends %+v (%v)", got, err)
	}
	return cascadeState(t, cascade).evidence.String
}

func wantReturned(t *testing.T, when, evidence string, logins ...string) {
	t.Helper()
	want := `"returned_login_principal_ids": ["` + strings.Join(logins, `", "`) + `"]`
	switch names := strings.Contains(evidence, "returned_login_principal_ids"); {
	case len(logins) == 0 && names:
		t.Errorf("%s: the evidence names a login as left alone: %s", when, evidence)
	case len(logins) > 0 && (!strings.Contains(evidence, want) || !strings.Contains(evidence, `"version": "3"`)):
		t.Errorf("%s: the evidence lacks version 3 or %s: %s", when, want, evidence)
	}
}

// TestOnlyAProvenReturnIsLeftAlone: a login keeps what it holds when its subject is an active user's external id and its
// latest sign-in belonged to that user. Anything less, and the cascade settles it as ever.
func TestOnlyAProvenReturnIsLeftAlone(t *testing.T) {
	signer, _ := newSigner(t)
	a := activities(t, signer)
	known := newID(t) // signed in under a user of its own before the old one was deactivated, and not since
	comeBack(t, tenantA, known)
	for _, c := range []struct {
		name string
		tie  func(login, old string)
		want string
	}{
		{"proven", func(login, _ string) { comeBack(t, tenantA, login) }, inForce},
		{"proven before the deactivation", nil, inForce},
		{"never signed in since", func(string, string) {}, settled},
		{"by the user name only", func(login, _ string) {
			signedIn(t, tenantA, login, "oidc", "sub-"+login, activeUser(t, tenantA, "user", "another-"+login))
		}, settled},
		{"another letter case", func(login, _ string) {
			signedIn(t, tenantA, login, "oidc", "sub-"+login, activeUser(t, tenantA, "user", "SUB-"+login))
		}, settled},
		{"an external id nobody signed in with", func(login, old string) {
			activeUser(t, tenantA, "user", "sub-"+login)
			signedIn(t, tenantA, login, "oidc", "sub-"+login, old)
		}, settled},
		{"an inactive user", func(login, _ string) {
			mustApp(t, tenantA, exec(`UPDATE principals SET active = false, deactivated_at = now() WHERE id = $1`, comeBack(t, tenantA, login)))
		}, settled},
		{"a SAML sign-in", func(login, _ string) {
			signedIn(t, tenantA, login, "saml", "sub-"+login, activeUser(t, tenantA, "user", "sub-"+login))
		}, settled},
		{"a group", func(login, _ string) {
			signedIn(t, tenantA, login, "oidc", "sub-"+login, activeUser(t, tenantA, "group", "sub-"+login))
		}, settled},
		{"back in the other tenant", func(login, _ string) { comeBack(t, tenantB, login) }, settled},
	} {
		login := known
		if c.tie != nil {
			login = newID(t)
		}
		held := hold(t, tenantA, login)
		cascade, old := seedLogins(t, tenantA, []string{login}, nil)
		if c.tie != nil {
			c.tie(login, old)
		}
		evidence := complete(t, a, tenantA, cascade)
		wantHolding(t, c.name, held, c.want)
		audits, counted := cascadeAudits(t, tenantA, old), false
		if c.want == inForce {
			wantReturned(t, c.name, evidence, login)
			counted = len(audits) == 1 && strings.Contains(audits[0], `"logins_returned":"1"`)
		} else {
			wantReturned(t, c.name, evidence)
			counted = len(audits) == 1 && !strings.Contains(audits[0], "logins_returned")
		}
		if !counted {
			t.Errorf("%s: the audit trail counts the logins left alone wrongly: %q", c.name, audits)
		}
	}
}

// TestReturnIsOfOneTenant: whoever asks, a login that belongs to an active user in tenant B has not returned in tenant A:
// also for the owner, for whom the query's own tenant conditions are all there is. Nor has one whose sign-in in tenant A
// names a user of tenant B.
func TestReturnIsOfOneTenant(t *testing.T) {
	login, crossed := newID(t), newID(t)
	comeBack(t, tenantB, login)
	signedIn(t, tenantA, crossed, "oidc", "sub-"+crossed, activeUser(t, tenantB, "user", "sub-"+crossed))
	fx := mustFixture(t)
	for role, db := range map[string]*sql.DB{"the application role": fx.app, "the owner": fx.admin} {
		for tenant, want := range map[string]int{tenantA: 0, tenantB: 1} {
			ctx, tx, err := bound(context.Background(), db, tenant, false)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := returnedTx(ctx, tx, tenant, []string{login, crossed}); err != nil || len(got) != want {
				t.Errorf("%s asks in tenant %s: %v have returned (%v), want %d", role, tenant, got, err, want)
			}
			_ = tx.Rollback()
		}
	}
}

// TestReturnedLoginBesideOneThatLeft: of a row's logins only the returned one is left alone, wherever it stands in the row;
// the others are settled, and so is the agent that the old user itself sponsors. The record verifies, lists the row's
// logins as the table demands, and names the one left. No step counts as done for every login, so a worker that does not
// know of a return cannot complete the row. In the other tenant the same logins keep everything.
func TestReturnedLoginBesideOneThatLeft(t *testing.T) {
	for place := range 3 {
		logins := []string{newID(t), newID(t), newID(t)}
		back, unclear := logins[place], newID(t)
		held, elsewhere := map[string]holding{}, map[string]holding{}
		for _, login := range logins {
			held[login], elsewhere[login] = hold(t, tenantA, login), hold(t, tenantB, login)
		}
		running, theirs := newID(t), newID(t) // calls that already have their token: of the returned person, and of one who left
		insertRequest(t, tenantA, running, back, reqApprovedTokn)
		insertRequest(t, tenantA, theirs, logins[(place+1)%3], reqApprovedTokn)
		cascade, old := seedLogins(t, tenantA, logins, []string{unclear})
		agent := seedAgent(t, tenantA, newID(t))
		mustApp(t, tenantA, exec(`UPDATE agents SET sponsor_principal_id = $2 WHERE id = $1`, agent, old))
		comeBack(t, tenantA, back)
		signer, ring := newSigner(t)
		d, h := services(t, 1)
		a := activities(t, signer, WithDelegations(d), WithApprovals(h))
		evidence := complete(t, a, tenantA, cascade)
		for _, login := range logins {
			want := settled
			if login == back {
				want = inForce
			}
			wantHolding(t, "login "+string(rune('1'+slices.Index(logins, login)))+" with login "+string(rune('1'+place))+" back", held[login], want)
			wantHolding(t, "the other tenant", elsewhere[login], inForce)
			if listed := strings.Contains(evidence, held[login].grant); listed != (login != back) {
				t.Errorf("the evidence lists the delegation of a login that is back %t: %t", login == back, listed)
			}
		}
		if state := agentRow(t, agent).state; state != "suspended_pending_sponsor" {
			t.Errorf("the agent that the old user sponsors is %s", state)
		}
		wantReturned(t, "one of three", evidence, back)
		if strings.Contains(evidence, running) {
			t.Errorf("the evidence lists a running call of somebody who is back: %s", evidence)
		}
		if !strings.Contains(evidence, `{"id": "`+theirs+`", "result": "in_flight"}`) {
			t.Errorf("the evidence does not list the running call of somebody who left: %s", evidence)
		}
		if want := `"login_principal_ids": ["` + strings.Join(logins, `", "`) + `"]`; !strings.Contains(evidence, want) {
			t.Errorf("the evidence lacks %s: %s", want, evidence)
		}
		verifies(t, ring, cascade)
		var steps []string
		if err := mustFixture(t).admin.QueryRow(`SELECT steps_done FROM principal_deprovision_cascades WHERE id = $1`, cascade).Scan(pq.Array(&steps)); err != nil {
			t.Fatal(err)
		}
		for _, step := range deprovisionwf.CascadeSteps {
			if slices.Contains(steps, step) {
				t.Errorf("%s counts as done for every login, also for the one left alone: %q", step, steps)
			}
		}
		before := writes(t, tenantA)
		complete(t, a, tenantA, cascade)
		if n := writes(t, tenantA) - before; n != 0 {
			t.Errorf("a second run wrote %d rows", n)
		}
	}
}

// verifies checks the stored record's digest and signature, as an auditor does.
func verifies(t *testing.T, ring *decisionlog.VerdictKeyring, cascade string) {
	t.Helper()
	rec := cascadeState(t, cascade)
	canonical, err := policyversion.CanonicalJSONWithin([]byte(rec.evidence.String), maxEvidenceBytes, maxEvidenceBytes)
	if err != nil {
		t.Fatal(err)
	}
	if reason := ring.VerifyBytes(EvidenceDomain, canonical, rec.keyID.String, rec.sig.String, rec.completedAt.Time); !decisionlog.VerdictValid(reason) || sha(string(canonical)) != rec.digest.String {
		t.Errorf("the evidence does not verify: %s", reason)
	}
}

// TestReturnWhileTheCascadeRuns: somebody who comes back between two pages or two steps loses what was ended by then and
// nothing more, and the record says both. Somebody who comes back after the last step was settled, and the record says so.
func TestReturnWhileTheCascadeRuns(t *testing.T) {
	never := func(string, int, bool) bool { return false }
	for _, c := range []struct {
		name         string
		after        func(step string, page int, done bool) bool // comes back after this page
		want, second string
	}{
		{"between two pages", func(_ string, page int, _ bool) bool { return page == 1 }, "revoked pending active", "active"},
		{"between two steps", func(step string, _ int, done bool) bool { return step == deprovisionwf.StepDelegations && done }, "revoked pending active", "revoked"},
		{"after the last step", never, settled, "revoked"},
	} {
		login, other := newID(t), newID(t)
		held, others := hold(t, tenantA, login), hold(t, tenantA, other)
		grants := sorted(held.grant, newID(t)) // the pages go by id
		insertGrant(t, tenantA, grants[slices.Index(grants, held.grant)^1], login, "", 1)
		held.grant = grants[0]
		cascade, _ := seedLogins(t, tenantA, []string{login, other}, nil)
		signer, _ := newSigner(t)
		d, h := services(t, 1)
		a := activities(t, signer, WithDelegations(d), WithApprovals(h))
		pages := 0
		for _, step := range deprovisionwf.CascadeSteps {
			for cursor, done := "", false; !done; {
				page, err := a.RunStepPage(context.Background(), tenantA, cascade, step, cursor)
				if pages++; err != nil || pages > 20 {
					t.Fatalf("%s: page %d, of %s: %+v (%v)", c.name, pages, step, page, err)
				}
				cursor, done = page.Last, page.Done
				if c.after(step, pages, done) {
					comeBack(t, tenantA, login)
				}
			}
		}
		if c.want == settled {
			comeBack(t, tenantA, login)
		}
		if state, err := a.CompleteCascade(context.Background(), tenantA, cascade, deprovisionwf.StateCompleted); err != nil || state != deprovisionwf.StateCompleted {
			t.Fatalf("%s: completed as %s (%v)", c.name, state, err)
		}
		evidence := cascadeState(t, cascade).evidence.String
		if c.want == settled {
			wantReturned(t, c.name, evidence)
		} else {
			wantReturned(t, c.name, evidence, login)
		}
		for i, want := range []string{"revoked", c.second} {
			if state, _ := grantState(t, grants[i]); state != want || strings.Contains(evidence, grants[i]) != (want == "revoked") {
				t.Errorf("%s: delegation %d is %s and listed %t, want it %s", c.name, i+1, state, strings.Contains(evidence, grants[i]), want)
			}
		}
		wantHolding(t, c.name, held, c.want)
		wantHolding(t, c.name+", the other login", others, settled)
	}
}

// TestReturnedPersonLeavesAgain: the user a login came back under is deactivated too. Their own cascade covers the login
// and settles it, whether the old cascade had passed over it by then or not; and a login once passed over stays named, so
// that no record calls settled what the old cascade skipped.
func TestReturnedPersonLeavesAgain(t *testing.T) {
	signer, _ := newSigner(t)
	a := activities(t, signer)
	for _, begun := range []bool{true, false} {
		login := newID(t)
		held := hold(t, tenantA, login)
		old, _ := seedLogins(t, tenantA, []string{login}, nil)
		user := comeBack(t, tenantA, login)
		if begun {
			if page, err := a.RunStepPage(context.Background(), tenantA, old, deprovisionwf.StepDelegations, ""); err != nil || !page.Done || page.Count != 0 {
				t.Fatalf("the first step over somebody who is back: %+v (%v)", page, err)
			}
		}
		again := leaveAgain(t, tenantA, user, login)
		evidence := complete(t, a, tenantA, old)
		if begun {
			wantHolding(t, "after the old cascade, which had begun", held, inForce)
			wantReturned(t, "the old cascade, which had begun", evidence, login)
		} else {
			wantHolding(t, "after the old cascade", held, settled)
			wantReturned(t, "the old cascade", evidence)
		}
		evidence = complete(t, a, tenantA, again)
		wantHolding(t, "after the new user's cascade", held, settled)
		wantReturned(t, "the new user's cascade", evidence)
		if begun && !strings.Contains(evidence, held.grant) {
			t.Errorf("the new user's evidence does not list the delegation: %s", evidence)
		}
	}
}

// TestOldEntryDeactivatedAgain: the old user is activated and deactivated once more while the person works under the new
// one. Neither of the old user's cascades touches the login.
func TestOldEntryDeactivatedAgain(t *testing.T) {
	signer, _ := newSigner(t)
	a := activities(t, signer)
	login := newID(t)
	held := hold(t, tenantA, login)
	first, old := seedLogins(t, tenantA, []string{login}, nil)
	comeBack(t, tenantA, login)
	mustApp(t, tenantA, exec(`UPDATE principals SET active = true WHERE id = $1`, old))
	second := leaveAgain(t, tenantA, old, login)
	for _, cascade := range []string{first, second} {
		wantReturned(t, "a cascade of the old user", complete(t, a, tenantA, cascade), login)
	}
	wantHolding(t, "somebody who is back", held, inForce)
}

// TestLoginLeftAloneCanBeSettledLater: the external id of somebody who left was given to an active user by mistake, and
// the cascade left the login alone. Once that is corrected a repeated deactivation covers the login again, and a further
// cascade settles it, whether the first one has ended by then or not. What the first one settled stays covered.
func TestLoginLeftAloneCanBeSettledLater(t *testing.T) {
	signer, _ := newSigner(t)
	a := activities(t, signer)
	for _, ended := range []bool{true, false} {
		settledLater(t, a, ended)
	}
	// An older worker ended the cascade: its record does not say what was left, the row does.
	login := newID(t)
	cascade, old := seedLogins(t, tenantA, []string{login}, nil)
	comeBack(t, tenantA, login)
	if page, err := a.RunStepPage(context.Background(), tenantA, cascade, deprovisionwf.StepDelegations, ""); err != nil || !page.Done {
		t.Fatalf("the first step: %+v (%v)", page, err)
	}
	if err := olderWorker(t, a, tenantA, cascade, 3); err != nil {
		t.Fatal(err)
	}
	wantUncovered(t, "after an older worker ended the cascade", old, []string{login}, login)
}

func wantUncovered(t *testing.T, when, old string, logins []string, want ...string) {
	t.Helper()
	if got, err := Uncovered(context.Background(), mustFixture(t).app, tenantA, old, logins); err != nil || !slices.Equal(got, want) {
		t.Errorf("%s: %v are uncovered (%v), want %v", when, got, err, want)
	}
}

func settledLater(t *testing.T, a *WorkflowActivities, ended bool) {
	t.Helper()
	logins := []string{newID(t), newID(t)}
	held := hold(t, tenantA, logins[1])
	cascade, old := seedLogins(t, tenantA, logins, nil)
	wrong := comeBack(t, tenantA, logins[1])
	wantUncovered(t, "before the cascade ran", old, logins)
	when := "after the cascade"
	if ended {
		complete(t, a, tenantA, cascade)
	} else {
		when = "in the middle of the cascade"
		if page, err := a.RunStepPage(context.Background(), tenantA, cascade, deprovisionwf.StepDelegations, ""); err != nil {
			t.Fatalf("the first page: %+v (%v)", page, err)
		}
	}
	wantHolding(t, when, held, inForce)
	wantUncovered(t, when, old, logins, logins[1])
	further := newID(t)
	mustApp(t, tenantA, func(ctx context.Context, tx *sql.Tx) error {
		var at time.Time
		if err := tx.QueryRowContext(ctx, `SELECT deactivated_at FROM principals WHERE id = $1`, old).Scan(&at); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE principals SET external_id = 'corrected-' || id::text WHERE id = $1`, wrong); err != nil {
			return err
		}
		return InsertTx(ctx, tx, Request{ID: further, TenantID: tenantA, SCIMPrincipalID: old, DeactivatedAt: at, Logins: logins[1:], CreatedAt: time.Now().UTC(), Further: true})
	})
	wantUncovered(t, when+", once it is corrected", old, logins)
	if !ended {
		wantReturned(t, "the first cascade", complete(t, a, tenantA, cascade), logins[1])
		wantHolding(t, "after the first cascade", held, inForce)
	}
	complete(t, a, tenantA, further)
	wantHolding(t, "after the further cascade", held, settled)
	wantUncovered(t, "after the further cascade", old, logins)
}

// TestTwoReturnsAtDifferentTimes: of a row's three logins one is back before the cascade runs and one after its first page,
// and the first one's tie is gone by then. Both keep what they hold, the record names both, and the third is settled. A
// row in which a login was left alone is completed only when every step is done for the rest.
func TestTwoReturnsAtDifferentTimes(t *testing.T) {
	ctx := context.Background()
	signer, _ := newSigner(t)
	a := activities(t, signer)
	logins := []string{newID(t), newID(t), newID(t)}
	var held []holding
	for _, login := range logins {
		held = append(held, hold(t, tenantA, login))
	}
	cascade, _ := seedLogins(t, tenantA, logins, nil)
	first := comeBack(t, tenantA, logins[0])
	for cursor, done, pages := "", false, 0; !done; pages++ {
		page, err := a.RunStepPage(ctx, tenantA, cascade, deprovisionwf.StepDelegations, cursor)
		if err != nil || pages > 9 {
			t.Fatalf("page %d: %+v (%v)", pages, page, err)
		}
		cursor, done = page.Last, page.Done
		if pages == 0 {
			comeBack(t, tenantA, logins[1])
			mustApp(t, tenantA, exec(`UPDATE principals SET external_id = 'changed-' || id::text WHERE id = $1`, first))
		}
	}
	if state, err := a.CompleteCascade(ctx, tenantA, cascade, deprovisionwf.StateCompleted); err == nil || cascadeState(t, cascade).state != "pending" {
		t.Errorf("after one step of three the row is completed as %q (%v)", state, err)
	}
	evidence := complete(t, a, tenantA, cascade)
	for i, want := range []string{inForce, inForce, settled} {
		wantHolding(t, []string{"back before the cascade", "back after the first page", "never back"}[i], held[i], want)
	}
	wantReturned(t, "two returns", evidence, logins[:2]...)
}

// TestSupersededAfterALoginWasLeft: one page ended a delegation, then the person was back under a new user, and then the old
// user was active again. The superseded record has no steps, as ever, names the login, and verifies.
func TestSupersededAfterALoginWasLeft(t *testing.T) {
	ctx := context.Background()
	signer, ring := newSigner(t)
	d, h := services(t, 1)
	a := activities(t, signer, WithDelegations(d), WithApprovals(h))
	login := newID(t)
	held := hold(t, tenantA, login)
	insertGrant(t, tenantA, newID(t), login, "", 1)
	cascade, old := seedLogins(t, tenantA, []string{login}, nil)
	page, err := a.RunStepPage(ctx, tenantA, cascade, deprovisionwf.StepDelegations, "")
	if err != nil || page.Count != 1 || page.Done {
		t.Fatalf("the first page: %+v (%v)", page, err)
	}
	comeBack(t, tenantA, login)
	if page, err = a.RunStepPage(ctx, tenantA, cascade, deprovisionwf.StepDelegations, page.Last); err != nil || page.Count != 0 || !page.Done {
		t.Fatalf("the page after the return: %+v (%v)", page, err)
	}
	mustApp(t, tenantA, exec(`UPDATE principals SET active = true WHERE id = $1`, old))
	if got, err := runWorkflow(t, a, tenantA, cascade); err != nil || got.Outcome != deprovisionwf.StateSuperseded {
		t.Fatalf("the workflow ends %+v (%v)", got, err)
	}
	evidence := cascadeState(t, cascade).evidence.String
	wantReturned(t, "superseded", evidence, login)
	if !strings.Contains(evidence, `"steps": {}`) || !strings.Contains(evidence, `"outcome": "superseded"`) {
		t.Errorf("the superseded record is %s", evidence)
	}
	if got := held.stands(t); !strings.HasSuffix(got, " pending active") {
		t.Errorf("the superseded cascade went on: %s", got)
	}
	verifies(t, ring, cascade)
}

// withoutRight takes a right from the application role while fn runs.
func withoutRight(t *testing.T, right, table string, fn func()) {
	t.Helper()
	admin := func(statement string) {
		if _, err := mustFixture(t).admin.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	admin(`REVOKE ` + right + ` ON ` + table + ` FROM tenancy_app`)
	defer admin(`GRANT ` + right + ` ON ` + table + ` TO tenancy_app`)
	fn()
}

// TestReturnThatCannotBeReadSettlesNothing: while the sign-ins cannot be read nobody can tell who is back, and while that
// cannot be recorded nobody would know later who was left alone. The step fails, nothing is settled, and the next run
// goes on.
func TestReturnThatCannotBeReadSettlesNothing(t *testing.T) {
	signer, _ := newSigner(t)
	a := activities(t, signer)
	for _, c := range []struct {
		name, right, table string
		back               bool
		want               string // after the next run
	}{
		{"without the sign-ins", "SELECT", "login_principals", false, settled},
		{"without the right to record a return", "UPDATE (steps_done)", "principal_deprovision_cascades", true, inForce},
	} {
		login := newID(t)
		held := hold(t, tenantA, login)
		cascade, _ := seedLogins(t, tenantA, []string{login}, nil)
		if c.back {
			comeBack(t, tenantA, login)
		}
		withoutRight(t, c.right, c.table, func() {
			for _, step := range deprovisionwf.CascadeSteps {
				if page, err := a.RunStepPage(context.Background(), tenantA, cascade, step, ""); pqCode(err) != "42501" {
					t.Errorf("%s %s: %+v (%v), want it refused", step, c.name, page, err)
				}
			}
		})
		wantHolding(t, c.name, held, inForce)
		complete(t, a, tenantA, cascade)
		wantHolding(t, c.name+", after the next run", held, c.want)
	}
}
