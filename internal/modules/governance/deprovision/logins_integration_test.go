//go:build integration

package deprovision

// A cascade with several logins: one row, one run, one signed record; and the same row in the hands of a worker or a
// control API of the release before, which know one login per row.

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"

	"github.com/lib/pq"
)

// seedLogins records a pending cascade of a deactivated user of tenant with logins and unclear.
func seedLogins(t *testing.T, tenant string, logins, unclear []string) (cascadeID, scimID string) {
	t.Helper()
	scimID, at := scimUser(t, tenant)
	cascadeID = newID(t)
	mustApp(t, tenant, func(ctx context.Context, tx *sql.Tx) error {
		return InsertTx(ctx, tx, Request{ID: cascadeID, TenantID: tenant, SCIMPrincipalID: scimID, DeactivatedAt: at, Logins: logins,
			UnclearLogins: unclear, CreatedAt: time.Now().UTC().Add(-time.Hour)})
	})
	return cascadeID, scimID
}

// holding is what a login holds: a delegation, an approval request and an agent.
type holding struct{ grant, request, agent string }

func hold(t *testing.T, tenant, login string) holding {
	t.Helper()
	h := holding{newID(t), newID(t), seedAgent(t, tenant, login)}
	insertGrant(t, tenant, h.grant, login, "", 1)
	insertRequest(t, tenant, h.request, login, reqPending)
	return h
}

func (h holding) stands(t *testing.T) string {
	t.Helper()
	grant, _ := grantState(t, h.grant)
	request, _, _, _, _, _ := requestRow(t, h.request)
	return grant + " " + request + " " + agentRow(t, h.agent).state
}

const (
	inForce = "active pending active"
	settled = "revoked expired suspended_pending_sponsor"
)

func wantHolding(t *testing.T, whose string, h holding, want string) {
	t.Helper()
	if got := h.stands(t); got != want {
		t.Errorf("%s: %s, want %s", whose, got, want)
	}
}

// TestCascadeSettlesEveryLogin: the workflow settles what each login of the row holds, across pages, and signs one record
// that names the logins it covered and the one it left; a login that is unclear, a stranger, and the same logins in
// another tenant keep everything. A second run writes nothing.
func TestCascadeSettlesEveryLogin(t *testing.T) {
	logins := []string{newID(t), newID(t), newID(t)}
	unclear, stranger := newID(t), newID(t)
	var theirs, others []holding
	for _, login := range logins {
		theirs = append(theirs, hold(t, tenantA, login), hold(t, tenantA, login), hold(t, tenantA, login))
		others = append(others, hold(t, tenantB, login))
	}
	others = append(others, hold(t, tenantA, unclear), hold(t, tenantA, stranger))
	cascade, scimID := seedLogins(t, tenantA, logins, []string{unclear})
	signer, _ := newSigner(t)
	d, h := services(t, 2)
	a := activities(t, signer, WithDelegations(d), WithApprovals(h))
	got, err := runWorkflow(t, a, tenantA, cascade)
	if err != nil || got.Outcome != deprovisionwf.StateCompleted {
		t.Fatalf("the workflow ends %+v (%v)", got, err)
	}
	for i, one := range theirs {
		wantHolding(t, "login "+string(rune('1'+i/3)), one, settled)
	}
	for _, one := range others {
		wantHolding(t, "a login the row does not cover", one, inForce)
	}
	for step, n := range got.Counts {
		if n != 9 {
			t.Errorf("%s settled %d, want 9", step, n)
		}
	}
	rec := cascadeState(t, cascade)
	for _, want := range []string{
		`"version": "2"`, `"login_principal_id": "` + logins[0] + `"`, `"login_principal_ids": ["` + strings.Join(logins, `", "`) + `"]`,
		`"unclear_login_principal_ids": ["` + unclear + `"]`,
	} {
		if !strings.Contains(rec.evidence.String, want) {
			t.Errorf("the evidence lacks %s: %s", want, rec.evidence.String)
		}
	}
	var ids []string
	for _, one := range theirs {
		ids = append(ids, one.grant)
	}
	place := -1
	for _, id := range sorted(ids...) {
		next := strings.Index(rec.evidence.String, `{"id": "`+id+`", "result": "revoked"}`)
		if next <= place {
			t.Errorf("the evidence lists delegation %s at %d, want every one in the order of the ids", id, next)
		}
		place = next
	}
	before := writes(t, tenantA)
	if again, err := runWorkflow(t, a, tenantA, cascade); err != nil || again.Outcome != deprovisionwf.StateCompleted || writes(t, tenantA) != before {
		t.Errorf("a second run ends %+v (%v) and wrote %d rows", again, err, writes(t, tenantA)-before)
	}
	if n := len(cascadeAudits(t, tenantA, scimID)); n != 1 {
		t.Errorf("%d audit rows of the cascade, want 1", n)
	}
}

// olderWorker is what a worker of the release before does with a row: each step for login_principal_id alone, then a
// completion with a version 1 document.
func olderWorker(t *testing.T, a *WorkflowActivities, tenant, cascade string, stopAfter int) error {
	t.Helper()
	ctx := context.Background()
	var login, scimID string
	if err := mustFixture(t).admin.QueryRow(`SELECT login_principal_id::text, scim_principal_id::text FROM principal_deprovision_cascades WHERE id = $1`, cascade).Scan(&login, &scimID); err != nil {
		t.Fatal(err)
	}
	for _, step := range []func() error{
		func() error {
			_, err := a.delegations.RevokeGrantsPage(ctx, tenant, login, cascade, testEnvironment, "")
			return err
		},
		func() error {
			_, err := a.approvals.SettleRequestsPage(ctx, tenant, login, cascade, testEnvironment, "")
			return err
		},
		func() error {
			_, err := a.agents.SuspendSponsoredPage(ctx, tenant, []string{scimID, login}, cascade, testEnvironment, "")
			return err
		},
	}[:stopAfter] {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	return asApp(t, tenant, exec(`UPDATE principal_deprovision_cascades SET state = 'completed', completed_at = now(), evidence = $2::jsonb, evidence_sha256 = $3
		WHERE id = $1 AND state = 'pending'`, cascade, `{"version": "1", "login_principal_id": "`+login+`", "steps": {}}`, sha("older")))
}

// TestOlderWorkerCannotCompleteSeveralLogins: beside a newer worker, one of the release before settles the first login of a
// row and cannot complete it: the row stays pending. A newer worker that takes over the older one's run, some steps
// done, does not complete it either; the sweep's own run settles the rest and completes it. The older worker refuses the
// newer one's cursor of a later login and writes nothing under it. A row with one login is completed by the older worker as
// ever, but not one with an unclear login beside it: its document would not name that one.
func TestOlderWorkerCannotCompleteSeveralLogins(t *testing.T) {
	ctx := context.Background()
	signer, _ := newSigner(t)
	a := activities(t, signer)
	logins := []string{newID(t), newID(t)}
	first, second := hold(t, tenantA, logins[0]), hold(t, tenantA, logins[1])
	cascade, _ := seedLogins(t, tenantA, logins, nil)
	if err := olderWorker(t, a, tenantA, cascade, 3); pqCode(err) != "23514" {
		t.Fatalf("an older worker completes a row with two logins: %v, want 23514", err)
	}
	wantHolding(t, "the first login after the older worker", first, settled)
	wantHolding(t, "the second login after the older worker", second, inForce)
	cursor := logins[1] + ":"
	if _, err := a.delegations.RevokeGrantsPage(ctx, tenantA, logins[1], cascade, testEnvironment, cursor); err == nil {
		t.Error("an older worker takes a later login's cursor for a page of delegations")
	}
	if _, err := a.approvals.SettleRequestsPage(ctx, tenantA, logins[1], cascade, testEnvironment, cursor); err == nil {
		t.Error("an older worker takes a later login's cursor for a page of approvals")
	}
	wantHolding(t, "the second login after a cursor the older worker refuses", second, inForce)
	// The newer worker takes the run over after the older one's two steps, as after a restart in the middle of a rollout.
	if page, err := a.RunStepPage(ctx, tenantA, cascade, deprovisionwf.StepAgents, ""); err != nil || !page.Done {
		t.Fatalf("the agents step: %+v %v", page, err)
	}
	if state, err := a.CompleteCascade(ctx, tenantA, cascade, deprovisionwf.StateCompleted); err == nil {
		t.Fatalf("a run whose first steps an older worker did is completed: %s", state)
	}
	if ids, err := a.PendingCascades(ctx, tenantA); err != nil || !slices.Contains(ids, cascade) {
		t.Fatalf("the sweep lists %v (%v), want the row %s", ids, err, cascade)
	}
	if got, err := runWorkflow(t, a, tenantA, cascade); err != nil || got.Outcome != deprovisionwf.StateCompleted {
		t.Fatalf("the sweep's run ends %+v (%v)", got, err)
	}
	wantHolding(t, "the second login after the sweep", second, settled)

	for _, unclear := range [][]string{nil, {newID(t)}} {
		one := newID(t)
		held := hold(t, tenantA, one)
		cascade, _ = seedLogins(t, tenantA, []string{one}, unclear)
		want := ""
		if len(unclear) > 0 {
			want = "23514"
		}
		if err := olderWorker(t, a, tenantA, cascade, 3); pqCode(err) != want || want == "" && err != nil {
			t.Fatalf("an older worker completes a row with one login and %d unclear: %v, want %q", len(unclear), err, want)
		}
		wantHolding(t, "the only login after the older worker", held, settled)
		if got, err := runWorkflow(t, a, tenantA, cascade); err != nil || got.Outcome != deprovisionwf.StateCompleted {
			t.Fatalf("the next run ends %+v (%v)", got, err)
		}
		if ev := cascadeState(t, cascade).evidence.String; len(unclear) > 0 && !strings.Contains(ev, `"unclear_login_principal_ids": ["`+unclear[0]+`"]`) {
			t.Errorf("the evidence does not name the unclear login: %s", ev)
		}
	}
}

// TestStepBegunHereAndFinishedByAnOlderWorker: this worker revokes one page of the first login's delegations, and one of the
// release before then does the step again from its start, for that login only. The step is not done, so this worker, which
// then does the other steps, cannot complete the row, and the second login's delegation waits for the sweep, whose run
// revokes it.
func TestStepBegunHereAndFinishedByAnOlderWorker(t *testing.T) {
	ctx := context.Background()
	signer, _ := newSigner(t)
	d, h := services(t, 1)
	a := activities(t, signer, WithDelegations(d), WithApprovals(h))
	logins := []string{newID(t), newID(t)}
	first, second := hold(t, tenantA, logins[0]), hold(t, tenantA, logins[1])
	further := newID(t) // the first login's second delegation, on the page that the older worker does
	insertGrant(t, tenantA, further, logins[0], "", 1)
	cascade, _ := seedLogins(t, tenantA, logins, nil)
	if page, err := a.RunStepPage(ctx, tenantA, cascade, deprovisionwf.StepDelegations, ""); err != nil || page.Done || page.Count != 1 {
		t.Fatalf("the first page of delegations: %+v (%v), want one revoked and more to come", page, err)
	}
	if err := olderWorker(t, activities(t, signer), tenantA, cascade, 1); pqCode(err) != "23514" {
		t.Fatalf("the older worker completes the row: %v, want 23514", err)
	}
	if state, _ := grantState(t, further); state != "revoked" {
		t.Fatalf("after the older worker's step the first login's second delegation is %s", state)
	}
	for _, step := range []string{deprovisionwf.StepApprovals, deprovisionwf.StepAgents} {
		for after, done, pages := "", false, 0; !done; pages++ {
			page, err := a.RunStepPage(ctx, tenantA, cascade, step, after)
			if err != nil || pages > 9 {
				t.Fatalf("page %d of %s: %+v (%v)", pages, step, page, err)
			}
			after, done = page.Last, page.Done
		}
	}
	if state, err := a.CompleteCascade(ctx, tenantA, cascade, deprovisionwf.StateCompleted); err == nil {
		grant, _ := grantState(t, second.grant)
		t.Fatalf("a row whose delegations an older worker finished is %s, and the second login's delegation is %s", state, grant)
	}
	wantHolding(t, "the first login before the sweep", first, settled)
	wantHolding(t, "the second login before the sweep", second, "active expired suspended_pending_sponsor")
	if got, err := runWorkflow(t, a, tenantA, cascade); err != nil || got.Outcome != deprovisionwf.StateCompleted {
		t.Fatalf("the sweep's run ends %+v (%v)", got, err)
	}
	wantHolding(t, "the second login after the sweep", second, settled)
}

// TestEvidenceListsAGrantBelowTwoLoginsOnce: a delegation that the second login granted below one of the first login's is
// revoked with both, and the signed record lists it once.
func TestEvidenceListsAGrantBelowTwoLoginsOnce(t *testing.T) {
	logins := []string{newID(t), newID(t)}
	upper, lower := newID(t), newID(t)
	insertGrant(t, tenantA, upper, logins[0], "", 1)
	insertGrant(t, tenantA, lower, logins[1], upper, 2)
	cascade, _ := seedLogins(t, tenantA, logins, nil)
	signer, _ := newSigner(t)
	if got, err := runWorkflow(t, activities(t, signer), tenantA, cascade); err != nil || got.Outcome != deprovisionwf.StateCompleted {
		t.Fatalf("the workflow ends %+v (%v)", got, err)
	}
	evidence := cascadeState(t, cascade).evidence.String
	for whose, id := range map[string]string{"first": upper, "second": lower} {
		if n := strings.Count(evidence, `{"id": "`+id+`", "result": "revoked"}`); n != 1 {
			t.Errorf("the evidence lists the %s login's delegation %d times, want once: %s", whose, n, evidence)
		}
	}
}

// TestRowsOfAnOlderControlAPI: a row written before, or beside, this release holds one login or none, in the old column.
// The worker completes it as it always did, with a version 1 document, and a repeated deactivation takes its login as
// covered. The older release's statement still records one row for a deactivation.
func TestRowsOfAnOlderControlAPI(t *testing.T) {
	const older = `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at,
		login_principal_id, sessions_revoked, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING`
	login, other := newID(t), newID(t)
	held, grant := hold(t, tenantA, login), newID(t)
	insertGrant(t, tenantA, grant, other, "", 1)
	signer, _ := newSigner(t)
	a := activities(t, signer)
	for _, c := range []struct {
		login any
		left  []string
	}{{login, []string{other}}, {nil, []string{login, other}}} {
		scimID, at := scimUser(t, tenantA)
		cascade := newID(t)
		mustApp(t, tenantA, exec(older, cascade, tenantA, scimID, at, c.login, 0, time.Now()))
		mustApp(t, tenantA, exec(older, newID(t), tenantA, scimID, at, c.login, 0, time.Now()))
		left, err := Uncovered(context.Background(), mustFixture(t).app, tenantA, scimID, []string{login, other})
		if err != nil || !slices.Equal(left, c.left) {
			t.Errorf("beside the login %v, %v are uncovered (%v), want %v", c.login, left, err, c.left)
		}
		if got, err := runWorkflow(t, a, tenantA, cascade); err != nil || got.Outcome != deprovisionwf.StateCompleted {
			t.Fatalf("the workflow ends %+v (%v)", got, err)
		}
		if ev := cascadeState(t, cascade).evidence.String; !strings.Contains(ev, `"version": "1"`) || strings.Contains(ev, "login_principal_ids") {
			t.Errorf("the evidence of an older row is %s", ev)
		}
		var rows int
		if err := mustFixture(t).admin.QueryRow(`SELECT count(*) FROM principal_deprovision_cascades WHERE scim_principal_id = $1`, scimID).Scan(&rows); err != nil || rows != 1 {
			t.Errorf("the older release recorded %d rows for one deactivation (%v)", rows, err)
		}
	}
	wantHolding(t, "the older row's login", held, settled)
	if state, _ := grantState(t, grant); state != "active" {
		t.Errorf("the other login's delegation is %s", state)
	}
}

// TestUncoveredLoginsOfTheLatestDeactivation: a login is covered by the rows of the latest deactivation only, so what a
// person got back after a reactivation is not taken for settled; a further row counts too; an active person and one of
// another tenant have none.
func TestUncoveredLoginsOfTheLatestDeactivation(t *testing.T) {
	ctx := context.Background()
	app := mustFixture(t).app
	logins := []string{newID(t), newID(t), newID(t)}
	_, scimID := seedLogins(t, tenantA, logins[:2], nil)
	want := func(when, tenant string, want ...string) {
		t.Helper()
		if got, err := Uncovered(ctx, app, tenant, scimID, logins); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v are uncovered (%v), want %v", when, got, err, want)
		}
	}
	want("after the deactivation", tenantA, logins[2])
	want("in the other tenant", tenantB)
	further := func(login string) error {
		return asApp(t, tenantA, func(ctx context.Context, tx *sql.Tx) error {
			var at time.Time
			if err := tx.QueryRowContext(ctx, `SELECT deactivated_at FROM principals WHERE id = $1`, scimID).Scan(&at); err != nil {
				return err
			}
			return InsertTx(ctx, tx, Request{ID: newID(t), TenantID: tenantA, SCIMPrincipalID: scimID, DeactivatedAt: at, Logins: []string{login},
				CreatedAt: time.Now().UTC(), Further: true})
		})
	}
	if err := further(logins[2]); err != nil {
		t.Fatal(err)
	}
	want("after a further row", tenantA)
	for _, active := range []bool{true, false} {
		mustApp(t, tenantA, exec(`UPDATE principals SET active = $2, deactivated_at = CASE WHEN $2 THEN deactivated_at ELSE now() END WHERE id = $1`, scimID, active))
		if active {
			want("while the person is active", tenantA)
		}
	}
	want("after the next deactivation", tenantA, logins...)
}

// TestSettledLoginIsOfOneTenant: a login that a cascade of tenant A covers is settled there and not in tenant B, whoever
// asks: the application role, which row-level security confines, and the owner, for whom the query's own tenant condition
// is all there is.
func TestSettledLoginIsOfOneTenant(t *testing.T) {
	login := newID(t)
	seedLogins(t, tenantA, []string{login}, nil)
	fx := mustFixture(t)
	for _, c := range []struct {
		role, tenant string
		db           *sql.DB
		want         bool
	}{
		{"the application role", tenantA, fx.app, true}, {"the application role", tenantB, fx.app, false},
		{"the owner", tenantA, fx.admin, true}, {"the owner", tenantB, fx.admin, false},
	} {
		if got, err := Settled(context.Background(), c.db, c.tenant, login); err != nil || got != c.want {
			t.Errorf("%s asks in tenant %s: settled %t (%v), want %t", c.role, c.tenant, got, err, c.want)
		}
	}
}

// TestSeveralLoginsTableGuards: the columns of several logins are bounded, agree with login_principal_id, never change, and
// only the steps of a pending row can be marked.
func TestSeveralLoginsTableGuards(t *testing.T) {
	one, two := newID(t), newID(t)
	const insert = `INSERT INTO principal_deprovision_cascades (id, tenant_id, scim_principal_id, deactivated_at, sessions_revoked, created_at,
		login_principal_id, login_principal_ids, unclear_login_ids, part) VALUES ($1, $2, $3, $4, 0, now(), $5, $6::uuid[], $7::uuid[], $8)`
	for name, c := range map[string]struct {
		first, logins, unclear any
		part                   int
	}{
		"another first login":            {two, pq.Array([]string{one, two}), pq.Array([]string{}), 1},
		"no first login":                 {nil, pq.Array([]string{one}), pq.Array([]string{}), 1},
		"a first login without a list":   {one, pq.Array([]string{}), pq.Array([]string{}), 1},
		"logins without the unclear":     {one, pq.Array([]string{one}), nil, 1},
		"a login that is unclear too":    {one, pq.Array([]string{one, two}), pq.Array([]string{two}), 1},
		"101 logins":                     {one, pq.Array(slices.Repeat([]string{one}, 101)), pq.Array([]string{}), 1},
		"101 unclear logins":             {one, pq.Array([]string{one}), pq.Array(slices.Repeat([]string{two}, 101)), 1},
		"part 0":                         {one, pq.Array([]string{one}), pq.Array([]string{}), 0},
		"a further part without a login": {nil, pq.Array([]string{}), pq.Array([]string{two}), 2},
	} {
		scimID, at := scimUser(t, tenantA)
		if err := asApp(t, tenantA, exec(insert, newID(t), tenantA, scimID, at, c.first, c.logins, c.unclear, c.part)); pqCode(err) != "23514" {
			t.Errorf("%s: %v, want 23514", name, err)
		}
	}
	cascade, _ := seedLogins(t, tenantA, []string{one, two}, nil)
	for name, set := range map[string]string{
		"fewer logins": `login_principal_ids = login_principal_ids[1:1]`, "an unclear login": `unclear_login_ids = '{` + newID(t) + `}'`, "part": `part = 2`,
	} {
		if err := asApp(t, tenantA, exec(`UPDATE principal_deprovision_cascades SET `+set+` WHERE id = $1`, cascade)); pqCode(err) != "42501" {
			t.Errorf("%s as the application role: %v, want 42501", name, err)
		}
		if _, err := mustFixture(t).admin.Exec(`UPDATE principal_deprovision_cascades SET `+set+` WHERE id = $1`, cascade); pqCode(err) != "42501" {
			t.Errorf("%s as the owner: %v, want 42501", name, err)
		}
	}
	mustApp(t, tenantA, exec(`UPDATE principal_deprovision_cascades SET steps_done = '{agents}' WHERE id = $1`, cascade))
}
