//go:build integration

// a SCIM deprovision of a user records its cascade row in the deprovision's
// own transaction, revokes the user's login sessions in the tenant (never another tenant's) and
// starts the cascade through Temporal (a fake executor and schedule client here).

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"

	"go.temporal.io/sdk/client"
)

const (
	cascadeIssuer = "https://idp.example.invalid/oauth2/default"
	cascadeLogin  = "01900000-0000-7000-8000-0000000000f1"
)

// fakeTemporal is the composition's Temporal client: it records starts and schedule creates and
// can fail either.
type fakeTemporal struct {
	mu        sync.Mutex
	starts    []string
	schedules []string
	fail      bool
}

func (f *fakeTemporal) ExecuteWorkflow(_ context.Context, o client.StartWorkflowOptions, _ interface{}, _ ...interface{}) (client.WorkflowRun, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, errors.New("temporal unavailable")
	}
	f.starts = append(f.starts, o.ID)
	return nil, nil
}

func (f *fakeTemporal) Create(_ context.Context, o client.ScheduleOptions) (client.ScheduleHandle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, errors.New("temporal unavailable")
	}
	f.schedules = append(f.schedules, o.ID)
	return nil, nil
}

func (f *fakeTemporal) SignalWorkflow(context.Context, string, string, string, interface{}) error {
	return nil
}

func (f *fakeTemporal) setFail(v bool) {
	f.mu.Lock()
	f.fail = v
	f.mu.Unlock()
}

func (f *fakeTemporal) startIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.starts...)
}

func newCascadeFx(t *testing.T) (*scimFx, *fakeTemporal) {
	t.Helper()
	ft := &fakeTemporal{}
	fx := newSCIMFx(t, func(d *deps) {
		d.cfg.oidcIssuer = cascadeIssuer + "/"
		d.temporal = &temporalDeps{executor: ft, signals: ft, schedules: ft, taskQueue: itTaskQueue}
	})
	return fx, ft
}

type cascadeRow struct {
	id, state  string
	login      sql.NullString
	sessions   int
	deactivate time.Time
}

func (s *scimFx) cascadeRows(t *testing.T, principal string) []cascadeRow {
	t.Helper()
	rows, err := s.admin.Query(`SELECT id::text, state, login_principal_id::text, sessions_revoked, deactivated_at
		FROM principal_deprovision_cascades WHERE scim_principal_id = $1 ORDER BY created_at`, principal)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []cascadeRow
	for rows.Next() {
		var r cascadeRow
		if err := rows.Scan(&r.id, &r.state, &r.login, &r.sessions, &r.deactivate); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (s *scimFx) mintLogin(t *testing.T, externalID, login string) {
	t.Helper()
	if err := s.sessions.PutOpaque(context.Background(), identity.LoginPrincipalKey(cascadeIssuer, externalID), login, time.Hour); err != nil {
		t.Fatal(err)
	}
}

func (s *scimFx) sessionLive(t *testing.T, id string) bool {
	t.Helper()
	_, err := s.sessions.GetSession(context.Background(), id)
	return err == nil
}

// TestSCIMDeprovisionRecordsCascade (F1, F2, F3): the DELETE of a user with a minted login
// revokes the login's sessions in the tenant (not in B), records one pending row with the login
// id, the summed count and the principal's deactivated_at, ensures the tenant's schedule and
// starts the row's workflow; a replay starts it again with no new row; a user with no login gets
// a NULL login; a group gets no row.
func TestSCIMDeprovisionRecordsCascade(t *testing.T) {
	fx, ft := newCascadeFx(t)
	id := fx.createUser(t, "okta|00uCascade", "erin@example.com")
	fx.mintLogin(t, "okta|00uCascade", cascadeLogin)
	for _, s := range []identity.Session{
		liveSession("cascade-login-1", tenantA, cascadeLogin, "csrf-c1", "admins"),
		liveSession("cascade-login-2", tenantA, cascadeLogin, "csrf-c2", "admins"),
		liveSession("cascade-login-b", tenantB, cascadeLogin, "csrf-cb", "admins"),
	} {
		fx.putSession(t, s)
	}
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", r.code, r.body)
	}
	if fx.sessionLive(t, "cascade-login-1") || fx.sessionLive(t, "cascade-login-2") {
		t.Fatal("the user's login sessions survived the deprovision")
	}
	if !fx.sessionLive(t, "cascade-login-b") {
		t.Fatal("tenant B's session under the same login id was revoked")
	}
	rows := fx.cascadeRows(t, id)
	var deactivated time.Time
	if err := fx.admin.QueryRow(`SELECT deactivated_at FROM principals WHERE id = $1`, id).Scan(&deactivated); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].state != "pending" || rows[0].login.String != cascadeLogin || rows[0].sessions != 2 || !rows[0].deactivate.Equal(deactivated) {
		t.Fatalf("cascade rows %+v (deactivated_at %v)", rows, deactivated)
	}
	var tenant string
	if err := fx.admin.QueryRow(`SELECT tenant_id::text FROM principal_deprovision_cascades WHERE id = $1`, rows[0].id).Scan(&tenant); err != nil || tenant != tenantA {
		t.Fatalf("row tenant %s %v", tenant, err)
	}
	if len(ft.schedules) == 0 || ft.schedules[0] != "agp-identity.deprovision-sweep."+tenantA {
		t.Fatalf("schedules %v", ft.schedules)
	}
	want := tenantA + "/deprovision-cascade-" + rows[0].id
	if starts := ft.startIDs(); len(starts) != 1 || starts[0] != want {
		t.Fatalf("starts %v, want %s", starts, want)
	}
	// A replay starts the same cascade again and adds no row.
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("replayed delete = %d %s", r.code, r.body)
	}
	if starts := ft.startIDs(); len(starts) != 2 || starts[1] != want || len(fx.cascadeRows(t, id)) != 1 {
		t.Fatalf("replay: starts %v rows %d", starts, len(fx.cascadeRows(t, id)))
	}
	// A user with no minted login: a NULL login.
	nologin := fx.createUser(t, "okta|00uNoLogin", "frank@example.com")
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+nologin, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", r.code, r.body)
	}
	if rows := fx.cascadeRows(t, nologin); len(rows) != 1 || rows[0].login.Valid {
		t.Fatalf("no-login rows %+v", rows)
	}
	// A group: no row.
	group := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"entra-cascade","displayName":"Cascaders"}`
	r := fx.scim(t, http.MethodPost, "/scim/v2/Groups", group, scimTokenA)
	var g struct {
		ID string `json:"id"`
	}
	if r.code != http.StatusCreated || json.Unmarshal([]byte(r.body), &g) != nil {
		t.Fatalf("group = %d %s", r.code, r.body)
	}
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Groups/"+g.ID, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("group delete = %d %s", r.code, r.body)
	}
	if rows := fx.cascadeRows(t, g.ID); len(rows) != 0 {
		t.Fatalf("group rows %+v", rows)
	}
}

// TestSCIMDeprovisionCascadeUnstartable (F6): with Temporal failing (no schedule, no start) the
// DELETE is 503 with the principal disabled, audited and its row recorded; with Temporal back
// the next DELETE is 204 and starts the row's id.
func TestSCIMDeprovisionCascadeUnstartable(t *testing.T) {
	fx, ft := newCascadeFx(t)
	id := fx.createUser(t, "okta|00uUnstartable", "gina@example.com")
	ft.setFail(true)
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusServiceUnavailable {
		t.Fatalf("delete with Temporal down = %d %s", r.code, r.body)
	}
	active, audited, _ := fx.principalRow(t, id)
	rows := fx.cascadeRows(t, id)
	if active || !audited || len(rows) != 1 || rows[0].state != "pending" {
		t.Fatalf("after a failed start: active %v audited %v rows %+v", active, audited, rows)
	}
	ft.setFail(false)
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("delete with Temporal back = %d %s", r.code, r.body)
	}
	if starts := ft.startIDs(); len(starts) != 1 || starts[0] != tenantA+"/deprovision-cascade-"+rows[0].id {
		t.Fatalf("starts %v", starts)
	}
}

// TestSCIMDeprovisionCascadeInsertFailure (F40): a refused cascade insert rolls the deprovision's
// audit row and event back (503); the retry records audit, event and row once.
func TestSCIMDeprovisionCascadeInsertFailure(t *testing.T) {
	fx, _ := newCascadeFx(t)
	id := fx.createUser(t, "okta|00uInsertFail", "hank@example.com")
	if _, err := fx.admin.Exec(`REVOKE INSERT ON principal_deprovision_cascades FROM tenancy_app`); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			if _, err := fx.admin.Exec(`GRANT INSERT ON principal_deprovision_cascades TO tenancy_app`); err != nil {
				t.Fatal(err)
			}
			restored = true
		}
	}
	t.Cleanup(restore)
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusServiceUnavailable {
		t.Fatalf("delete with the cascade insert refused = %d %s", r.code, r.body)
	}
	events := func() int {
		var n int
		if err := fx.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2 AND idempotency_key = $3`,
			tenantA, scimDeprovisioned, fx.deprovisionKey(t, id)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	audits := func() int {
		n := 0
		for _, row := range fx.auditRows(t, scimDeprovisioned) {
			if strings.Contains(row["payload"], scimDigest(id)) {
				n++
			}
		}
		return n
	}
	if audits() != 0 || events() != 0 || len(fx.cascadeRows(t, id)) != 0 {
		t.Fatalf("a failed cascade insert committed: audits %d events %d rows %d", audits(), events(), len(fx.cascadeRows(t, id)))
	}
	restore()
	if r := fx.scim(t, http.MethodDelete, "/scim/v2/Users/"+id, "", scimTokenA); r.code != http.StatusNoContent {
		t.Fatalf("retried delete = %d %s", r.code, r.body)
	}
	if audits() != 1 || events() != 1 || len(fx.cascadeRows(t, id)) != 1 {
		t.Fatalf("retry: audits %d events %d rows %d", audits(), events(), len(fx.cascadeRows(t, id)))
	}
}
