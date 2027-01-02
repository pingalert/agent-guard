package scim_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const (
	newLogin = "new@example.invalid"
	newExt   = "00u1new01"
	takenExt = "00u1taken01"
	otherL   = "01999999-0000-7000-8000-0000000000d4"
)

// put sends members, the part of a User after its schemas, for tenant A's person.
func (f *patchFixture) put(t *testing.T, members string) (int, string) {
	t.Helper()
	return f.send(t, http.MethodPut, "/scim/v2/Users/"+f.a, tokenA, userOf(members))
}

func (f *patchFixture) send(t *testing.T, method, path, token, body string) (int, string) {
	t.Helper()
	resp := f.do(t, method, path, token, []byte(body), "")
	return resp.StatusCode, string(readBody(t, resp))
}

func userOf(members string) string { return `{"schemas":["` + userURN + `"],` + members + `}` }

// names are the members of a User with these names, and more after them.
func names(external, user, more string) string {
	return `"externalId":"` + external + `","userName":"` + user + `"` + more
}

// newNames brings another external id and user name, in both forms an update has.
func newNames(more string) map[string]string {
	value := `{` + names(newExt, newLogin, more) + `}`
	return map[string]string{http.MethodPut: userOf(names(newExt, newLogin, more)), http.MethodPatch: patchOps(`{"op":"replace","value":` + value + `}`)}
}

// wantEnded checks that tenant A's person is inactive with no live session in the tenant.
func (f *patchFixture) wantEnded(t *testing.T, after string) {
	t.Helper()
	p := f.entry(t, tenantA, f.a)
	if live := f.live(tenantA); p.Active || len(live) != 0 {
		t.Errorf("%s: active %v with live sessions %v, want the access ended", after, p.Active, live)
	}
}

// live lists the principal ids of the tenant's sessions.
func (f *patchFixture) live(tenant string) []string {
	f.revoker.mu.Lock()
	defer f.revoker.mu.Unlock()
	var live []string
	for _, s := range f.revoker.live {
		if s.TenantID == tenant {
			live = append(live, s.PrincipalID)
		}
	}
	return live
}

// TestPutThatDeactivatesReachesTheLogin: an update that deactivates ends the sessions of the login the entry led to, also
// when it brings another user name or external id, or the server's id in place of the external id; the new names are then
// stored. One that is refused changes nothing. Tenant B's client cannot reach the person, and its own person keeps
// everything.
func TestPutThatDeactivatesReachesTheLogin(t *testing.T) {
	for name, c := range map[string]struct {
		members      string
		status       int
		external, by string
	}{
		"a new user name":           {names(cascadeExt, newLogin, `,"active":false`), http.StatusOK, cascadeExt, newLogin},
		"a new external id":         {names(newExt, emailA, `,"active":false`), http.StatusOK, newExt, emailA},
		"the id and no external id": {`"id":"SERVER","userName":"` + emailA + `","active":false`, http.StatusOK, cascadeExt, emailA},
		"a taken external id":       {names(takenExt, newLogin, `,"active":false`), http.StatusConflict, "", ""},
	} {
		f := newPatchFixture(t)
		createUser(t, f.harness, tokenA, takenExt, true)
		createUser(t, f.harness, tokenB, newExt, true)
		members := strings.Replace(c.members, "SERVER", f.a, 1)
		if status, answer := f.send(t, http.MethodPut, "/scim/v2/Users/"+f.a, tokenB, userOf(members)); status != http.StatusNotFound {
			t.Fatalf("tenant B's PUT with %s: %d %s", name, status, answer)
		}
		f.wantUntouched(t, tenantA, f.a, "tenant B's PUT")
		status, answer := f.put(t, members)
		if status != c.status {
			t.Errorf("a PUT with %s answered %d %s", name, status, answer)
		}
		if c.status == http.StatusConflict {
			f.wantUntouched(t, tenantA, f.a, "a refused PUT")
			continue
		}
		f.wantEnded(t, "a PUT with "+name)
		if p := f.entry(t, tenantA, f.a); p.ExternalID != c.external || p.UserName != c.by || !strings.Contains(answer, `"userName":"`+c.by+`"`) {
			t.Errorf("a PUT with %s stored %q and %q: %s", name, p.ExternalID, p.UserName, answer)
		}
		if rec := f.lastRecord(t); f.records() != 1 || firstLogin(rec) != loginL || rec.Revoked != 2 {
			t.Errorf("a PUT with %s: %d records, the last with login %q and %d sessions", name, f.records(), firstLogin(rec), rec.Revoked)
		}
		f.wantUntouched(t, tenantB, f.b, "tenant A's PUT")
	}
}

// TestDeactivationEndsWhatTheSessionsHold: a deactivation ends every session of the tenant that is kept under the entry's
// id or its login, that holds the external id as its subject although no login is recorded any more, or whose user name
// is the entry's in any case. It leaves a session with that user name whose subject is another entry's external id, those
// of other people, and every one of another tenant.
func TestDeactivationEndsWhatTheSessionsHold(t *testing.T) {
	const gone = "01999999-0000-7000-8000-0000000000d5"
	for name, body := range map[string]string{"stored names": patchOps(`{"op":"replace","value":{"active":false}}`), "new names": newNames(`,"active":false`)[http.MethodPatch]} {
		f := newPatchFixture(t)
		other := createUser(t, f.harness, tokenA, "00u1other01", true)
		for _, tenant := range []string{tenantA, tenantB} {
			f.revoker.signIn(tenant, gone, cascadeExt, "")
			f.revoker.signIn(tenant, gone, "subject-1", strings.ToUpper(emailA))
			f.revoker.signIn(tenant, otherL, "00u1other01", emailA)
			f.revoker.signIn(tenant, otherL, "subject-2", "somebody@example.invalid")
			f.revoker.signIn(tenant, otherL, "", "")
		}
		if name == "new names" {
			f.revoker.signIn(tenantA, gone, newExt, "")
		}
		if status, answer := f.patch(t, body); status != http.StatusOK {
			t.Fatalf("%s: %d %s", name, status, answer)
		}
		if live := f.live(tenantA); !slices.Equal(live, []string{otherL, otherL, otherL}) {
			t.Errorf("%s: live in tenant A after the deactivation: %v, want the three of other people", name, live)
		}
		if live := f.live(tenantB); len(live) != 7 {
			t.Errorf("%s: %d sessions live in tenant B, want all 7", name, len(live))
		}
		if !f.entry(t, tenantA, other).Active {
			t.Errorf("%s: the other person is inactive", name)
		}
		f.wantUntouched(t, tenantB, f.b, name)
	}
}

// TestDeactivationThatCorrectsTheExternalID: when no login is recorded for the stored external id, a deactivation that
// brings another one records and ends the login of that one, so its cascade is not lost. Tenant B keeps its session.
func TestDeactivationThatCorrectsTheExternalID(t *testing.T) {
	for method, body := range newNames(`,"active":false`) {
		f := newPatchFixture(t)
		f.logins.byExt = map[string]string{newExt: otherL}
		f.revoker.signIn(tenantA, otherL, "", "")
		f.revoker.signIn(tenantB, otherL, "", "")
		if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusOK {
			t.Fatalf("%s: %d %s", method, status, answer)
		}
		f.wantEnded(t, "a "+method+" with the right external id")
		if rec := f.lastRecord(t); firstLogin(rec) != otherL || f.revoker.count(tenantB, otherL) != 1 {
			t.Errorf("%s: the deactivation recorded the login %q, want the new external id's", method, firstLogin(rec))
		}
		f.wantUntouched(t, tenantB, f.b, "tenant A's request")
	}
}

// TestRenamedWhileInactive: the names of an inactive person can change, and the deactivation after the next activation
// finds the sessions of the new ones. A session that began under the old names meanwhile ends with the change, because no
// deactivation would find it any more.
func TestRenamedWhileInactive(t *testing.T) {
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		f := newPatchFixture(t)
		step := func(body, method string, want int) {
			t.Helper()
			if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != want {
				t.Fatalf("%s %s: %d %s", method, body, status, answer)
			}
		}
		step("", http.MethodDelete, http.StatusNoContent)
		f.wantEnded(t, "a DELETE")
		f.revoker.signIn(tenantA, loginL, cascadeExt, "")
		step(newNames(`,"active":false`)[method], method, http.StatusOK)
		f.wantEnded(t, "new names for an inactive person")
		if p := f.entry(t, tenantA, f.a); p.ExternalID != newExt || p.UserName != newLogin || f.records() != 1 {
			t.Fatalf("the inactive person's names are %q and %q with %d records", p.ExternalID, p.UserName, f.records())
		}
		step(patchOps(`{"op":"replace","path":"active","value":true}`), http.MethodPatch, http.StatusOK)
		f.logins.byExt[newExt] = otherL
		f.revoker.signIn(tenantA, otherL, newExt, newLogin)
		step(patchOps(`{"op":"replace","path":"active","value":false}`), http.MethodPatch, http.StatusOK)
		f.wantEnded(t, "the deactivation after new names and an activation")
		if rec := f.lastRecord(t); f.records() != 2 || firstLogin(rec) != otherL {
			t.Errorf("%d records, the last with login %q", f.records(), firstLogin(rec))
		}
		f.wantUntouched(t, tenantB, f.b, "tenant A's requests")
	}
}

// TestUpdateWithoutExternalIDKeepsIt: an update that sends no external id leaves the stored one, whatever id it repeats.
// Only a new user takes the client's id in its place, and a body with neither is refused.
func TestUpdateWithoutExternalIDKeepsIt(t *testing.T) {
	for _, method := range []string{http.MethodPut, http.MethodPatch} {
		for _, state := range []string{"", `,"active":true`, `,"externalId":""`} {
			f := newPatchFixture(t)
			body := userOf(`"id":"` + f.a + `","userName":"` + emailA + `"` + state)
			status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body)
			if p := f.entry(t, tenantA, f.a); status != http.StatusOK || p.ExternalID != cascadeExt {
				t.Errorf("%s %s replaced the external id with %q: %d %s", method, body, p.ExternalID, status, answer)
			}
			f.wantUntouched(t, tenantA, f.a, method)
			f.wantUntouched(t, tenantB, f.b, method)
		}
	}
	f := newPatchFixture(t)
	if status, answer := f.put(t, `"userName":"`+newLogin+`","active":false`); status != http.StatusBadRequest {
		t.Errorf("a PUT with neither id: %d %s", status, answer)
	}
	f.wantUntouched(t, tenantA, f.a, "a PUT with neither id")
	if status, answer := f.send(t, http.MethodPost, "/scim/v2/Users", tokenA, userOf(`"id":"00u1created01","userName":"`+newLogin+`"`)); status != http.StatusCreated || !strings.Contains(answer, `"externalId":"00u1created01"`) {
		t.Errorf("a new user with an id only: %d %s", status, answer)
	}
}

// TestNewNamesEndWhatOnlyTheOldOnesReach: when an active person gets another external id or user name, the sessions that
// only the old names lead to end before the change is stored, with one audit row of a count and no name. A session that
// the new names lead to as well goes on. A change that is refused, or whose steps before the first ended session fail,
// changes nothing.
func TestNewNamesEndWhatOnlyTheOldOnesReach(t *testing.T) {
	const kept = "01999999-0000-7000-8000-0000000000d6"
	for method, body := range newNames("") {
		f := newPatchFixture(t)
		createUser(t, f.harness, tokenA, takenExt, true)
		createUser(t, f.harness, tokenB, newExt, true)
		send := func(why, body string, want int) {
			t.Helper()
			if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != want {
				t.Errorf("%s with %s: %d %s, want %d", method, why, status, answer, want)
			}
		}
		if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenB, body); status != http.StatusNotFound {
			t.Errorf("tenant B's %s: %d %s", method, status, answer)
		}
		send("a taken external id", strings.ReplaceAll(body, newExt, takenExt), http.StatusConflict)
		send("a long external id", strings.ReplaceAll(body, newExt, strings.Repeat("x", 257)), http.StatusBadRequest)
		f.revoker.fail = true
		send("the session store down", body, http.StatusServiceUnavailable)
		f.revoker.fail = false
		f.audit.setFail(true)
		send("the audit store down", body, http.StatusServiceUnavailable)
		f.audit.setFail(false)
		f.wantUntouched(t, tenantA, f.a, "changes that were refused")
		f.revoker.signIn(tenantA, otherL, "subject-1", emailA)
		f.revoker.signIn(tenantA, kept, newExt, emailA)
		f.revoker.signIn(tenantA, kept, cascadeExt, newLogin)
		f.revoker.signIn(tenantB, otherL, "subject-1", emailA)
		send("new names", body, http.StatusOK)
		if p, live := f.entry(t, tenantA, f.a), f.live(tenantA); !p.Active || p.ExternalID != newExt || p.UserName != newLogin || !slices.Equal(live, []string{f.a, kept, kept}) {
			t.Errorf("%s: live after the change to %+v: %v, want the entry's own and the two the new names lead to", method, p, live)
		}
		if want := tenantA + " " + f.a + " 2"; !slices.Equal(f.audit.ended, []string{want}) || f.records() != 0 {
			t.Errorf("%s: audit rows of ended sessions %q, want one %q", method, f.audit.ended, want)
		}
		f.wantUntouched(t, tenantB, f.b, "tenant A's change")
		searches := f.revoke.callCount()
		send("the same names again", body, http.StatusOK)
		send("the user name in another case", strings.ReplaceAll(body, newLogin, strings.ToUpper(newLogin)), http.StatusOK)
		if n := f.revoke.callCount() - searches; n != 0 {
			t.Errorf("%s: %d searches of the sessions for names that did not change", method, n)
		}
	}
}

// TestDeactivationStopsHalfWay: a deactivation that fails at any step answers 503 with the person already inactive, so
// the login gate refuses them. The retry completes it: every session of the names as first stored is gone, there is one
// audit record, and the names of the request are stored.
func TestDeactivationStopsHalfWay(t *testing.T) {
	steps := map[string]func(f *patchFixture, s *stepStore, fail bool){
		"login lookup":  func(f *patchFixture, _ *stepStore, fail bool) { f.logins.fail = fail },
		"session store": func(f *patchFixture, _ *stepStore, fail bool) { f.revoker.fail = fail },
		"login session": func(f *patchFixture, _ *stepStore, fail bool) { f.revoke.failFor[loginL] = fail },
		"audit":         func(f *patchFixture, _ *stepStore, fail bool) { f.audit.setFail(fail) },
		"audit mark":    func(_ *patchFixture, s *stepStore, fail bool) { s.failMark = fail },
		"cascade start": func(f *patchFixture, _ *stepStore, fail bool) { f.starter.setFail(fail) },
	}
	bodies := newNames(`,"active":false`)
	bodies["the state alone"] = patchOps(`{"op":"replace","value":{"active":false}}`)
	for step, set := range steps {
		for form, body := range bodies {
			method := http.MethodPatch
			if form == http.MethodPut {
				method = form
			}
			f, store := newStepFixture(t)
			set(f, store, true)
			if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusServiceUnavailable || f.entry(t, tenantA, f.a).Active {
				t.Errorf("%s of %s with a failing %s: %d %s, active %v", method, form, step, status, answer, f.entry(t, tenantA, f.a).Active)
			}
			if n := strings.Count(f.metrics.joined(), "deprovision unavailable"); n != 1 {
				t.Errorf("a failing %s was counted %d times", step, n)
			}
			set(f, store, false)
			if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusOK {
				t.Errorf("the retry after a failing %s: %d %s", step, status, answer)
			}
			f.wantEnded(t, "the retry after a failing "+step)
			records := map[string]int{"audit mark": 2}[step] // control-api's sink writes the repeated record nowhere
			if f.records() != max(records, 1) {
				t.Errorf("%d audit records after a failing %s", f.records(), step)
			}
			if p := f.entry(t, tenantA, f.a); form != "the state alone" && (p.ExternalID != newExt || p.UserName != newLogin) {
				t.Errorf("the retry after a failing %s stored %q and %q", step, p.ExternalID, p.UserName)
			}
			f.wantUntouched(t, tenantB, f.b, "tenant A's requests")
		}
	}
}

// stepStore is the memory store with a step that can fail, or that something else comes before.
type stepStore struct {
	*scim.MemoryStore
	failMark, failUpdate bool
	afterGet             func()
	updates              int
}

func (s *stepStore) Get(ctx context.Context, tenantID, id string) (scim.Principal, error) {
	p, err := s.MemoryStore.Get(ctx, tenantID, id)
	if after := s.afterGet; after != nil {
		s.afterGet = nil
		after()
	}
	return p, err
}

func (s *stepStore) MarkAudited(ctx context.Context, tenantID, id string) error {
	if s.failMark {
		return scim.ErrUnavailable
	}
	return s.MemoryStore.MarkAudited(ctx, tenantID, id)
}

func (s *stepStore) Update(ctx context.Context, read, next scim.Principal) error {
	s.updates++
	if s.failUpdate {
		return scim.ErrUnavailable
	}
	return s.MemoryStore.Update(ctx, read, next)
}

func newStepFixture(t *testing.T) (*patchFixture, *stepStore) {
	t.Helper()
	f := newPatchFixture(t)
	store := &stepStore{MemoryStore: f.store}
	f.handler = scim.NewHandler(scim.Config{Enabled: true}, scim.Deps{Secrets: f.secrets, Store: store, Sessions: f.revoke, Audit: f.audit,
		Metrics: f.metrics, Log: f.logs, Logins: f.logins, Cascade: f.starter})
	return f, store
}

// TestDeactivationDuringAnUpdateWins: a deactivation that commits while another request changes the person is never
// undone. The update that read the person as active answers 503; one that changes nothing writes nothing. When a change
// cannot be stored after sessions ended, the person is signed out, the names stay, and the count is not lost.
func TestDeactivationDuringAnUpdateWins(t *testing.T) {
	for method, body := range newNames(`,"active":true`) {
		for _, moment := range []string{"after the read", "during the search for sessions"} {
			f, store := newStepFixture(t)
			off := func() {
				if status, answer := f.send(t, http.MethodDelete, "/scim/v2/Users/"+f.a, tokenA, ""); status != http.StatusNoContent {
					t.Errorf("the DELETE: %d %s", status, answer)
				}
			}
			if moment == "after the read" {
				store.afterGet = off
			} else {
				f.revoke.during = off
			}
			if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusServiceUnavailable {
				t.Errorf("a %s that a DELETE overtook %s: %d %s", method, moment, status, answer)
			}
			f.wantEnded(t, "a DELETE "+moment)
			f.wantUntouched(t, tenantB, f.b, "tenant A's requests")
		}
		f, store := newStepFixture(t)
		store.failUpdate = true
		if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusServiceUnavailable {
			t.Errorf("a %s that cannot be stored: %d %s", method, status, answer)
		}
		if p := f.entry(t, tenantA, f.a); !p.Active || p.ExternalID != cascadeExt || !slices.Equal(f.live(tenantA), []string{f.a}) || !strings.HasSuffix(f.metrics.counts(), "sync unavailable 1") {
			t.Errorf("after a %s that cannot be stored: %+v, live %v, counted %q", method, p, f.live(tenantA), f.metrics.counts())
		}
	}
	for method, body := range map[string]string{http.MethodPatch: patchOps(`{"op":"replace","path":"title","value":"Engineer"}`), http.MethodPut: userOf(names(cascadeExt, emailA, ""))} {
		f, store := newStepFixture(t)
		store.afterGet = func() { f.send(t, http.MethodDelete, "/scim/v2/Users/"+f.a, tokenA, "") }
		status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body)
		if store.updates != 0 {
			t.Errorf("a %s that changes nothing wrote the entry: %d %s", method, status, answer)
		}
		f.wantEnded(t, "a DELETE during a "+method+" that changes nothing")
	}
}

// keyed sends a request with an Idempotency-Key and returns the answer.
func (f *patchFixture) keyed(t *testing.T, method, path, token, body string, want int) string {
	t.Helper()
	resp := f.do(t, method, "/scim/v2/"+path, token, []byte(body), "client-key-1")
	answer := string(readBody(t, resp))
	if resp.StatusCode != want {
		t.Fatalf("%s %s with a reused key: %d %s, want %d", method, path, resp.StatusCode, answer, want)
	}
	return answer
}

// TestReusedKeyDoesNotHideADelete: a DELETE is carried out whatever Idempotency-Key it carries: the key of other
// requests, or its own after a reactivation. Each DELETE of an active person ends the access and is audited.
func TestReusedKeyDoesNotHideADelete(t *testing.T) {
	f := newPatchFixture(t)
	f.keyed(t, http.MethodPost, "Users", tokenA, userBody("00u1second01", emailA, true), http.StatusCreated)
	f.keyed(t, http.MethodPatch, "Users/"+f.a, tokenA, patchOps(`{"op":"replace","path":"title","value":"Engineer"}`), http.StatusOK)
	f.keyed(t, http.MethodPut, "Users/"+f.a, tokenA, userOf(names(cascadeExt, emailA, "")), http.StatusOK)
	f.keyed(t, http.MethodDelete, "Users/"+f.a, tokenB, "", http.StatusNotFound)
	f.wantUntouched(t, tenantA, f.a, "tenant B's DELETE")
	f.keyed(t, http.MethodDelete, "Users/"+f.a, tokenA, "", http.StatusNoContent)
	f.wantEnded(t, "a DELETE with the key of other requests")
	f.keyed(t, http.MethodPut, "Users/"+f.a, tokenA, userBody(cascadeExt, emailA, true), http.StatusOK)
	f.revoker.signIn(tenantA, loginL, cascadeExt, "")
	f.keyed(t, http.MethodDelete, "Users/"+f.a, tokenA, "", http.StatusNoContent)
	f.wantEnded(t, "a DELETE with its own key after a reactivation")
	if starts := f.starter.count(); f.records() != 2 || starts != 2 {
		t.Errorf("%d audit records and %d cascades after two deactivations", f.records(), starts)
	}
	f.keyed(t, http.MethodDelete, "Users/"+f.a, tokenA, "", http.StatusNoContent)
	if starts := f.starter.count(); f.records() != 2 || starts != 3 {
		t.Errorf("%d audit records and %d cascades after a repeated DELETE, want 2 and 3", f.records(), starts)
	}
	f.wantUntouched(t, tenantB, f.b, "tenant A's requests")
}

// TestReusedKeyCreatesEachPerson: a POST is answered with the first answer only when the tenant, the key and the body are
// the same. Another body is another person, and so is the same body in another tenant. A POST that says that the person
// is inactive is always carried out.
func TestReusedKeyCreatesEachPerson(t *testing.T) {
	f := newPatchFixture(t)
	post := func(external, token string, active bool, want int) string {
		t.Helper()
		var created struct{ ID, ExternalID string }
		answer := f.keyed(t, http.MethodPost, "Users", token, userBody(external, newLogin, active), want)
		if want == http.StatusCreated && (json.Unmarshal([]byte(answer), &created) != nil || created.ExternalID != external) {
			t.Errorf("the POST of %s with a reused key was answered with another person: %s", external, answer)
		}
		return created.ID
	}
	first := post("00u1first01", tokenA, true, http.StatusCreated)
	if again := post("00u1first01", tokenA, true, http.StatusCreated); again != first {
		t.Errorf("the repeated POST answered %s, want %s", again, first)
	}
	second := post("00u1second01", tokenA, true, http.StatusCreated)
	other := post("00u1first01", tokenB, true, http.StatusCreated)
	if second == first || f.entry(t, tenantA, second).ExternalID != "00u1second01" {
		t.Errorf("the second person is %s, the first %s", second, first)
	}
	if other == first || f.entry(t, tenantB, other).ExternalID != "00u1first01" {
		t.Errorf("tenant B's person is %s, tenant A's %s", other, first)
	}
	off := post("00u1off01", tokenA, false, http.StatusCreated)
	if status, answer := f.send(t, http.MethodPatch, "/scim/v2/Users/"+off, tokenA, patchOps(`{"op":"replace","path":"active","value":true}`)); status != http.StatusOK {
		t.Fatalf("the activation: %d %s", status, answer)
	}
	post("00u1off01", tokenA, false, http.StatusConflict)
}

// TestRepeatedMembersAreRefused: a body that names one member twice, in any spelling, is 400 on every route, because one
// of the two would be lost. A name spelled in another way, once, counts.
func TestRepeatedMembersAreRefused(t *testing.T) {
	op := `{"op":"replace","path":"active","value":false}`
	bad := map[string][]string{
		"User": {
			userOf(names(cascadeExt, emailA, `,"active":false,"Active":true`)),
			userOf(names(cascadeExt, emailA, `,"active":false,"active":null`)),
			userOf(names(cascadeExt, emailA, `,"active":true,"`+userURN+`:active":false`)),
			userOf(names(cascadeExt, emailA, `,"username":"x"`)),
			userOf(names(cascadeExt, emailA, `,"`+userURN+`":{"active":false}`)),
			userOf(names(cascadeExt, emailA, `,"`+enterpriseURN+`":{"active":false}`)),
			userOf(names(cascadeExt, emailA, `,"active.value":false`)),
		},
		"Patch": {
			strings.TrimSuffix(patchOps(op), "}") + `,"operations":[]}`,
			patchOps(`{"op":"replace","path":"title","Path":"active","value":false}`),
			patchOps(`{"op":"replace","path":"active","value":true,"Value":false}`),
			patchOps(`{"op":"replace","OP":"add","path":"active","value":false}`),
			patchOps(`{"op":"replace","value":{"active":true,"Active":false}}`),
			patchOps(`{"op":"replace","value":{"title":"a","Title":"b"}}`),
		},
		"Group": {
			`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"g1","displayName":"Approvers","members":[],"Members":[]}`,
			`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"g1","displayName":"Approvers","members":[{"value":"a","Value":"b"}]}`,
		},
	}
	f := newPatchFixture(t)
	for _, route := range []struct{ method, path, body string }{
		{http.MethodPost, "Users", "User"}, {http.MethodPut, "Users/" + f.a, "User"}, {http.MethodPatch, "Users/" + f.a, "User"},
		{http.MethodPatch, "Users/" + f.a, "Patch"}, {http.MethodPost, "Groups", "Group"},
	} {
		for _, body := range bad[route.body] {
			if status, answer := f.send(t, route.method, "/scim/v2/"+route.path, tokenA, body); status != http.StatusBadRequest {
				t.Errorf("%s %s with a repeated or misplaced member: %d %s for %s", route.method, route.body, status, answer, body)
			}
			f.wantUntouched(t, tenantA, f.a, body)
		}
	}
	for _, spelled := range []string{`"ACTIVE":false`, `"` + userURN + `:active":false`} {
		f := newPatchFixture(t)
		if status, answer := f.put(t, names(cascadeExt, emailA, ","+spelled)); status != http.StatusOK {
			t.Errorf("a PUT with %s: %d %s", spelled, status, answer)
		}
		f.wantEnded(t, "a PUT with "+spelled)
		f.wantUntouched(t, tenantB, f.b, "tenant A's PUT")
	}
}

// TestNameBesideADeactivationIsRefused: a user name or external id that cannot be stored refuses the whole request on
// every route, also when it deactivates: the provider is told, and nothing is applied.
func TestNameBesideADeactivationIsRefused(t *testing.T) {
	for _, bad := range []string{strings.Repeat("a", 257), `a\u0000b`} {
		for _, members := range []string{names(cascadeExt, bad, `,"active":false`), names(bad, emailA, `,"active":false`)} {
			f := newPatchFixture(t)
			for method, body := range map[string]string{http.MethodPut: userOf(members), http.MethodPatch: patchOps(`{"op":"replace","value":{` + members + `}}`)} {
				if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusBadRequest || !strings.Contains(answer, "invalid request: invalidValue") {
					t.Errorf("%s with a name that cannot be stored: %d %s", method, status, answer)
				}
			}
			if status, answer := f.send(t, http.MethodPost, "/scim/v2/Users", tokenA, userOf(members)); status != http.StatusBadRequest {
				t.Errorf("POST with a name that cannot be stored: %d %s", status, answer)
			}
			f.wantUntouched(t, tenantA, f.a, "names that cannot be stored")
		}
	}
	f := newPatchFixture(t)
	if status, answer := f.send(t, http.MethodPost, "/scim/v2/Groups", tokenA, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"g1","displayName":"a\u0000b"}`); status != http.StatusBadRequest {
		t.Errorf("a group with a name that cannot be stored: %d %s", status, answer)
	}
}

// failingStore answers every read of an entry with err.
type failingStore struct {
	scim.PrincipalStore
	err error
}

func (s failingStore) Get(context.Context, string, string) (scim.Principal, error) {
	return scim.Principal{}, s.err
}

// downSecrets cannot look up any bearer.
type downSecrets struct{}

func (downSecrets) Get(context.Context, string) ([]byte, error) { return nil, scim.ErrUnavailable }

// TestStoreFailureIsNotAbsence: only an entry that is absent, of another kind or of another tenant is 404, and only a
// bearer that is refused is 401. When the store cannot tell, every route answers 503, the provider tries again, and the
// failure is counted once.
func TestStoreFailureIsNotAbsence(t *testing.T) {
	f := newPatchFixture(t)
	calls := []struct{ method, path, body, kind string }{
		{http.MethodGet, "/scim/v2/Users/", "", "sync"},
		{http.MethodPut, "/scim/v2/Users/", userBody(cascadeExt, emailA, false), "deprovision"},
		{http.MethodPatch, "/scim/v2/Users/", patchOps(`{"op":"replace","value":{"active":false}}`), "deprovision"},
		{http.MethodDelete, "/scim/v2/Users/", "", "deprovision"},
		{http.MethodGet, "/scim/v2/Groups/", "", "sync"},
		{http.MethodDelete, "/scim/v2/Groups/", "", "deprovision"},
	}
	group := scim.Principal{ID: "018f6b2a-7c3e-7a11-8b4d-000000000001", TenantID: tenantA, ExternalID: "g1", Kind: "group", DisplayName: "Approvers", Active: true}
	if err := f.store.Create(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	for _, c := range calls {
		own, other := f.a, group.ID
		if strings.Contains(c.path, "Groups") {
			own, other = other, own
		}
		for who, target := range map[string][2]string{"absent": {tokenA, "018f6b2a-7c3e-7a11-8b4d-000000000002"}, "of another kind": {tokenA, other}, "of another tenant": {tokenB, own}} {
			if status, answer := f.send(t, c.method, c.path+target[1], target[0], c.body); status != http.StatusNotFound {
				t.Errorf("%s %s of an entry %s: %d %s", c.method, c.path, who, status, answer)
			}
		}
	}
	f.wantUntouched(t, tenantA, f.a, "requests that found nothing")
	known := secrets.NewLocalStub(map[string][]byte{scim.BearerSecretName(tokenA): []byte(tenantA)})
	for what, down := range map[string]scim.Deps{
		"an unavailable store": {Secrets: known, Store: failingStore{f.store, scim.ErrUnavailable}},
		"a reset connection":   {Secrets: known, Store: failingStore{f.store, errors.New("connection reset")}},
		"a timeout":            {Secrets: known, Store: failingStore{f.store, context.DeadlineExceeded}},
		"no bearer lookup":     {Secrets: downSecrets{}, Store: f.store},
	} {
		down.Sessions, down.Audit = f.revoke, f.audit
		for _, c := range calls {
			metrics := &spyMetrics{}
			down.Metrics = metrics
			f.handler = scim.NewHandler(scim.Config{Enabled: true}, down)
			if status, answer := f.send(t, c.method, c.path+f.a, tokenA, c.body); status != http.StatusServiceUnavailable {
				t.Errorf("%s %s with %s: %d %s", c.method, c.path, what, status, answer)
			}
			kind := c.kind
			if what == "no bearer lookup" && c.method != http.MethodDelete {
				kind = "sync" // the body was not read
			}
			if got := metrics.joined(); got != kind+" unavailable" {
				t.Errorf("%s %s with %s was counted as %q, want %q", c.method, c.path, what, got, kind+" unavailable")
			}
		}
		if status, answer := f.send(t, http.MethodDelete, "/scim/v2/Users/"+f.a, "", ""); status != http.StatusUnauthorized {
			t.Errorf("no bearer with %s: %d %s", what, status, answer)
		}
	}
	f.wantUntouched(t, tenantA, f.a, "a store that cannot answer")
}

// TestRefusedRequestsAreCounted: every refused change is one line of the operations counter, a deactivation under its
// own kind. A read that finds nothing and an unknown bearer are not.
func TestRefusedRequestsAreCounted(t *testing.T) {
	f := newPatchFixture(t)
	createUser(t, f.harness, tokenA, takenExt, true)
	const unknown = "Users/018f6b2a-7c3e-7a11-8b4d-000000000002"
	for _, c := range []struct{ method, path, token, body, want string }{
		{http.MethodPut, "Users/" + f.a, tokenA, `{`, "sync invalid 0"},
		{http.MethodPut, "Users/" + f.a, tokenA, "", "sync invalid 0"},
		{http.MethodPut, "Users/" + f.a, tokenA, userOf(names(cascadeExt, emailA, `,"active":"no"`)), "sync invalid 0"},
		{http.MethodPatch, "Users/" + f.a, tokenA, "", "sync invalid 0"},
		{http.MethodPatch, "Users/" + f.a, tokenA, patchOps(`{"op":"remove"}`), "sync invalid 0"},
		{http.MethodPost, "Groups", tokenA, "", "sync invalid 0"},
		{http.MethodPut, "Users/" + f.a, tokenA, userOf(names(takenExt, emailA, "")), "sync conflict 0"},
		{http.MethodPatch, "Users/" + f.a, tokenA, patchOps(`{"op":"replace","value":{"active":false,"externalId":"` + takenExt + `"}}`), "deprovision conflict 0"},
		{http.MethodPost, "Users", tokenA, userBody(takenExt, emailA, true), "sync conflict 0"},
		{http.MethodDelete, unknown, tokenA, "", "deprovision invalid 0"},
		{http.MethodPut, unknown, tokenA, userBody(takenExt, emailA, true), "sync invalid 0"},
		{http.MethodGet, unknown, tokenA, "", ""},
		{http.MethodDelete, unknown, "not-a-bearer", "", ""},
	} {
		f.metrics.lines, f.metrics.revoked = nil, nil
		status, answer := f.send(t, c.method, "/scim/v2/"+c.path, c.token, c.body)
		if got := f.metrics.counts(); got != c.want {
			t.Errorf("%s %s %s (%d %s) was counted as %q, want %q", c.method, c.path, c.body, status, answer, got, c.want)
		}
	}
	f.wantUntouched(t, tenantA, f.a, "refused requests")
}
