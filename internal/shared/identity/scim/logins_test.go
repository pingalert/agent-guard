package scim_test

// A person can have several logins: one from before a change of the external id, one from an earlier address of the
// issuer. A deactivation reaches the ones that are proven to be the person's, once each, and names the others.

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const thirdL = "01999999-0000-7000-8000-0000000000d6"

// secondLogin gives the person's login of tenant A's fixture company: newExt leads to otherL.
func secondLogin(t *testing.T) *patchFixture {
	t.Helper()
	f := newPatchFixture(t)
	f.logins.byExt[newExt] = otherL
	f.logins.unclear = map[string][]string{}
	for _, tenant := range []string{tenantA, tenantB} {
		f.revoker.signIn(tenant, otherL, newExt, "")
	}
	return f
}

// covered is the logins of each record of tenant A's person.
func (f *patchFixture) covered() [][]string {
	f.audit.mu.Lock()
	defer f.audit.mu.Unlock()
	var out [][]string
	for _, rec := range f.audit.recs {
		if rec.TenantID == tenantA && rec.PrincipalID == f.a {
			out = append(out, rec.Logins.Theirs)
		}
	}
	return out
}

func (f *patchFixture) wantCovered(t *testing.T, after string, want ...[]string) {
	t.Helper()
	if got := f.covered(); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("%s: the records cover the logins %v, want %v", after, got, want)
	}
}

// TestDeactivationCoversBothExternalIDs: a deactivation that brings another external id covers the login of the stored
// one, first, and the login of the new one, in one record, and ends the sessions of both. Tenant B's person, who has the
// same logins, keeps theirs.
func TestDeactivationCoversBothExternalIDs(t *testing.T) {
	for method, body := range newNames(`,"active":false`) {
		f := secondLogin(t)
		if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusOK {
			t.Fatalf("%s: %d %s", method, status, answer)
		}
		f.wantEnded(t, method)
		f.wantCovered(t, method, []string{loginL, otherL})
		if f.revoker.count(tenantB, otherL) != 1 {
			t.Errorf("%s: tenant B's session of the same login ended", method)
		}
		f.wantUntouched(t, tenantB, f.b, "tenant A's "+method)
	}
}

// TestUnclearLoginIsLeftAlone: a login that nothing proves to be the person's is named in the record and keeps its session;
// it is not taken as covered, also when nothing else is known of the person.
func TestUnclearLoginIsLeftAlone(t *testing.T) {
	for name, external := range map[string]string{"with a login": cascadeExt, "without a login": "00u1nologin02"} {
		f := secondLogin(t)
		id := f.a
		if external != cascadeExt {
			id = createUser(t, f.harness, tokenA, external, true)
		}
		f.logins.unclear[tenantA+"/"+id] = []string{otherL, thirdL}
		if code := f.deleteUser(t, id); code != http.StatusNoContent {
			t.Fatalf("%s: delete = %d", name, code)
		}
		rec := f.lastRecord(t)
		if !slices.Equal(rec.Logins.Unclear, []string{otherL, thirdL}) || slices.Contains(rec.Logins.Theirs, otherL) || (len(rec.Logins.Theirs) == 1) != (external == cascadeExt) {
			t.Errorf("%s: the record has the logins %+v", name, rec.Logins)
		}
		if f.revoker.count(tenantA, otherL) != 1 {
			t.Errorf("%s: the session of an unclear login ended", name)
		}
	}
}

// TestLoginProvenAfterTheDeactivation: an inactive person who is given the external id of a login gets that login covered,
// by an update that says inactive again and by one that only changes the external id: its session ends, one more record
// covers it alone, and the cascade starts. Giving the first external id back, and repeating, cover nothing twice.
func TestLoginProvenAfterTheDeactivation(t *testing.T) {
	for name, more := range map[string]string{"inactive again": `,"active":false`, "the external id only": ""} {
		f := secondLogin(t)
		if code := f.deleteUser(t, f.a); code != http.StatusNoContent {
			t.Fatal(code)
		}
		f.wantCovered(t, "the deactivation", []string{loginL})
		starts := f.starter.count()
		give := func(external string) {
			t.Helper()
			body := patchOps(`{"op":"replace","value":{` + names(external, emailA, more) + `}}`)
			if status, answer := f.patch(t, body); status != http.StatusOK {
				t.Fatalf("%s: giving %s answered %d %s", name, external, status, answer)
			}
		}
		give(newExt)
		f.wantCovered(t, name, []string{loginL}, []string{otherL})
		f.wantEnded(t, name)
		if f.starter.count() != starts+1 || f.revoker.count(tenantB, otherL) != 1 {
			t.Errorf("%s: %d cascades started, tenant B has %d sessions of the login", name, f.starter.count()-starts, f.revoker.count(tenantB, otherL))
		}
		give(cascadeExt)
		give(newExt)
		if code := f.deleteUser(t, f.a); code != http.StatusNoContent {
			t.Fatal(code)
		}
		f.wantCovered(t, name+", repeated", []string{loginL}, []string{otherL})
	}
}

// TestLoginProvenLaterIsRetried: each step for a login that is proven later answers 503 when it fails, and the repeated
// request goes through all of them: no login is lost, and none has a record before its sessions ended.
func TestLoginProvenLaterIsRetried(t *testing.T) {
	for name, fail := range map[string]func(*patchFixture, bool){
		"the read of the covered logins": func(f *patchFixture, on bool) { f.audit.blind = on },
		"the record":                     func(f *patchFixture, on bool) { f.audit.setFail(on) },
		"the end of the sessions":        func(f *patchFixture, on bool) { f.revoke.failFor[otherL] = on },
		"the start of the cascade":       func(f *patchFixture, on bool) { f.starter.setFail(on) },
	} {
		f := secondLogin(t)
		if code := f.deleteUser(t, f.a); code != http.StatusNoContent {
			t.Fatal(code)
		}
		fail(f, true)
		if status, answer := f.put(t, names(newExt, emailA, `,"active":false`)); status != http.StatusServiceUnavailable {
			t.Errorf("%s fails: %d %s, want 503", name, status, answer)
		}
		if live := f.revoker.count(tenantA, otherL); live != 0 && len(f.covered()) != 1 {
			t.Errorf("%s fails: %d sessions are live and the login has a record", name, live)
		}
		fail(f, false)
		starts := f.starter.count()
		if status, answer := f.put(t, names(newExt, emailA, `,"active":false`)); status != http.StatusOK {
			t.Errorf("%s works again: %d %s", name, status, answer)
		}
		f.wantCovered(t, name, []string{loginL}, []string{otherL})
		f.wantEnded(t, name)
		if f.starter.count() == starts {
			t.Errorf("%s: the retry started no cascade", name)
		}
	}
}

// TestReplayWithoutAnAuditSinkIsAReplay: without a sink nobody can tell what is covered, and a repeated deactivation
// stays the replay it was.
func TestReplayWithoutAnAuditSinkIsAReplay(t *testing.T) {
	f := secondLogin(t)
	handler := scim.NewHandler(scim.Config{Enabled: true, Environment: "staging", IssuerName: "staging"},
		scim.Deps{Secrets: f.secrets, Store: f.store, Sessions: f.revoke, Logins: f.logins, Metrics: f.metrics, Cascade: f.starter})
	f.harness.handler = handler
	for range 2 {
		if code := f.deleteUser(t, f.a); code != http.StatusNoContent {
			t.Fatalf("delete = %d", code)
		}
	}
	if got := f.metrics.lines[len(f.metrics.lines)-1]; got != "deprovision replay" {
		t.Fatalf("the second deactivation counts as %q", got)
	}
	if p, err := f.store.Get(context.Background(), tenantA, f.a); err != nil || p.Active {
		t.Fatal(p, err)
	}
}
