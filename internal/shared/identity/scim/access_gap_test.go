package scim_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

// downFinds cannot look up an entry by its external id.
type downFinds struct{ *scim.MemoryStore }

func (downFinds) FindByExternalID(context.Context, string, string, string) (scim.Principal, error) {
	return scim.Principal{}, scim.ErrUnavailable
}

// TestDeactivationReadsTheNamesAgain: names stored between a DELETE's read and the moment it marks the person inactive
// count: the session that began under them ends, and the cascade gets their login.
func TestDeactivationReadsTheNamesAgain(t *testing.T) {
	f, store := newStepFixture(t)
	f.logins.byExt[newExt] = otherL
	store.afterGet = func() {
		if status, answer := f.send(t, http.MethodPut, "/scim/v2/Users/"+f.a, tokenA, newNames(`,"active":true`)[http.MethodPut]); status != http.StatusOK {
			t.Errorf("the PUT: %d %s", status, answer)
		}
		f.revoker.signIn(tenantA, otherL, newExt, newLogin)
	}
	if status, answer := f.send(t, http.MethodDelete, "/scim/v2/Users/"+f.a, tokenA, ""); status != http.StatusNoContent {
		t.Fatalf("the DELETE: %d %s", status, answer)
	}
	f.wantEnded(t, "a DELETE that new names overtook")
	if rec := f.lastRecord(t); firstLogin(rec) != otherL {
		t.Errorf("the deactivation recorded the login %q, want the one of the names as stored", firstLogin(rec))
	}
	f.wantUntouched(t, tenantB, f.b, "tenant A's requests")
}

// TestNewNamesCompleteAPendingDeactivation: new names for a person whose deactivation stopped half-way complete it first.
func TestNewNamesCompleteAPendingDeactivation(t *testing.T) {
	f, store := newStepFixture(t)
	store.failMark = true
	if status, _ := f.send(t, http.MethodDelete, "/scim/v2/Users/"+f.a, tokenA, ""); status != http.StatusServiceUnavailable {
		t.Fatalf("a DELETE that cannot be marked: %d", status)
	}
	store.failMark = false
	starts := f.starter.count()
	if status, answer := f.patch(t, patchOps(`{"op":"replace","path":"externalId","value":"`+newExt+`"}`)); status != http.StatusOK {
		t.Fatalf("the new external id: %d %s", status, answer)
	}
	if p := f.entry(t, tenantA, f.a); p.Active || !p.Audited || p.ExternalID != newExt || f.starter.count() != starts+1 || firstLogin(f.lastRecord(t)) != loginL {
		t.Errorf("after the new external id: %+v, %d cascades, login %q", p, f.starter.count()-starts, firstLogin(f.lastRecord(t)))
	}
}

// TestFailedExternalIDLookupChangesNothing: when the store cannot tell who holds an external id, a change of it is 503
// before anything happens, and a deactivation ends nobody else's session.
func TestFailedExternalIDLookupChangesNothing(t *testing.T) {
	f := newPatchFixture(t)
	f.revoker.signIn(tenantA, otherL, "subject-1", emailA)
	f.handler = scim.NewHandler(scim.Config{Enabled: true}, scim.Deps{Secrets: f.secrets, Store: downFinds{f.store}, Sessions: f.revoke, Audit: f.audit,
		Metrics: f.metrics, Log: f.logs, Logins: f.logins, Cascade: f.starter})
	before := f.live(tenantA)
	for method, body := range newNames(`,"active":false`) {
		if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s", method, status, answer)
		}
		if p := f.entry(t, tenantA, f.a); !p.Active || !slices.Equal(f.live(tenantA), before) {
			t.Errorf("%s: active %v, live %v, want nothing changed", method, p.Active, f.live(tenantA))
		}
	}
	if status, answer := f.send(t, http.MethodDelete, "/scim/v2/Users/"+f.a, tokenA, ""); status != http.StatusServiceUnavailable {
		t.Errorf("a DELETE: %d %s", status, answer)
	}
	if live := f.live(tenantA); !slices.Equal(live, before) || f.records() != 0 {
		t.Errorf("after a DELETE: live %v, %d records", live, f.records())
	}
}

// TestEndedSessionsAreCountedOnce: a deactivation that also stores new names reports its sessions with the deprovision
// only, not again with the change of names.
func TestEndedSessionsAreCountedOnce(t *testing.T) {
	for method, body := range newNames(`,"active":false`) {
		f := newPatchFixture(t)
		if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusOK {
			t.Fatalf("%s: %d %s", method, status, answer)
		}
		if counts := f.metrics.counts(); !strings.HasSuffix(counts, "deprovision ok 2\nsync ok 0") {
			t.Errorf("%s counted %q", method, counts)
		}
	}
}

// TestDeactivationMeetsItsOwnNewExternalID: when another request gives the person the same new external id between a
// deactivation's read and its check, the holder is the person and no duplicate. The answer is 503, not a final 409, and
// the repeated request ends the access.
func TestDeactivationMeetsItsOwnNewExternalID(t *testing.T) {
	for method, body := range newNames(`,"active":false`) {
		f, store := newStepFixture(t)
		store.afterGet = func() {
			if status, answer := f.send(t, http.MethodPut, "/scim/v2/Users/"+f.a, tokenA, newNames(`,"active":true`)[http.MethodPut]); status != http.StatusOK {
				t.Errorf("the other PUT: %d %s", status, answer)
			}
		}
		if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusServiceUnavailable {
			t.Errorf("a %s whose external id the same person got meanwhile: %d %s, want 503", method, status, answer)
		}
		if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusOK {
			t.Errorf("the repeated %s: %d %s", method, status, answer)
		}
		f.wantEnded(t, "the repeated "+method)
		f.wantUntouched(t, tenantB, f.b, "tenant A's requests")
	}
}

// TestNewNamesOfAnInactivePersonEndBoth: new names for an inactive person end the sessions of the old names and of the
// new ones, with or without the state beside them, and also when they complete a deactivation that stopped half-way. A
// session with the new user name whose subject is another entry's external id stays, and so does everything in tenant B.
func TestNewNamesOfAnInactivePersonEndBoth(t *testing.T) {
	for _, state := range []string{`,"active":false`, ""} {
		for _, pending := range []bool{false, true} {
			method, body := http.MethodPatch, newNames(state)[http.MethodPatch]
			f, store := newStepFixture(t)
			createUser(t, f.harness, tokenA, "00u1other01", true)
			want := http.StatusNoContent
			if store.failMark = pending; pending {
				want = http.StatusServiceUnavailable
			}
			if status, answer := f.send(t, http.MethodDelete, "/scim/v2/Users/"+f.a, tokenA, ""); status != want {
				t.Fatalf("the DELETE: %d %s", status, answer)
			}
			store.failMark = false
			const somebody = "01999999-0000-7000-8000-0000000000d7"
			for _, tenant := range []string{tenantA, tenantB} {
				f.revoker.signIn(tenant, loginL, cascadeExt, "")
				f.revoker.signIn(tenant, otherL, newExt, "")
				f.revoker.signIn(tenant, otherL, "subject-1", newLogin)
				f.revoker.signIn(tenant, somebody, "00u1other01", newLogin)
			}
			if status, answer := f.send(t, method, "/scim/v2/Users/"+f.a, tokenA, body); status != http.StatusOK || !strings.Contains(answer, `"active":false`) {
				t.Fatalf("new names %q: %d %s", state, status, answer)
			}
			if live := f.live(tenantA); !slices.Equal(live, []string{somebody}) {
				t.Errorf("after new names %q for an inactive person (half-way %v) these are live: %v, want somebody else's only", state, pending, live)
			}
			if live := f.live(tenantB); len(live) != 6 {
				t.Errorf("%d sessions live in tenant B, want all 6", len(live))
			}
		}
	}
}

// TestNewInactivePersonLosesSessions: a POST that creates a person as inactive is a full deactivation: the sessions the
// names lead to end, and it is audited and starts its cascade. Tenant B's session with the same subject stays.
func TestNewInactivePersonLosesSessions(t *testing.T) {
	f := newPatchFixture(t)
	f.revoker.signIn(tenantA, otherL, newExt, "")
	f.revoker.signIn(tenantB, otherL, newExt, "")
	if status, answer := f.send(t, http.MethodPost, "/scim/v2/Users", tokenA, userOf(names(newExt, newLogin, `,"active":false`))); status != http.StatusCreated || !strings.Contains(answer, `"active":false`) {
		t.Fatalf("the POST: %d %s", status, answer)
	}
	if n := f.revoker.count(tenantA, otherL); n != 0 || f.records() != 1 || f.starter.count() != 1 {
		t.Errorf("a person created as inactive: %d sessions live, %d records, %d cascades, want 0, 1 and 1", n, f.records(), f.starter.count())
	}
	if n := f.revoker.count(tenantB, otherL); n != 1 {
		t.Errorf("%d sessions live in tenant B, want 1", n)
	}
	f.wantUntouched(t, tenantA, f.a, "somebody else's POST")
	f.wantUntouched(t, tenantB, f.b, "tenant A's POST")
}

// TestSubjectsKeepTheirCase: a session whose subject differs from the external id in its letter case is somebody else's.
func TestSubjectsKeepTheirCase(t *testing.T) {
	f := newPatchFixture(t)
	f.revoker.signIn(tenantA, otherL, strings.ToUpper(cascadeExt), "")
	if status, answer := f.send(t, http.MethodDelete, "/scim/v2/Users/"+f.a, tokenA, ""); status != http.StatusNoContent {
		t.Fatalf("the DELETE: %d %s", status, answer)
	}
	if live := f.live(tenantA); !slices.Equal(live, []string{otherL}) {
		t.Errorf("live after the DELETE: %v, want the session of the subject in another case", live)
	}
}

// TestMisplacedAttributesAreRefused: a kept attribute outside an operation's path and value is 400 and nothing is
// applied, because the provider meant a change that no operation makes.
func TestMisplacedAttributesAreRefused(t *testing.T) {
	f := newPatchFixture(t)
	const title = `{"op":"replace","path":"title","value":"x"}`
	stray := []string{`"active":false`, `"Active":false`, `"` + userURN + `:active":false`, `"active.value":false`, `"/active":false`,
		`"userName":"x"`, `"externalId":"x"`, `"` + userURN + `":{"active":false}`, `"` + userURN + `":{"userName":"x"}`,
		`"` + enterpriseURN + `":{"Active":false}`, `"` + enterpriseURN + `:active":false`, `"` + enterpriseURN + `":{"active":1,"Active":2}`}
	for _, member := range stray {
		for where, body := range map[string]string{
			"an operation":   patchOps(strings.TrimSuffix(title, "}") + "," + member + "}"),
			"the operations": strings.TrimSuffix(patchOps(title), "}") + "," + member + "}",
		} {
			if status, answer := f.patch(t, body); status != http.StatusBadRequest || !strings.Contains(answer, `"invalid request: invalidSyntax"`) {
				t.Errorf("%s beside %s was not refused: %d %s", member, where, status, answer)
			}
			f.wantUntouched(t, tenantA, f.a, body)
		}
	}
	for _, member := range []string{`"id":"1"`, `"_links":{}`, `"@odata.type":"x"`, `"meta":{"version":"1"}`, `"` + enterpriseURN + `":{"a":1,"A":2}`, `"` + enterpriseURN + `":{"department":"Research"}`} {
		f := newPatchFixture(t)
		op := `{"op":"replace","path":"active","value":false,` + member + `}`
		if status, answer := f.patch(t, strings.TrimSuffix(patchOps(op), "}")+","+member+"}"); status != http.StatusOK {
			t.Errorf("a deactivation with the member %s: %d %s", member, status, answer)
		}
		f.wantEnded(t, "a deactivation with the member "+member)
	}
}
