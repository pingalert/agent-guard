package scim_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const (
	userURN       = "urn:ietf:params:scim:schemas:core:2.0:User"
	enterpriseURN = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
)

// patchOps is a PatchOp body of the operations, each a JSON object.
func patchOps(ops ...string) string {
	return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + strings.Join(ops, ",") + `]}`
}

// patchFixture is one person with sessions in tenant A and one with the same external id in tenant B. The login's session
// holds the external id as its subject, and no user name.
type patchFixture struct {
	*cascadeHarness
	a, b string
}

func newPatchFixture(t *testing.T) *patchFixture {
	t.Helper()
	f := &patchFixture{cascadeHarness: newCascadeHarness(t, true, true)}
	f.a = createUser(t, f.harness, tokenA, cascadeExt, true)
	f.b = createUser(t, f.harness, tokenB, cascadeExt, true)
	for tenant, id := range map[string]string{tenantA: f.a, tenantB: f.b} {
		f.revoker.plant(tenant, id, 1)
		f.revoker.signIn(tenant, loginL, cascadeExt, "")
	}
	return f
}

// patch sends body for tenant A's person and returns the status and the answer.
func (f *patchFixture) patch(t *testing.T, body string) (int, string) {
	t.Helper()
	resp := f.do(t, http.MethodPatch, "/scim/v2/Users/"+f.a, tokenA, []byte(body), "")
	return resp.StatusCode, string(readBody(t, resp))
}

func (f *patchFixture) entry(t *testing.T, tenant, id string) scim.Principal {
	t.Helper()
	p, err := f.store.Get(context.Background(), tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// wantUntouched checks that the person of tenant is active under the first name and external id, with both sessions.
func (f *patchFixture) wantUntouched(t *testing.T, tenant, id, after string) {
	t.Helper()
	p := f.entry(t, tenant, id)
	if !p.Active || p.UserName != emailA || p.ExternalID != cascadeExt || f.revoker.count(tenant, id) != 1 || f.revoker.count(tenant, loginL) != 1 {
		t.Errorf("after %s the entry changed: %+v, %d and %d sessions", after, p, f.revoker.count(tenant, id), f.revoker.count(tenant, loginL))
	}
}

// TestPatchWithoutPathDeactivates: a deactivation without a path ends the person's access like any other: the entry is
// inactive, the sessions of both ids are gone, the deprovision is audited and its cascade started. The person with the
// same external id in another tenant keeps theirs, and that tenant's client cannot reach this one.
func TestPatchWithoutPathDeactivates(t *testing.T) {
	for _, op := range []string{
		`{"op":"replace","value":{"active":false}}`,
		`{"op":"add","value":{"active":false}}`,
		`{"op":"Replace","path":"","value":{"Active":"False"}}`,
		`{"op":"replace","value":{"` + userURN + `:active":false}}`,
		`{"op":"replace","value":{"title":"Engineer","active":false,"` + enterpriseURN + `":{"department":"Research"}}}`,
	} {
		f := newPatchFixture(t)
		resp := f.do(t, http.MethodPatch, "/scim/v2/Users/"+f.a, tokenB, []byte(patchOps(op)), "")
		assertError(t, resp, http.StatusNotFound)
		f.wantUntouched(t, tenantA, f.a, "tenant B's patch")
		status, answer := f.patch(t, patchOps(op))
		if status != http.StatusOK || !strings.Contains(answer, `"active":false`) || f.entry(t, tenantA, f.a).Active {
			t.Fatalf("%s left the person active: %d %s", op, status, answer)
		}
		if n := f.revoker.count(tenantA, f.a) + f.revoker.count(tenantA, loginL); n != 0 || f.records() != 1 || f.starter.count() != 1 {
			t.Fatalf("%s: %d sessions live, %d audit records, %d cascades", op, n, f.records(), f.starter.count())
		}
		f.wantUntouched(t, tenantB, f.b, "tenant A's patch")
	}
}

// TestPatchNamesIgnoreCase: every spelling of the attribute's name is the same attribute, in both directions.
func TestPatchNamesIgnoreCase(t *testing.T) {
	for _, path := range []string{"active", "Active", "ACTIVE", userURN + ":active", strings.ToUpper(userURN) + ":Active"} {
		f := newPatchFixture(t)
		for _, value := range []string{"false", "true"} {
			status, answer := f.patch(t, patchOps(`{"op":"replace","path":"`+path+`","value":`+value+`}`))
			if status != http.StatusOK || boolText(f.entry(t, tenantA, f.a).Active) != value {
				t.Fatalf("path %q did not set active to %s: %d %s", path, value, status, answer)
			}
		}
		f.wantUntouched(t, tenantB, f.b, "tenant A's patch")
	}
}

// TestPatchRefusesWhatItCannotApply: whatever names a kept attribute and cannot be applied is 400 with the RFC's
// keyword, and changes nothing.
func TestPatchRefusesWhatItCannotApply(t *testing.T) {
	for body, keyword := range map[string]string{
		patchOps(`{"op":"replace","path":"active","value":null}`):                            "invalidValue",
		patchOps(`{"op":"replace","path":"active"}`):                                         "invalidValue",
		patchOps(`{"op":"replace","path":"active","value":0}`):                               "invalidValue",
		patchOps(`{"op":"replace","path":"active","value":"no"}`):                            "invalidValue",
		patchOps(`{"op":"replace","path":"active","value":{"active":false}}`):                "invalidValue",
		patchOps(`{"op":"replace","path":"active","value":[false]}`):                         "invalidValue",
		patchOps(`{"op":"replace","path":"active.value","value":false}`):                     "invalidPath",
		patchOps(`{"op":"replace","path":"active[value eq true]","value":false}`):            "invalidPath",
		patchOps(`{"op":"replace","path":" active","value":false}`):                          "invalidPath",
		patchOps(`{"op":"replace","path":"/active","value":false}`):                          "invalidPath",
		patchOps(`{"op":"replace","path":"` + userURN + `.active","value":false}`):           "invalidPath",
		patchOps(`{"op":"replace","path":"` + userURN + `","value":{"userName":"x"}}`):       "invalidPath",
		patchOps(`{"op":"replace","path":"` + userURN + `","value":{"active":false}}`):       "invalidPath",
		patchOps(`{"op":"replace","path":"` + enterpriseURN + `:active","value":false}`):     "invalidPath",
		patchOps(`{"op":"replace","path":"` + enterpriseURN + `","value":{"active":false}}`): "invalidPath",
		patchOps(`{"op":"replace","value":{"` + enterpriseURN + `":{"Active":false}}}`):      "invalidPath",
		patchOps(`{"op":"replace","value":{"active":"no"}}`):                                 "invalidValue",
		patchOps(`{"op":"replace","value":[{"active":false}]}`):                              "invalidValue",
		patchOps(`{"op":"replace","value":false}`):                                           "invalidValue",
		patchOps(`{"op":"replace"}`):                                                         "invalidValue",
		patchOps(`{"op":"remove","path":"active"}`):                                          "mutability",
		patchOps(`{"op":"remove","path":"userName"}`):                                        "mutability",
		patchOps(`{"op":"remove"}`):                                                          "noTarget",
		patchOps(`{"op":"remove","value":{"active":false}}`):                                 "noTarget",
		patchOps(`{"op":"set","path":"active","value":false}`):                               "invalidSyntax",
		patchOps(): "invalidSyntax",
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"]}`:                                   "invalidSyntax",
		strings.TrimSuffix(patchOps(`{"op":"add","path":"title","value":"x"}`), "}") + `,"active":false}`: "invalidSyntax",
		strings.TrimSuffix(userBody(cascadeExt, emailA, true), "}") + `,"Operations":[]}`:                 "invalidSyntax",
		`{"schemas":["` + userURN + `"],"externalId":"` + cascadeExt + `","userName":"x","active":null}`:  "invalidValue",
		patchOps(`{"op":"replace","path":"userName","value":""}`):                                         "invalidValue",
		patchOps(`{"op":"replace","path":"userName","value":"` + strings.Repeat("a", 257) + `"}`):         "invalidValue",
		patchOps(`{"op":"replace","path":"externalId","value":null}`):                                     "invalidValue",
		patchOps(`{"op":"replace","path":"urn:example:active[type eq 1].value","value":false}`):           "invalidPath",
		patchOps(`{"op":"replace","path":"` + enterpriseURN + `.active","value":false}`):                  "invalidPath",
		patchOps(`{"op":"replace","path":"urn:example:params:active now","value":false}`):                 "invalidPath",
		strings.TrimSuffix(patchOps(`{"op":"add","path":"title","value":"x"}`), "}") + `,"userName":"x"}`: "invalidSyntax",
	} {
		f := newPatchFixture(t)
		status, answer := f.patch(t, body)
		if status != http.StatusBadRequest || !strings.Contains(answer, `"invalid request: `+keyword+`"`) {
			t.Errorf("%s was not refused with %s: %d %s", body, keyword, status, answer)
		}
		f.wantUntouched(t, tenantA, f.a, body)
		if f.records() != 0 || f.starter.count() != 0 {
			t.Errorf("%s was refused and still deprovisioned", body)
		}
	}
}

// TestPatchLeavesOutWhatIsNotKept: an attribute the server does not store is 200 and changes nothing, so a sync does
// not stop on it.
func TestPatchLeavesOutWhatIsNotKept(t *testing.T) {
	f := newPatchFixture(t)
	for _, op := range []string{
		`{"op":"replace","path":"title","value":"Engineer"}`,
		`{"op":"add","path":"name.givenName","value":"Ruth"}`,
		`{"op":"replace","path":"emails[type eq \"work\"].value","value":"ruth@example.invalid"}`,
		`{"op":"replace","path":"roles[active eq true].value","value":"reader"}`,
		`{"op":"add","path":"` + enterpriseURN + `:department","value":"Research"}`,
		`{"op":"replace","value":{"title":"Engineer","name.familyName":"Placeholder","` + enterpriseURN + `":{"manager":{"value":"1"}}}}`,
		`{"op":"replace","value":{"urn:example:params:1.0":{"level":1}}}`,
		`{"op":"replace","value":{}}`,
		`{"op":"remove","path":"nickName"}`,
		`{"op":"replace","path":"cost$Center","value":"1"}`,
		`{"op":"add","value":{"cost$Center":"1","name.given$Name":"Ruth"}}`,
	} {
		if status, answer := f.patch(t, patchOps(op)); status != http.StatusOK || !strings.Contains(answer, `"active":true`) {
			t.Errorf("%s stopped the sync: %d %s", op, status, answer)
		}
		f.wantUntouched(t, tenantA, f.a, op)
	}
}

// TestSyncReadsTextBooleans: "False" and "True" are booleans on every route; other text is refused.
func TestSyncReadsTextBooleans(t *testing.T) {
	user := func(external, active string) []byte {
		return []byte(strings.Replace(userBody(external, emailA, true), `"active":true`, `"active":`+active, 1))
	}
	f := newPatchFixture(t)
	for _, step := range []struct {
		method, body, want string
	}{
		{http.MethodPatch, patchOps(`{"op":"replace","path":"active","value":"False"}`), "false"},
		{http.MethodPatch, patchOps(`{"op":"replace","path":"active","value":"True"}`), "true"},
		{http.MethodPut, string(user(cascadeExt, `"False"`)), "false"},
		{http.MethodPut, string(user(cascadeExt, `"true"`)), "true"},
		{http.MethodPatch, string(user(cascadeExt, `"FALSE"`)), "false"},
	} {
		resp := f.do(t, step.method, "/scim/v2/Users/"+f.a, tokenA, []byte(step.body), "")
		if answer := readBody(t, resp); resp.StatusCode != http.StatusOK || boolText(f.entry(t, tenantA, f.a).Active) != step.want {
			t.Fatalf("%s %s did not set active to %s: %d %s", step.method, step.body, step.want, resp.StatusCode, answer)
		}
	}
	resp := f.do(t, http.MethodPost, "/scim/v2/Users", tokenA, user("00u1text01", `"False"`), "")
	if answer := readBody(t, resp); resp.StatusCode != http.StatusCreated || !strings.Contains(string(answer), `"active":false`) {
		t.Fatalf("a user created with the text False: %d %s", resp.StatusCode, answer)
	}
	assertError(t, f.do(t, http.MethodPut, "/scim/v2/Users/"+f.b, tokenB, user(cascadeExt, `"no"`), ""), http.StatusBadRequest)
	f.wantUntouched(t, tenantB, f.b, "a refused PUT")
}

// TestPatchIsAllOrNothing: operations count in their order, and one that is refused leaves the others undone.
func TestPatchIsAllOrNothing(t *testing.T) {
	const off, on = `{"op":"replace","value":{"active":false}}`, `{"op":"replace","path":"active","value":true}`
	for _, ops := range [][]string{
		{off, `{"op":"replace","path":"active","value":"no"}`},
		{`{"op":"replace","path":"userName","value":"new@example.invalid"}`, `{"op":"remove","path":"active"}`},
		{`{"op":"replace","value":{"active":false,"userName":7}}`},
	} {
		f := newPatchFixture(t)
		if status, answer := f.patch(t, patchOps(ops...)); status != http.StatusBadRequest {
			t.Errorf("%v was applied in part: %d %s", ops, status, answer)
		}
		f.wantUntouched(t, tenantA, f.a, strings.Join(ops, ","))
	}
	f := newPatchFixture(t)
	if status, answer := f.patch(t, patchOps(off, on)); status != http.StatusOK || !strings.Contains(answer, `"active":true`) {
		t.Fatalf("off, then on: %d %s", status, answer)
	}
	f.wantUntouched(t, tenantA, f.a, "off, then on")
	if status, answer := f.patch(t, patchOps(on, off)); status != http.StatusOK || f.entry(t, tenantA, f.a).Active {
		t.Fatalf("on, then off left the person active: %d %s", status, answer)
	}
}

// TestPatchStoresTheNamesItKeeps: a new user name and external id are stored, with and without a path. An external id
// another person of the tenant holds is 409; the same one in another tenant is no conflict.
func TestPatchStoresTheNamesItKeeps(t *testing.T) {
	for name, body := range map[string]string{
		"without a path": patchOps(`{"op":"replace","value":{"username":"new@example.invalid","externalId":"00u1new01"}}`),
		"by path": patchOps(`{"op":"replace","path":"`+userURN+`:userName","value":"new@example.invalid"}`,
			`{"op":"add","path":"externalID","value":"00u1new01"}`),
		"whole user": userBody("00u1new01", "new@example.invalid", true),
	} {
		f := newPatchFixture(t)
		createUser(t, f.harness, tokenA, "00u1taken01", true)
		createUser(t, f.harness, tokenB, "00u1new01", true)
		assertError(t, f.do(t, http.MethodPatch, "/scim/v2/Users/"+f.a, tokenA, []byte(strings.ReplaceAll(body, "00u1new01", "00u1taken01")), ""), http.StatusConflict)
		f.wantUntouched(t, tenantA, f.a, "a conflict")
		status, answer := f.patch(t, body)
		var got struct{ UserName, ExternalID string }
		if err := json.Unmarshal([]byte(answer), &got); err != nil {
			t.Fatal(err)
		}
		p := f.entry(t, tenantA, f.a)
		if status != http.StatusOK || p.UserName != "new@example.invalid" || p.ExternalID != "00u1new01" || got.UserName != p.UserName || got.ExternalID != p.ExternalID || !p.Active {
			t.Errorf("%s: the names were not stored: %d %s, entry %+v", name, status, answer, p)
		}
		f.wantUntouched(t, tenantB, f.b, name)
	}
}

// TestGroupChangesAreRefused: a group's members cannot be changed. PATCH and PUT say so (405) and change nothing.
func TestGroupChangesAreRefused(t *testing.T) {
	f := newPatchFixture(t)
	resp := f.do(t, http.MethodPost, "/scim/v2/Groups", tokenA, []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"g1","displayName":"Approvers","members":[{"value":"`+f.a+`"}]}`), "")
	var group struct{ ID string }
	if err := json.Unmarshal(readBody(t, resp), &group); err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("group: %d %v", resp.StatusCode, err)
	}
	for _, token := range []string{tokenA, tokenB} {
		for _, method := range []string{http.MethodPatch, http.MethodPut} {
			resp := f.do(t, method, "/scim/v2/Groups/"+group.ID, token, []byte(patchOps(`{"op":"remove","path":"members"}`)), "")
			if readBody(t, resp); resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s of a group's members answered %d, want 405", method, resp.StatusCode)
			}
		}
	}
	if p := f.entry(t, tenantA, group.ID); len(p.Members) != 1 || p.Members[0] != f.a {
		t.Fatalf("members = %v", p.Members)
	}
}
