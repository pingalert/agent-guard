package scim_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const (
	namedLogin  = "ruth@corp.example"
	patchPrefix = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":`
)

// namedUser is a User body with the extra members, each written ",...".
func namedUser(externalID, login, extra string) []byte {
	return []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"` + externalID + `","userName":"` + login + `"` + extra + `}`)
}

// syncNamed sends one request and returns the entry it left.
func syncNamed(t *testing.T, h *harness, method, id string, body []byte) scim.Principal {
	t.Helper()
	path := "/scim/v2/Users"
	if id != "" {
		path += "/" + id
	}
	resp := h.do(t, method, path, tokenA, body, "")
	raw := readBody(t, resp)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		t.Fatalf("%s %s: %d %s", method, body, resp.StatusCode, raw)
	}
	var doc struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	p, err := h.store.Get(context.Background(), tenantA, doc.ID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSyncStoresTheProvidersName: the first real name of displayName, name.formatted and the name parts is stored; a
// login never is, and a name of the wrong type fails no sync.
func TestSyncStoresTheProvidersName(t *testing.T) {
	for extra, want := range map[string]string{
		`,"displayName":"Ruth Placeholder","name":{"formatted":"R. Placeholder"}`:  "Ruth Placeholder",
		`,"displayName":"ruth@corp.example","name":{"formatted":"R. Placeholder"}`: "R. Placeholder",
		`,"name":{"givenName":"Ruth","familyName":"Placeholder"}`:                  "Ruth Placeholder",
		`,"name":{"givenName":"Ruth"}`:                                             "Ruth",
		`,"displayName":"other.login@corp.example"`:                                "",
		`,"displayName":7,"name":"Ruth"`:                                           "",
		``:                                                                         "",
	} {
		if p := syncNamed(t, newHarness(t, true), http.MethodPost, "", namedUser("subject-1", namedLogin, extra)); p.DisplayName != want || p.UserName != namedLogin {
			t.Errorf("a user synced with %s is stored as %q (%s), want %q", extra, p.DisplayName, p.UserName, want)
		}
	}
}

// TestSyncRepairsAndKeepsNames: the next sync replaces a stored login, also after the login changed; a sync without a
// name keeps the real one; a rename follows; an entry that passes to another person does not keep the name.
func TestSyncRepairsAndKeepsNames(t *testing.T) {
	h := newHarness(t, true)
	const id = "01900000-0000-7000-8000-00000000d001"
	old := scim.Principal{ID: id, TenantID: tenantA, ExternalID: "subject-1", Kind: "user", UserName: "ruth", DisplayName: "ruth", Active: true}
	if err := h.store.Create(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ method, body, want string }{
		{http.MethodPut, string(namedUser("subject-1", "ruth.new", "")), ""},
		{http.MethodPut, string(namedUser("subject-1", "ruth.new", `,"displayName":"Ruth Placeholder"`)), "Ruth Placeholder"},
		{http.MethodPut, string(namedUser("subject-1", "ruth.new", "")), "Ruth Placeholder"},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","path":"displayName","value":"Ruth Renamed"}]}`, "Ruth Renamed"},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","path":"displayName","value":"ruth.new"}]}`, "Ruth Renamed"},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","path":"active","value":true}]}`, "Ruth Renamed"},
		{http.MethodPatch, string(namedUser("subject-1", "ruth.new", `,"displayName":"Ruth Placeholder"`)), "Ruth Placeholder"},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","value":{"displayName":"Ruth Again"}}]}`, "Ruth Again"},
		{http.MethodPatch, patchPrefix + `[{"op":"Replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:DisplayName","value":"Ruth Urn"}]}`, "Ruth Urn"},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","path":"displayName","value":7}]}`, "Ruth Urn"},
		{http.MethodPatch, patchPrefix + `[{"op":"remove","path":"displayName"}]}`, "Ruth Urn"},
		{http.MethodPatch, patchPrefix + `[{"op":"remove","path":"displayName","value":"Ruth Removed"}]}`, "Ruth Urn"},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","path":"title","value":"Placeholder"}]}`, "Ruth Urn"},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","value":{"userName":"Ruth Urn"}}]}`, ""}, // the login is the name now
		{http.MethodPatch, patchPrefix + `[{"op":"replace","value":{"displayName":"Ruth Last","active":false}}]}`, "Ruth Last"},
		{http.MethodPut, string(namedUser("subject-1", "ruth.new", `,"displayName":"Ruth Gone","active":false`)), "Ruth Gone"},
		// A copy of the user name that the same request replaces is a login, not a name.
		{http.MethodPatch, patchPrefix + `[{"op":"replace","value":{"displayName":"ruth.new","userName":"ruth.third"}}]}`, "Ruth Gone"},
		{http.MethodPut, string(namedUser("subject-1", "ruth.fourth", `,"displayName":"ruth.third"`)), "Ruth Gone"},
		// One of the two ids alone is a correction, also with the user name in another case.
		{http.MethodPut, string(namedUser("subject-2", "Ruth.Fourth", "")), "Ruth Gone"},
		// Both are another person: their name, or none.
		{http.MethodPut, string(namedUser("subject-3", "sam@corp.example", `,"displayName":"sam@corp.example"`)), ""},
		{http.MethodPut, string(namedUser("subject-3", "sam@corp.example", `,"displayName":"Sam Placeholder"`)), "Sam Placeholder"},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","value":{"externalId":"subject-4","userName":"zoe@corp.example"}}]}`, ""},
		{http.MethodPatch, patchPrefix + `[{"op":"replace","value":{"externalId":"subject-5","userName":"lee@corp.example","displayName":"Lee Placeholder"}}]}`, "Lee Placeholder"},
	} {
		if p := syncNamed(t, h, step.method, id, []byte(step.body)); p.DisplayName != step.want {
			t.Fatalf("after %s %s the name is %q, want %q", step.method, step.body, p.DisplayName, step.want)
		}
	}
}

// TestReprovisionKeepsTheName: a user who comes back under the same external id keeps their name, or takes the new
// one, never the login.
func TestReprovisionKeepsTheName(t *testing.T) {
	h := newHarness(t, true)
	p := syncNamed(t, h, http.MethodPost, "", namedUser("subject-1", namedLogin, `,"displayName":"Ruth Placeholder"`))
	for _, c := range []struct{ extra, want string }{
		{"", "Ruth Placeholder"}, {`,"displayName":"Ruth Returned"`, "Ruth Returned"}, {`,"displayName":"ruth@corp.example"`, "Ruth Returned"},
	} {
		if resp := h.do(t, http.MethodDelete, "/scim/v2/Users/"+p.ID, tokenA, nil, ""); resp.StatusCode >= 300 {
			t.Fatalf("delete: %d", resp.StatusCode)
		}
		if again := syncNamed(t, h, http.MethodPost, "", namedUser("subject-1", namedLogin, c.extra)); again.ID != p.ID || again.DisplayName != c.want {
			t.Fatalf("provisioned again as %q (same entry: %v), want %q", again.DisplayName, again.ID == p.ID, c.want)
		}
	}
}

// TestNameChangeEndsNoSession: a new display name is stored for the bearer's tenant only and signs nobody out: no
// session is searched for, and access does not depend on a name.
func TestNameChangeEndsNoSession(t *testing.T) {
	h := newHarness(t, true)
	p := syncNamed(t, h, http.MethodPost, "", namedUser("subject-1", namedLogin, `,"displayName":"Ruth Placeholder"`))
	const login = "01900000-0000-7000-8000-00000000d0a1"
	h.revoker.signIn(tenantA, login, "subject-1", namedLogin)
	h.revoker.fail = true // a search would answer 503
	rename := []byte(patchPrefix + `[{"op":"replace","path":"displayName","value":"Ruth Renamed"}]}`)
	if resp := h.do(t, http.MethodPatch, "/scim/v2/Users/"+p.ID, tokenB, rename, ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("another tenant's rename: %d, want 404", resp.StatusCode)
	}
	if got, err := h.store.Get(context.Background(), tenantA, p.ID); err != nil || got.DisplayName != "Ruth Placeholder" {
		t.Fatalf("another tenant renamed the person to %q (%v)", got.DisplayName, err)
	}
	if got := syncNamed(t, h, http.MethodPatch, p.ID, rename); got.DisplayName != "Ruth Renamed" || !got.Active {
		t.Fatalf("the person is now %+v, want Ruth Renamed and active", got)
	}
	if n := h.revoker.count(tenantA, login); n != 1 {
		t.Fatalf("%d sessions are live after a new display name, want 1", n)
	}
}

// TestNewNameIsNotWrittenBack: a request that read the person before another one stored a new name is refused with 503 and
// stores nothing, so a name that was answered 200 stays; the repeated request succeeds and keeps it. The other tenant's
// person of the same external id is not touched.
func TestNewNameIsNotWrittenBack(t *testing.T) {
	f, store := newStepFixture(t)
	rename := patchPrefix + `[{"op":"replace","path":"displayName","value":"Dana Renamed"}]}`
	login := patchPrefix + `[{"op":"replace","path":"userName","value":"dana.next@corp.example"}]}`
	before := f.entry(t, tenantB, f.b)
	store.afterGet = func() {
		if status, answer := f.send(t, http.MethodPatch, "/scim/v2/Users/"+f.a, tokenA, rename); status != http.StatusOK {
			t.Errorf("the new name: %d %s", status, answer)
		}
	}
	if status, answer := f.send(t, http.MethodPatch, "/scim/v2/Users/"+f.a, tokenA, login); status != http.StatusServiceUnavailable {
		t.Errorf("a request that read the old name: %d %s, want 503", status, answer)
	}
	if p := f.entry(t, tenantA, f.a); p.DisplayName != "Dana Renamed" {
		t.Fatalf("the name is %q after the stale request, want Dana Renamed", p.DisplayName)
	}
	if status, answer := f.send(t, http.MethodPatch, "/scim/v2/Users/"+f.a, tokenA, login); status != http.StatusOK {
		t.Errorf("the repeated request: %d %s", status, answer)
	}
	if p := f.entry(t, tenantA, f.a); p.DisplayName != "Dana Renamed" || p.UserName != "dana.next@corp.example" {
		t.Fatalf("after the repeated request: %+v", p)
	}
	if after := f.entry(t, tenantB, f.b); after.DisplayName != before.DisplayName || after.UserName != before.UserName {
		t.Fatalf("tenant B's person changed from %+v to %+v", before, after)
	}
}
