package scim_test

// a deprovision of a user revokes the user's login sessions beside the SCIM
// id's, records the login principal and the summed count, and starts the cascade after the
// audit (on every replay and on the revive path too). Groups get none of this.

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
)

const (
	loginL     = "01999999-0000-7000-8000-0000000000d1"
	cascadeExt = "00u1cascade01"
)

// fakeLogins is a LoginResolver over a map of external id to login principal id.
type fakeLogins struct {
	mu     sync.Mutex
	byExt  map[string]string
	fail   bool
	lookup []string
	// unclear is what is left to an operator for "<tenant>/<entry>".
	unclear map[string][]string
}

func (f *fakeLogins) LoginPrincipal(_ context.Context, tenantID, externalID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookup = append(f.lookup, tenantID+"/"+externalID)
	if f.fail {
		return "", errors.New("session store unavailable")
	}
	return f.byExt[externalID], nil
}

// EntryLogins is the logins of externalIDs in their order, and unclear for every entry.
func (f *fakeLogins) EntryLogins(ctx context.Context, tenantID, entryID string, externalIDs []string) (scim.EntryLogins, error) {
	logins := scim.EntryLogins{Unclear: f.unclear[tenantID+"/"+entryID]}
	for _, externalID := range externalIDs {
		id, err := f.LoginPrincipal(ctx, tenantID, externalID)
		if err != nil {
			return scim.EntryLogins{}, err
		}
		if id != "" {
			logins.Theirs = append(logins.Theirs, id)
		}
	}
	return logins, nil
}

// firstLogin is the record's first login, or "".
func firstLogin(rec scim.AuditRecord) string {
	if len(rec.Logins.Theirs) == 0 {
		return ""
	}
	return rec.Logins.Theirs[0]
}

func (f *fakeLogins) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.lookup)
}

// fakeStarter is a CascadeStarter that records its starts.
type fakeStarter struct {
	mu     sync.Mutex
	fail   bool
	starts []string
}

func (f *fakeStarter) StartCascade(_ context.Context, tenantID, principalID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, tenantID+"/"+principalID)
	if f.fail {
		return errors.New("temporal unavailable")
	}
	return nil
}

func (f *fakeStarter) setFail(v bool) {
	f.mu.Lock()
	f.fail = v
	f.mu.Unlock()
}

func (f *fakeStarter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.starts)
}

// perPrincipalRevoker is the fake revoker with a switch that keeps one principal's sessions from ending, and a count of
// its searches.
type perPrincipalRevoker struct {
	inner   *fakeRevoker
	mu      sync.Mutex
	failFor map[string]bool
	calls   int
	// during, when set, runs once inside the next search.
	during func()
}

func (r *perPrincipalRevoker) Find(ctx context.Context, tenantID string, match func(scim.LiveSession) bool) ([]scim.LiveSession, error) {
	r.mu.Lock()
	r.calls++
	during := r.during
	r.during = nil
	r.mu.Unlock()
	if during != nil {
		during()
	}
	return r.inner.Find(ctx, tenantID, match)
}

func (r *perPrincipalRevoker) End(ctx context.Context, tenantID string, sessions []scim.LiveSession) (int, error) {
	ended := 0
	for _, s := range sessions {
		r.mu.Lock()
		fail := r.failFor[s.PrincipalID]
		r.mu.Unlock()
		if fail {
			return ended, errors.New("session store unavailable")
		}
		n, err := r.inner.End(ctx, tenantID, []scim.LiveSession{s})
		if err != nil {
			return ended, err
		}
		ended += n
	}
	return ended, nil
}

func (r *perPrincipalRevoker) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

type cascadeHarness struct {
	*harness
	logins  *fakeLogins
	starter *fakeStarter
	revoke  *perPrincipalRevoker
}

// newCascadeHarness is newHarness with a login resolver and a cascade starter (either may be
// left nil, as control-api does without an OIDC issuer or without Temporal).
func newCascadeHarness(t *testing.T, withLogins, withStarter bool) *cascadeHarness {
	t.Helper()
	store := scim.NewMemoryStore()
	inner := &fakeRevoker{}
	revoke := &perPrincipalRevoker{inner: inner, failFor: map[string]bool{}}
	audit := &auditLog{}
	logs := &spyLog{}
	metrics := &spyMetrics{}
	provider := &countingSecrets{inner: secrets.NewLocalStub(map[string][]byte{
		scim.BearerSecretName(tokenA): []byte(tenantA),
		scim.BearerSecretName(tokenB): []byte(tenantB),
	})}
	c := &cascadeHarness{revoke: revoke}
	deps := scim.Deps{Secrets: provider, Store: store, Sessions: revoke, Audit: audit, Metrics: metrics, Log: logs}
	if withLogins {
		c.logins = &fakeLogins{byExt: map[string]string{cascadeExt: loginL}}
		deps.Logins = c.logins
	}
	if withStarter {
		c.starter = &fakeStarter{}
		deps.Cascade = c.starter
	}
	handler := scim.NewHandler(scim.Config{Enabled: true, Environment: "staging", IssuerName: "staging"}, deps)
	c.harness = &harness{handler: handler, store: store, revoker: inner, audit: audit, logs: logs, metrics: metrics, secrets: provider}
	return c
}

func (c *cascadeHarness) lastRecord(t *testing.T) scim.AuditRecord {
	t.Helper()
	c.audit.mu.Lock()
	defer c.audit.mu.Unlock()
	if len(c.audit.recs) == 0 {
		t.Fatal("no audit record")
	}
	return c.audit.recs[len(c.audit.recs)-1]
}

func (c *cascadeHarness) records() int {
	c.audit.mu.Lock()
	defer c.audit.mu.Unlock()
	return len(c.audit.recs)
}

func (c *cascadeHarness) deleteUser(t *testing.T, id string) int {
	t.Helper()
	resp := c.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("delete = %d %s", resp.StatusCode, body)
	}
	return resp.StatusCode
}

func (c *cascadeHarness) principal(t *testing.T, id string) scim.Principal {
	t.Helper()
	p, err := c.store.Get(context.Background(), tenantA, id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDeprovisionRevokesLoginSessions (F2, F3): the user's login sessions go with the SCIM
// id's; the record carries the login id, User and the sum; no login, or no resolver, or no
// external id, revokes only the SCIM id's sessions and records "".
func TestDeprovisionRevokesLoginSessions(t *testing.T) {
	c := newCascadeHarness(t, true, true)
	id := createUser(t, c.harness, tokenA, cascadeExt, true)
	c.revoker.plant(tenantA, id, 2)
	c.revoker.plant(tenantA, loginL, 3)
	c.revoker.plant(tenantB, loginL, 1)
	if code := c.deleteUser(t, id); code != http.StatusNoContent {
		t.Fatalf("delete = %d", code)
	}
	if c.revoker.count(tenantA, id) != 0 || c.revoker.count(tenantA, loginL) != 0 {
		t.Fatalf("sessions left: scim %d login %d", c.revoker.count(tenantA, id), c.revoker.count(tenantA, loginL))
	}
	if c.revoker.count(tenantB, loginL) != 1 {
		t.Fatal("another tenant's session under the same login id was revoked")
	}
	rec := c.lastRecord(t)
	if firstLogin(rec) != loginL || !rec.User || rec.Revoked != 5 || rec.PrincipalID != id {
		t.Fatalf("audit record login %q user %v revoked %d principal %q", firstLogin(rec), rec.User, rec.Revoked, rec.PrincipalID)
	}

	// A user whose external id has no login: only the SCIM id's sessions, login "".
	other := createUser(t, c.harness, tokenA, "00u1nologin01", true)
	c.revoker.plant(tenantA, other, 1)
	before := c.revoke.callCount()
	if code := c.deleteUser(t, other); code != http.StatusNoContent {
		t.Fatalf("delete = %d", code)
	}
	if rec = c.lastRecord(t); firstLogin(rec) != "" || !rec.User || rec.Revoked != 1 {
		t.Fatalf("no-login record login %q user %v revoked %d", firstLogin(rec), rec.User, rec.Revoked)
	}
	if got := c.revoke.callCount() - before; got != 1 {
		t.Fatalf("no-login deprovision searched the sessions %d times, want 1", got)
	}

	// An empty external id: no lookup, login "".
	lookups := c.logins.calls()
	if err := c.store.Create(context.Background(), scim.Principal{ID: "01999999-0000-7000-8000-0000000000d2", TenantID: tenantA,
		Kind: "user", UserName: "no-external@example.invalid", Active: true}); err != nil {
		t.Fatal(err)
	}
	if code := c.deleteUser(t, "01999999-0000-7000-8000-0000000000d2"); code != http.StatusNoContent {
		t.Fatalf("delete = %d", code)
	}
	if c.logins.calls() != lookups || firstLogin(c.lastRecord(t)) != "" {
		t.Fatalf("empty external id looked up (%d -> %d) or recorded %q", lookups, c.logins.calls(), firstLogin(c.lastRecord(t)))
	}

	// No resolver (control-api without an OIDC issuer): login "".
	n := newCascadeHarness(t, false, true)
	nid := createUser(t, n.harness, tokenA, cascadeExt, true)
	n.revoker.plant(tenantA, loginL, 1)
	if code := n.deleteUser(t, nid); code != http.StatusNoContent {
		t.Fatalf("delete = %d", code)
	}
	if rec = n.lastRecord(t); firstLogin(rec) != "" || n.revoker.count(tenantA, loginL) != 1 {
		t.Fatalf("nil resolver recorded %q and left %d login sessions", firstLogin(rec), n.revoker.count(tenantA, loginL))
	}
}

// TestDeprovisionLoginLookupFailure (F4): a failed login lookup is 503 with the principal inactive, so that the login gate
// refuses its sessions, and no audit, no revoke and no start.
func TestDeprovisionLoginLookupFailure(t *testing.T) {
	c := newCascadeHarness(t, true, true)
	id := createUser(t, c.harness, tokenA, cascadeExt, true)
	c.revoker.plant(tenantA, id, 1)
	c.logins.fail = true
	resp := c.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
	assertError(t, resp, http.StatusServiceUnavailable)
	if p := c.principal(t, id); p.Active || p.Audited {
		t.Fatalf("after a lookup failure the entry is %+v, want it inactive and not audited", p)
	}
	if c.records() != 0 || c.revoke.callCount() != 0 || c.starter.count() != 0 || c.revoker.count(tenantA, id) != 1 {
		t.Fatalf("lookup failure: audits %d revokes %d starts %d", c.records(), c.revoke.callCount(), c.starter.count())
	}
}

// TestDeprovisionLoginRevokeFailure (F4): a failed login-session revoke is 503 with the
// principal inactive, no audit and no start.
func TestDeprovisionLoginRevokeFailure(t *testing.T) {
	c := newCascadeHarness(t, true, true)
	id := createUser(t, c.harness, tokenA, cascadeExt, true)
	c.revoker.plant(tenantA, loginL, 2)
	c.revoke.failFor[loginL] = true
	resp := c.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "")
	assertError(t, resp, http.StatusServiceUnavailable)
	if p := c.principal(t, id); p.Active || p.Audited {
		t.Fatalf("after a login revoke failure the entry is %+v, want it inactive and not audited", p)
	}
	if c.records() != 0 || c.starter.count() != 0 || c.revoker.count(tenantA, loginL) != 2 {
		t.Fatalf("login revoke failure: audits %d starts %d login sessions %d", c.records(), c.starter.count(), c.revoker.count(tenantA, loginL))
	}
}

// TestDeprovisionStartsCascade (F5): one start per committed deprovision, per replay and
// per revive of an unaudited principal; a starter failure is 503 after the audit, and the
// replay starts it; a nil starter starts nothing.
func TestDeprovisionStartsCascade(t *testing.T) {
	c := newCascadeHarness(t, true, true)
	id := createUser(t, c.harness, tokenA, cascadeExt, true)
	if code := c.deleteUser(t, id); code != http.StatusNoContent || c.starter.count() != 1 || c.starter.starts[0] != tenantA+"/"+id {
		t.Fatalf("delete = %d starts %v", code, c.starter.starts)
	}
	if code := c.deleteUser(t, id); code != http.StatusNoContent || c.starter.count() != 2 || c.starter.starts[1] != tenantA+"/"+id {
		t.Fatalf("replayed delete = %d starts %v", code, c.starter.starts)
	}
	patchID := createUser(t, c.harness, tokenA, "00u1cascadepatch01", true)
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	resp := c.do(t, http.MethodPatch, "/scim/v2/Users/"+patchID, tokenA, []byte(patch), "")
	if body := readBody(t, resp); resp.StatusCode != http.StatusOK || c.starter.count() != 3 || c.starter.starts[2] != tenantA+"/"+patchID {
		t.Fatalf("patch active=false = %d %s starts %v", resp.StatusCode, body, c.starter.starts)
	}

	// A starter failure: 503 with the principal disabled and audited; the replay starts it.
	failID := createUser(t, c.harness, tokenA, "00u1cascadefail01", true)
	c.starter.setFail(true)
	if code := c.deleteUser(t, failID); code != http.StatusServiceUnavailable {
		t.Fatalf("delete with a failing starter = %d", code)
	}
	if p := c.principal(t, failID); p.Active || !p.Audited {
		t.Fatalf("after a failed start: %+v", p)
	}
	c.starter.setFail(false)
	starts := c.starter.count()
	if code := c.deleteUser(t, failID); code != http.StatusNoContent || c.starter.count() != starts+1 {
		t.Fatalf("replay after a failed start = %d starts %d -> %d", code, starts, c.starter.count())
	}

	// The revive path: a PUT active=true of an inactive, unaudited principal completes the
	// deprovision (audit and start) before reactivating; a failing starter answers 503 once.
	for _, failing := range []bool{false, true} {
		reviveExt := "00u1cascaderevive01"
		if failing {
			reviveExt = "00u1cascaderevive02"
		}
		rid := createUser(t, c.harness, tokenA, reviveExt, true)
		c.audit.setFail(true)
		if code := c.deleteUser(t, rid); code != http.StatusServiceUnavailable {
			t.Fatalf("delete with a failing sink = %d", code)
		}
		c.audit.setFail(false)
		records, starts := c.records(), c.starter.count()
		c.starter.setFail(failing)
		put := c.do(t, http.MethodPut, "/scim/v2/Users/"+rid, tokenA, []byte(userBody(reviveExt, emailA, true)), "")
		putBody := readBody(t, put)
		if c.records() != records+1 || c.starter.count() != starts+1 || c.starter.starts[starts] != tenantA+"/"+rid {
			t.Fatalf("revive (failing %v): audits %d -> %d starts %v", failing, records, c.records(), c.starter.starts)
		}
		if !failing {
			if put.StatusCode != http.StatusOK || !c.principal(t, rid).Active {
				t.Fatalf("revive = %d %s", put.StatusCode, putBody)
			}
			continue
		}
		if put.StatusCode != http.StatusServiceUnavailable || c.principal(t, rid).Active {
			t.Fatalf("revive with a failing starter = %d %s", put.StatusCode, putBody)
		}
		c.starter.setFail(false)
		again := c.do(t, http.MethodPut, "/scim/v2/Users/"+rid, tokenA, []byte(userBody(reviveExt, emailA, true)), "")
		if body := readBody(t, again); again.StatusCode != http.StatusOK || !c.principal(t, rid).Active {
			t.Fatalf("revive retry = %d %s", again.StatusCode, body)
		}
	}

	// No starter (control-api without Temporal or a database): 204, nothing to start.
	n := newCascadeHarness(t, true, false)
	nid := createUser(t, n.harness, tokenA, cascadeExt, true)
	if code := n.deleteUser(t, nid); code != http.StatusNoContent {
		t.Fatalf("delete without a starter = %d", code)
	}
}

// TestDeprovisionGroupHasNoCascade (F9): a group deprovision resolves no login and starts no
// cascade, and its record has User false.
func TestDeprovisionGroupHasNoCascade(t *testing.T) {
	c := newCascadeHarness(t, true, true)
	const group = "01999999-0000-7000-8000-0000000000d3"
	if err := c.store.Create(context.Background(), scim.Principal{ID: group, TenantID: tenantA, Kind: "group",
		ExternalID: cascadeExt, DisplayName: "Recorded Engineering", Active: true}); err != nil {
		t.Fatal(err)
	}
	resp := c.do(t, http.MethodDelete, "/scim/v2/Groups/"+group, tokenA, nil, "")
	if body := readBody(t, resp); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("group delete = %d %s", resp.StatusCode, body)
	}
	if c.logins.calls() != 0 || c.starter.count() != 0 {
		t.Fatalf("group deprovision: lookups %d starts %d", c.logins.calls(), c.starter.count())
	}
	if rec := c.lastRecord(t); rec.User || firstLogin(rec) != "" {
		t.Fatalf("group record user %v login %q", rec.User, firstLogin(rec))
	}
	resp = c.do(t, http.MethodDelete, "/scim/v2/Groups/"+group, tokenA, nil, "")
	if body := readBody(t, resp); resp.StatusCode != http.StatusNoContent || c.starter.count() != 0 {
		t.Fatalf("replayed group delete = %d %s starts %d", resp.StatusCode, body, c.starter.count())
	}
}
