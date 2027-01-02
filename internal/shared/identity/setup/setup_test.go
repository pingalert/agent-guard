package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	tenantA   = "01890a5d-ac96-7a3e-8c4f-2b6d5e8f9a01"
	tenantB   = "01890a5d-ac96-7a3e-8c4f-2b6d5e8f9a02"
	adminP    = "01890a5d-ac96-7a3e-8c4f-2b6d5e8f9a11"
	requestID = "01890a5d-ac96-7a3e-8c4f-2b6d5e8f9a21"
	// Low-entropy placeholders.
	bootGroup = "placeholder-bootstrap-group"
	echoGroup = "placeholder-group-never-echoed"
	retryRef  = "placeholder-retry-one"
)

var bootAdmin = Actor{PrincipalID: adminP, Role: "admin", RequestID: requestID, IdempotencyKey: retryRef, BootstrapAdmin: true}

type fixture struct {
	mem      *rolemap.MemoryStore
	roles    *rolemap.Cache
	store    *MemoryStore
	licensed bool
	scim     bool // the install serves SCIM (default on in the fixture)
	h        http.Handler
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{mem: rolemap.NewMemoryStore(bootGroup), scim: true}
	f.roles = rolemap.NewCache(f.mem, bootGroup, rolemap.CacheTTL, nil)
	f.store = NewMemoryStore(f.roles)
	f.h = NewHandler(NewService(Config{Store: f.store, BootstrapGroup: bootGroup, Licensed: func() bool { return f.licensed },
		SCIMEnabled: func() bool { return f.scim }}))
	return f
}

func (f *fixture) do(t *testing.T, tenant string, actor *Actor, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	ctx := r.Context()
	if tenant != "" {
		var err error
		if ctx, err = tenancy.WithTenant(ctx, tenant); err != nil {
			t.Fatal(err)
		}
	}
	if actor != nil {
		ctx = WithActor(ctx, *actor)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r.WithContext(ctx))
	return w
}

type errorV1 struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	RequestID string   `json:"request_id"`
	Details   []string `json:"details"`
}

func wantError(t *testing.T, w *httptest.ResponseRecorder, status int, code string, details ...string) {
	t.Helper()
	var e errorV1
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != status || e.Code != code || e.RequestID == "" || e.Message == "" {
		t.Fatalf("got %d %s, want %d %s %v", w.Code, strings.TrimSpace(w.Body.String()), status, code, details)
	}
	if !slices.Equal(e.Details, details) {
		t.Fatalf("details %v, want %v (%s)", e.Details, details, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control %q on an error", w.Header().Get("Cache-Control"))
	}
}

func wantView(t *testing.T, w *httptest.ResponseRecorder) View {
	t.Helper()
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("got %d (Cache-Control %q): %s", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
	}
	var v View
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("view %s: %v", w.Body.String(), err)
	}
	return v
}

func wantSaved(t *testing.T, w *httptest.ResponseRecorder) Saved {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("save %d: %s", w.Code, w.Body.String())
	}
	var s Saved
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatalf("saved %s: %v", w.Body.String(), err)
	}
	return s
}

func mappingBody(groups map[string]string, base int64) string {
	raw, _ := json.Marshal(map[string]any{"document": map[string]any{"groups": groups}, "base_revision": base})
	return string(raw)
}

func goodGroups() map[string]string {
	return map[string]string{"platform-admins": "admin", "change-approvers": "change-approver", "ops": "operator"}
}

func (f *fixture) step(t *testing.T, step, status string) *httptest.ResponseRecorder {
	t.Helper()
	return f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/steps/"+step, `{"status":"`+status+`"}`)
}

// readyToFinish marks every step but finish and saves the first mapping (revision 1).
func (f *fixture) readyToFinish(t *testing.T) Saved {
	t.Helper()
	f.store.SCIMUsers[tenantA] = true
	for _, s := range [][2]string{{StepIdentity, StatusDone}, {StepSCIM, StatusDone}, {StepLicence, StatusSkipped}, {StepOptional, StatusSkipped}} {
		wantView(t, f.step(t, s[0], s[1]))
	}
	return wantSaved(t, f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(goodGroups(), 0)))
}

func stepStatus(v View, step string) string { return v.Steps[step].Status }

// TestSetupOpenByDefault: a tenant that never wrote setup is open with every step pending, nobody finished it, and
// the view says whether a bootstrap group is configured.
func TestSetupOpenByDefault(t *testing.T) {
	f := newFixture(t)
	v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", ""))
	if !v.Open || !v.BootstrapGroupConfigured || !v.SCIMEnabled || v.FinishedAt != nil || v.FinishedBy != nil || len(v.Steps) != len(Steps) {
		t.Fatalf("default view %+v", v)
	}
	for _, step := range Steps {
		if s := v.Steps[step]; s.Status != StatusPending || s.At != nil || s.By != nil {
			t.Fatalf("step %s = %+v, want pending", step, s)
		}
	}
	none := NewHandler(NewService(Config{Store: f.store}))
	r := httptest.NewRequest(http.MethodGet, "/v1/setup", nil)
	ctx, _ := tenancy.WithTenant(r.Context(), tenantA)
	w := httptest.NewRecorder()
	none.ServeHTTP(w, r.WithContext(WithActor(ctx, bootAdmin)))
	if v := wantView(t, w); v.BootstrapGroupConfigured || !v.Open {
		t.Fatalf("view without a bootstrap group %+v", v)
	}
}

// TestSetupRoutesRequireBootstrapAdmin: identity (401), then role (every non-admin role of rbac.Roles() and unknown
// roles: 403 on every route), then the bootstrap admin flag (403 on writes; an admin outside the group reads 200),
// then the Idempotency-Key (400), all before any query, path value, body or store is read.
func TestSetupRoutesRequireBootstrapAdmin(t *testing.T) {
	f := newFixture(t)
	f.store.Fail = errors.New("placeholder store down")
	writes := [][3]string{
		{http.MethodPost, "/v1/setup/steps/nope?x=1", "not json"},
		{http.MethodPut, "/v1/setup/role-mapping", "not json"},
		{http.MethodPost, "/v1/setup/finish", "not json"},
	}
	routes := append([][3]string{{http.MethodGet, "/v1/setup?x=1", ""}}, writes...)
	roles := []string{"", "superuser", "Admin"}
	for _, role := range rbac.Roles() {
		if role != "admin" {
			roles = append(roles, role)
		}
	}
	for _, role := range roles {
		actor := Actor{PrincipalID: adminP, Role: role, RequestID: requestID, IdempotencyKey: retryRef, BootstrapAdmin: true}
		for _, r := range routes {
			wantError(t, f.do(t, tenantA, &actor, r[0], r[1], r[2]), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
		}
	}
	for _, r := range routes {
		wantError(t, f.do(t, "", &bootAdmin, r[0], r[1], r[2]), http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED")
		wantError(t, f.do(t, tenantA, nil, r[0], r[1], r[2]), http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED")
	}
	plainAdmin := bootAdmin
	plainAdmin.BootstrapAdmin = false
	for _, r := range writes {
		wantError(t, f.do(t, tenantA, &plainAdmin, r[0], r[1], r[2]), http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED")
	}
	for _, key := range []string{"", "has space", "placeholder-token-key", strings.Repeat("k", 257)} {
		keyed := bootAdmin
		keyed.IdempotencyKey = key
		for _, r := range writes {
			wantError(t, f.do(t, tenantA, &keyed, r[0], r[1], r[2]), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
		}
	}
	// A well-formed write with a bad key is refused before the (failing) store is reached.
	for _, key := range []string{"", "placeholder-secret-key"} {
		keyed := bootAdmin
		keyed.IdempotencyKey = key
		if w := f.do(t, tenantA, &keyed, http.MethodPost, "/v1/setup/steps/optional", `{"status":"done"}`); w.Code != http.StatusBadRequest {
			t.Fatalf("bad Idempotency-Key %q answered %d", key, w.Code)
		}
	}
	f.store.Fail = nil
	long := bootAdmin
	long.IdempotencyKey = strings.Repeat("k", 256) // the edge: 256 accepted, 257 refused above
	if v := wantView(t, f.do(t, tenantA, &long, http.MethodPost, "/v1/setup/steps/optional", `{"status":"skipped"}`)); stepStatus(v, StepOptional) != StatusSkipped {
		t.Fatalf("256-character key %+v", v.Steps)
	}
	wantView(t, f.do(t, tenantA, &plainAdmin, http.MethodGet, "/v1/setup", ""))
	wantError(t, f.do(t, tenantA, &plainAdmin, http.MethodGet, "/v1/setup?x=1", ""), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	if v := wantView(t, f.step(t, StepOptional, StatusDone)); stepStatus(v, StepOptional) != StatusDone {
		t.Fatalf("bootstrap admin write refused: %+v", v)
	}
}

// TestScimStepNeedsAUser: scim is done only once SCIM provisioned a user of the tenant, and is never skipped.
func TestScimStepNeedsAUser(t *testing.T) {
	f := newFixture(t)
	wantError(t, f.step(t, StepSCIM, StatusDone), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonNotReady)
	f.store.SCIMUsers[tenantB] = true
	wantError(t, f.step(t, StepSCIM, StatusDone), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonNotReady)
	wantError(t, f.step(t, StepSCIM, StatusSkipped), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonNotSkippable)
	f.store.SCIMUsers[tenantA] = true
	v := wantView(t, f.step(t, StepSCIM, StatusDone))
	if s := v.Steps[StepSCIM]; s.Status != StatusDone || s.At == nil || s.By == nil || *s.By != adminP {
		t.Fatalf("scim step %+v", s)
	}
}

// TestMarkStepRules: identity is never skipped; role_mapping is done only by the save; an unknown step is 404; a
// status other than done or skipped is 400; a write that changes a step writes one audit row, one that changes nothing
// writes none.
func TestMarkStepRules(t *testing.T) {
	f := newFixture(t)
	wantError(t, f.step(t, StepIdentity, StatusSkipped), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonNotSkippable)
	for _, status := range []string{StatusDone, StatusSkipped} {
		wantError(t, f.step(t, StepRoleMapping, status), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonNeedsSave)
	}
	wantError(t, f.step(t, "nope", StatusDone), http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND")
	for _, body := range []string{`{"status":"pending"}`, `{"status":"DONE"}`, `{}`, `{"status":"done","x":1}`, `{"status":"done"} {}`} {
		wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/steps/identity", body), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	}
	if n := len(f.store.Audits()); n != 0 {
		t.Fatalf("%d audit rows after refusals", n)
	}
	if v := wantView(t, f.step(t, StepIdentity, StatusDone)); stepStatus(v, StepIdentity) != StatusDone {
		t.Fatalf("identity %+v", v.Steps)
	}
	wantView(t, f.step(t, StepIdentity, StatusDone))
	wantView(t, f.step(t, StepOptional, StatusSkipped))
	audits := f.store.Audits()
	if len(audits) != 2 || audits[0].Action != ActionStep || audits[0].Payload["step"] != StepIdentity || audits[0].Payload["status"] != StatusDone ||
		audits[1].Payload["step"] != StepOptional || audits[1].Payload["status"] != StatusSkipped || strings.Contains(audits[0].Actor, adminP) {
		t.Fatalf("audit rows %+v", audits)
	}
}

// TestFinishRequiresMandatorySteps: finish needs identity, scim and role_mapping done and licence and optional done
// or skipped; otherwise 412 setup_incomplete naming each missing step in order. A finish records the finisher and
// one audit row; a second finish is 409 setup_finished.
func TestFinishRequiresMandatorySteps(t *testing.T) {
	f := newFixture(t)
	finish := func() *httptest.ResponseRecorder {
		return f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", "")
	}
	wantError(t, finish(), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonIncomplete,
		"step:identity", "step:scim", "step:role_mapping", "step:licence", "step:optional")
	f.store.SCIMUsers[tenantA] = true
	wantView(t, f.step(t, StepIdentity, StatusDone))
	wantView(t, f.step(t, StepOptional, StatusSkipped))
	wantError(t, finish(), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonIncomplete,
		"step:scim", "step:role_mapping", "step:licence")
	wantView(t, f.step(t, StepSCIM, StatusDone))
	wantView(t, f.step(t, StepLicence, StatusSkipped))
	wantError(t, finish(), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonIncomplete, "step:role_mapping")
	if v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", "")); !v.Open {
		t.Fatal("refused finish closed setup")
	}
	wantSaved(t, f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(goodGroups(), 0)))
	before := len(f.store.Audits())
	v := wantView(t, finish())
	if v.Open || v.FinishedAt == nil || v.FinishedBy == nil || *v.FinishedBy != adminP {
		t.Fatalf("finished view %+v", v)
	}
	audits := f.store.Audits()
	if len(audits) != before+1 || audits[before].Action != ActionFinish || audits[before].Payload[StepLicence] != StatusSkipped ||
		audits[before].Payload[StepRoleMapping] != StatusDone {
		t.Fatalf("finish audit %+v", audits[before:])
	}
	wantError(t, finish(), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", ReasonFinished)
	if len(f.store.Audits()) != before+1 {
		t.Fatal("a refused finish was audited")
	}
}

// TestSetupRoleMappingRefusedAfterFinish (Review Focus 3): after finish the setup-only save answers 409
// setup_finished forever, the replay of the earlier save with its Idempotency-Key included, before the document is
// judged, and writes nothing; every other setup write is 409 too.
func TestSetupRoleMappingRefusedAfterFinish(t *testing.T) {
	f := newFixture(t)
	saved := f.readyToFinish(t)
	if saved.Revision != 1 {
		t.Fatalf("first save revision %d", saved.Revision)
	}
	wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", ""))
	audits := len(f.store.Audits())
	replays := []string{
		mappingBody(goodGroups(), 0),
		mappingBody(goodGroups(), 1),
		mappingBody(map[string]string{"ops": "operator"}, 1),
		mappingBody(map[string]string{bootGroup: "admin"}, 1),
	}
	for _, body := range replays {
		wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", body), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", ReasonFinished)
	}
	wantError(t, f.step(t, StepOptional, StatusDone), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", ReasonFinished)
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", "{}"), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", ReasonFinished)
	latest, found, err := f.mem.Latest(context.Background(), tenantA)
	if err != nil || !found || latest.Revision != 1 || latest.Source != rolemap.SourceSetup {
		t.Fatalf("latest after refused saves %+v %v %v", latest, found, err)
	}
	if len(f.store.Audits()) != audits {
		t.Fatal("a refused write after finish was audited")
	}
	if v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", "")); v.Open {
		t.Fatal("setup reopened")
	}
}

// TestSetupRoleMappingValidatesDocument: the save refuses an invalid document (400), the bootstrap group mapped
// (412 role_mapping_bootstrap_group), no admin group (412 role_mapping_no_admin), no change-approver group (412
// role_mapping_no_checker) and a stale base revision (409 role_mapping_conflict); a refusal writes nothing and never
// echoes the document. A save writes revision base+1 by the caller, source setup, marks role_mapping done and audits
// revision, source and digest.
func TestSetupRoleMappingValidatesDocument(t *testing.T) {
	f := newFixture(t)
	put := func(body string) *httptest.ResponseRecorder {
		return f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", body)
	}
	with := func(extra map[string]string) map[string]string {
		g := goodGroups()
		for k, v := range extra {
			g[k] = v
		}
		return g
	}
	cases := []struct {
		name, body string
		status     int
		code       string
		details    []string
	}{
		{"unknown role", mappingBody(with(map[string]string{echoGroup: "superuser"}), 0), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"bootstrap group mapped", mappingBody(with(map[string]string{bootGroup: "admin"}), 0), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", []string{ReasonBootstrapGroup}},
		{"no admin", mappingBody(map[string]string{echoGroup: "change-approver", "ops": "operator"}, 0), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", []string{ReasonNoAdmin}},
		{"no checker", mappingBody(map[string]string{echoGroup: "admin", "ops": "operator"}, 0), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", []string{ReasonNoChecker}},
		{"stale base", mappingBody(with(map[string]string{echoGroup: "auditor"}), 3), 409, "ERROR_CODE_V1_ALREADY_EXISTS", []string{ReasonConflict}},
		{"negative base", mappingBody(goodGroups(), -1), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"no base", `{"document":{"groups":{"platform-admins":"admin","change-approvers":"change-approver"}}}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"no groups", `{"document":{"precedence":[]},"base_revision":0}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"unknown document field", `{"document":{"groups":{"a":"admin","b":"change-approver"},"extra":1},"base_revision":0}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"unknown field", `{"document":{"groups":{"a":"admin","b":"change-approver"}},"base_revision":0,"source":"seed"}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
		{"bad precedence", `{"document":{"groups":{"a":"admin","b":"change-approver"},"precedence":["admin","admin"]},"base_revision":0}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT", nil},
	}
	for _, c := range cases {
		w := put(c.body)
		wantError(t, w, c.status, c.code, c.details...)
		if strings.Contains(w.Body.String(), echoGroup) || strings.Contains(w.Body.String(), "superuser") {
			t.Fatalf("%s: error echoes the document: %s", c.name, w.Body.String())
		}
	}
	if _, found, _ := f.mem.Latest(context.Background(), tenantA); found || len(f.store.Audits()) != 0 {
		t.Fatal("a refused save wrote")
	}
	s := wantSaved(t, put(mappingBody(goodGroups(), 0)))
	want, _ := rolemap.Document{Groups: goodGroups(), Precedence: []string{}}.Digest()
	if s.Revision != 1 || s.Digest != want || stepStatus(s.Setup, StepRoleMapping) != StatusDone || *s.Setup.Steps[StepRoleMapping].By != adminP {
		t.Fatalf("saved %+v", s)
	}
	latest, found, err := f.mem.Latest(context.Background(), tenantA)
	if err != nil || !found || latest.Revision != 1 || latest.Source != rolemap.SourceSetup || latest.CreatedBy == nil || *latest.CreatedBy != adminP ||
		latest.Document.Precedence == nil {
		t.Fatalf("stored %+v", latest)
	}
	audits := f.store.Audits()
	if len(audits) != 1 || audits[0].Action != ActionRoleMapping ||
		!samePayload(audits[0].Payload, map[string]string{"revision": "1", "source": "setup", "digest": want}) {
		t.Fatalf("save audit %+v", audits)
	}
	wantSaved(t, put(mappingBody(with(map[string]string{"auditors": "auditor"}), 1)))
	wantError(t, put(mappingBody(goodGroups(), 1)), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", ReasonConflict)
}

func samePayload(got, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// sizedGroups returns admin and change-approver groups plus operator groups whose change payload naming revision is
// exactly n bytes.
func sizedGroups(t *testing.T, n int, revision int64) map[string]string {
	t.Helper()
	g := map[string]string{"a": "admin", "c": "change-approver"}
	size := func() int { return ChangePayloadBytes(rolemap.Document{Groups: g}, revision) }
	for i := 0; size() < n; i++ {
		name := fmt.Sprintf("g%03d-", i)
		missing := n - size() - len(name) - 16 // ", " + quotes + ": " + `"operator"`
		switch {
		case missing <= 0:
			t.Fatalf("cannot reach %d bytes exactly", n)
		case missing > rolemap.MaxGroupNameBytes-len(name):
			name += strings.Repeat("x", rolemap.MaxGroupNameBytes-len(name)-20)
		default:
			name += strings.Repeat("x", missing)
		}
		g[name] = "operator"
	}
	if size() != n {
		t.Fatalf("sized groups %d bytes, want %d", size(), n)
	}
	return g
}

// TestSetupRoleMappingPayloadBound: a document whose role_mapping change payload is exactly 16384 bytes is
// saved; one byte more is 400 role_mapping_too_large, nothing written; the size counts revision base_revision + 1.
func TestSetupRoleMappingPayloadBound(t *testing.T) {
	f := newFixture(t)
	over := sizedGroups(t, MaxChangePayloadBytes+1, 1)
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(over, 0)),
		http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", ReasonTooLarge)
	if _, found, _ := f.mem.Latest(context.Background(), tenantA); found {
		t.Fatal("an oversized document was stored")
	}
	// The bound is judged at the revision the save writes (base_revision + 1), the one a later change names as its
	// base: 16385 bytes at revision 10 is refused on base 9 although it is 16384 bytes at revision 9.
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(sizedGroups(t, MaxChangePayloadBytes+1, 10), 9)),
		http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", ReasonTooLarge)
	if s := wantSaved(t, f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(sizedGroups(t, MaxChangePayloadBytes, 1), 0))); s.Revision != 1 {
		t.Fatalf("saved %+v", s)
	}
}

// TestChangePayloadBytes: the length of the jsonb text Postgres stores for the change payload (", " and ": "
// separators, '"' and '\' escaped, other characters raw UTF-8), whatever the key order.
func TestChangePayloadBytes(t *testing.T) {
	doc := rolemap.Document{Groups: map[string]string{`a"b`: "admin", `équipe\x`: "change-approver"}, Precedence: []string{"admin", "operator"}}
	text := `{"document": {"groups": {"a\"b": "admin", "équipe\\x": "change-approver"}, "precedence": ["admin", "operator"]}, "base_revision": 17}`
	for i := 0; i < 20; i++ {
		if got := ChangePayloadBytes(doc, 17); got != len(text) {
			t.Fatalf("ChangePayloadBytes = %d, want %d", got, len(text))
		}
	}
	empty := `{"document": {"groups": {}, "precedence": []}, "base_revision": 0}`
	if got := ChangePayloadBytes(rolemap.Document{}, 0); got != len(empty) {
		t.Fatalf("empty ChangePayloadBytes = %d, want %d", got, len(empty))
	}
}

// TestLicenceStepSkippedOnOpenSourceEdition (P0-10): without a valid licence the licence step cannot be done and is
// skipped (the open-source edition); with one it reads done without a write, and finish records it done.
func TestLicenceStepSkippedOnOpenSourceEdition(t *testing.T) {
	if LicenceValid(nil) {
		t.Fatal("no edition state (open source) reads as a valid licence")
	}
	f := newFixture(t)
	wantError(t, f.step(t, StepLicence, StatusDone), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonNotReady)
	if v := wantView(t, f.step(t, StepLicence, StatusSkipped)); stepStatus(v, StepLicence) != StatusSkipped {
		t.Fatalf("licence %+v", v.Steps)
	}

	g := newFixture(t)
	g.licensed = true
	v := wantView(t, g.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", ""))
	if s := v.Steps[StepLicence]; s.Status != StatusDone || s.At != nil {
		t.Fatalf("licensed licence step %+v", s)
	}
	g.store.SCIMUsers[tenantA] = true
	for _, s := range [][2]string{{StepIdentity, StatusDone}, {StepSCIM, StatusDone}, {StepOptional, StatusDone}} {
		wantView(t, g.step(t, s[0], s[1]))
	}
	wantSaved(t, g.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(goodGroups(), 0)))
	v = wantView(t, g.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", ""))
	g.licensed = false
	v = wantView(t, g.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", ""))
	if s := v.Steps[StepLicence]; v.Open || s.Status != StatusDone || s.At == nil || s.By == nil {
		t.Fatalf("finished licence step %+v (open %v)", s, v.Open)
	}
}

// TestSetupWritesFailClosed: a store that cannot answer is 503 on every route; an audit failure is 503 and nothing of
// the write commits (no step change, no role mapping, setup still open).
func TestSetupWritesFailClosed(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := newFixture(t)
	f.store.Fail = errors.New("placeholder store down")
	for _, r := range [][3]string{{http.MethodGet, "/v1/setup", ""}, {http.MethodPost, "/v1/setup/steps/identity", `{"status":"done"}`},
		{http.MethodPut, "/v1/setup/role-mapping", mappingBody(goodGroups(), 0)}, {http.MethodPost, "/v1/setup/finish", ""}} {
		wantError(t, f.do(t, tenantA, &bootAdmin, r[0], r[1], r[2]), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	}
	if got := strings.Count(logged.String(), "WARN setup.unavailable"); got != 4 {
		t.Fatalf("503 signal lines = %d, want 4: %q", got, logged.String())
	}
	if strings.Contains(logged.String(), "placeholder") || strings.Contains(logged.String(), tenantA) {
		t.Fatalf("503 signal leaks: %q", logged.String())
	}
	f.store.Fail = nil
	f.readyToFinish(t)
	f.store.FailAudit = errors.New("placeholder audit down")
	wantError(t, f.step(t, StepOptional, StatusDone), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(goodGroups(), 1)), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", ""), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	f.store.FailAudit = nil
	v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", ""))
	if !v.Open || stepStatus(v, StepOptional) != StatusSkipped {
		t.Fatalf("a write whose audit failed committed: %+v", v)
	}
	if latest, _, _ := f.mem.Latest(context.Background(), tenantA); latest.Revision != 1 {
		t.Fatalf("a save whose audit failed stored revision %d", latest.Revision)
	}
	unconfigured := NewHandler(NewService(Config{BootstrapGroup: bootGroup}))
	r := httptest.NewRequest(http.MethodGet, "/v1/setup", nil)
	ctx, _ := tenancy.WithTenant(r.Context(), tenantA)
	w := httptest.NewRecorder()
	unconfigured.ServeHTTP(w, r.WithContext(WithActor(ctx, bootAdmin)))
	wantError(t, w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
}

// TestSetupIsPerTenant: one tenant's finish leaves another tenant's setup open and its save writing its own
// revision 1.
func TestSetupIsPerTenant(t *testing.T) {
	f := newFixture(t)
	f.readyToFinish(t)
	wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", ""))
	v := wantView(t, f.do(t, tenantB, &bootAdmin, http.MethodGet, "/v1/setup", ""))
	if !v.Open || stepStatus(v, StepIdentity) != StatusPending {
		t.Fatalf("tenant B view after tenant A finished: %+v", v)
	}
	if s := wantSaved(t, f.do(t, tenantB, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(goodGroups(), 0))); s.Revision != 1 {
		t.Fatalf("tenant B saved %+v", s)
	}
	if v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", "")); v.Open {
		t.Fatal("tenant A reopened")
	}
}

// TestSetupBodyBound: a write body of exactly 64 KiB is read; one byte more is 400.
func TestSetupBodyBound(t *testing.T) {
	f := newFixture(t)
	body := `{"status":"done"}`
	at := body + strings.Repeat(" ", 65536-len(body)) // the 64 KiB bound, at the edge
	if v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/steps/optional", at)); stepStatus(v, StepOptional) != StatusDone {
		t.Fatalf("optional %+v", v.Steps)
	}
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/steps/optional", at+" "), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", `{"x":1}`), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
	// The finish body (decodeEmpty) has the same bound: 65536 bytes are read (then refused as incomplete), 65537 not.
	empty := "{}" + strings.Repeat(" ", 65536-2)
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", empty), http.StatusPreconditionFailed,
		"ERROR_CODE_V1_FAILED_PRECONDITION", ReasonIncomplete, "step:identity", "step:scim", "step:role_mapping", "step:licence")
	wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", empty+" "), http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT")
}

// TestScimStepSkippableWithoutSCIM: on an install with SCIM off the scim step does not apply: it reads
// skipped without a write, may be marked skipped, can still not be done without a user, and finish records it
// skipped. With SCIM on (every other test) the step is mandatory.
func TestScimStepSkippableWithoutSCIM(t *testing.T) {
	f := newFixture(t)
	f.scim = false
	v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", ""))
	if s := v.Steps[StepSCIM]; v.SCIMEnabled || s.Status != StatusSkipped || s.At != nil {
		t.Fatalf("scim without SCIM: enabled %v step %+v", v.SCIMEnabled, s)
	}
	wantError(t, f.step(t, StepSCIM, StatusDone), http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonNotReady)
	if v := wantView(t, f.step(t, StepSCIM, StatusSkipped)); stepStatus(v, StepSCIM) != StatusSkipped || v.Steps[StepSCIM].At == nil {
		t.Fatalf("scim skip without SCIM refused or not stored: %+v", v.Steps[StepSCIM])
	}
	g := newFixture(t)
	g.scim = false
	for _, s := range [][2]string{{StepIdentity, StatusDone}, {StepLicence, StatusSkipped}, {StepOptional, StatusSkipped}} {
		wantView(t, g.step(t, s[0], s[1]))
	}
	wantSaved(t, g.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", mappingBody(goodGroups(), 0)))
	v = wantView(t, g.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", ""))
	if s := v.Steps[StepSCIM]; v.Open || s.Status != StatusSkipped || s.At == nil || s.By == nil {
		t.Fatalf("finish without SCIM did not record scim skipped: open %v %+v", v.Open, s)
	}
}

// changeRequest appends a role_mapping revision through maker-checker (source change_request) to tenantA.
func (f *fixture) changeRequest(t *testing.T, groups map[string]string) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.roles.SeedIfEmpty(ctx, tenantA, rolemap.Document{Groups: map[string]string{"ops": "operator"}}); err != nil {
		t.Fatal(err)
	}
	latest, _, err := f.roles.Latest(ctx, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	change, actor := "01890a5d-ac96-7a3e-8c4f-2b6d5e8f9a31", adminP
	if _, err := f.roles.Append(ctx, tenantA, rolemap.Document{Groups: groups}, rolemap.SourceChangeRequest, &change, &actor, latest.Revision); err != nil {
		t.Fatal(err)
	}
}

// TestSetupRoleMappingSupersededByChangeRequest: once maker-checker has changed the tenant's mapping, the
// setup save answers 409 setup_superseded before the document is judged and writes nothing; role_mapping reads done
// and finish is reachable, accepting the maker-checker mapping as the role_mapping change kind judged it (no explicit admin group needed
// with a bootstrap group set).
func TestSetupRoleMappingSupersededByChangeRequest(t *testing.T) {
	f := newFixture(t)
	f.changeRequest(t, map[string]string{"change-approvers": "change-approver", "ops": "operator"})
	v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodGet, "/v1/setup", ""))
	if s := v.Steps[StepRoleMapping]; s.Status != StatusDone || s.At != nil {
		t.Fatalf("role_mapping after a change request %+v", s)
	}
	for _, body := range []string{mappingBody(goodGroups(), 2), mappingBody(map[string]string{"ops": "operator"}, 2), mappingBody(goodGroups(), 0)} {
		wantError(t, f.do(t, tenantA, &bootAdmin, http.MethodPut, "/v1/setup/role-mapping", body), http.StatusConflict, "ERROR_CODE_V1_ALREADY_EXISTS", ReasonSuperseded)
	}
	if latest, _, _ := f.mem.Latest(context.Background(), tenantA); latest.Revision != 2 || latest.Source != rolemap.SourceChangeRequest || len(f.store.Audits()) != 0 {
		t.Fatalf("a superseded save wrote: latest %+v, %d audit rows", latest, len(f.store.Audits()))
	}
	f.store.SCIMUsers[tenantA] = true
	for _, s := range [][2]string{{StepIdentity, StatusDone}, {StepSCIM, StatusDone}, {StepLicence, StatusSkipped}, {StepOptional, StatusSkipped}} {
		wantView(t, f.step(t, s[0], s[1]))
	}
	v = wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", ""))
	if s := v.Steps[StepRoleMapping]; v.Open || s.Status != StatusDone || s.At == nil {
		t.Fatalf("finish after a change request: open %v role_mapping %+v", v.Open, s)
	}
}

// TestFinishJudgesLatestMapping: finish judges the tenant's latest mapping under the install's bootstrap
// group as it is now: a group renamed onto a mapped group since the save is 412 setup_incomplete naming role_mapping.
func TestFinishJudgesLatestMapping(t *testing.T) {
	f := newFixture(t)
	f.readyToFinish(t)
	renamed := NewHandler(NewService(Config{Store: f.store, BootstrapGroup: "ops", SCIMEnabled: func() bool { return true }}))
	r := httptest.NewRequest(http.MethodPost, "/v1/setup/finish", nil)
	ctx, _ := tenancy.WithTenant(r.Context(), tenantA)
	w := httptest.NewRecorder()
	renamed.ServeHTTP(w, r.WithContext(WithActor(ctx, bootAdmin)))
	wantError(t, w, http.StatusPreconditionFailed, "ERROR_CODE_V1_FAILED_PRECONDITION", ReasonIncomplete, "step:role_mapping")
	if v := wantView(t, f.do(t, tenantA, &bootAdmin, http.MethodPost, "/v1/setup/finish", "")); v.Open {
		t.Fatal("finish under the saved group refused")
	}
}

// TestAuditActorKnownAnswer: the audit actor is the shared digest of binding.emit and the SCIM token routes.
func TestAuditActorKnownAnswer(t *testing.T) {
	const want = "principal:6fab4ed5659825f0e84aa49ed665e064ae5909114f502a44a585b030cd46da57"
	if got := auditActor(tenantA, adminP); got != want {
		t.Fatalf("auditActor = %s, want %s", got, want)
	}
}
