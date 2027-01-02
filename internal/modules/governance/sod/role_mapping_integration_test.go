//go:build integration

package sod

// the role_mapping change kind against Postgres 18.6 with shared 0031 and governance 0054:
// the approve transaction writes the revision through a real rolemap.Cache over rolemap.PostgresStore, the change
// guard holds, a lost race is recorded failed, the lockout guard is applied at file and again at approve, and the
// workflow's execute step never writes a role mapping. Every test uses tenants of its own.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

const (
	rmTenantA = "01900000-0000-7000-8000-0000000075a1"
	rmTenantB = "01900000-0000-7000-8000-0000000075a2"
	rmTenantC = "01900000-0000-7000-8000-0000000075a3"
	rmTenantD = "01900000-0000-7000-8000-0000000075a4"
	rmTenantE = "01900000-0000-7000-8000-0000000075a5"
	rmTenantF = "01900000-0000-7000-8000-0000000075a6"
	rmTenantG = "01900000-0000-7000-8000-0000000075a7"
	rmTenantH = "01900000-0000-7000-8000-0000000075a8"
	rmTenantI = "01900000-0000-7000-8000-0000000075a9"
	rmTenantJ = "01900000-0000-7000-8000-0000000075aa"
	rmTenantK = "01900000-0000-7000-8000-0000000075ab"
	rmTenantL = "01900000-0000-7000-8000-0000000075ac"
	// rmOther is the principal of every refused role.
	rmOther = "01900000-0000-7000-8000-0000000075b1"
)

var (
	rmSeed     = rolemap.Document{Groups: map[string]string{"platform-admins": "admin", "platform-ops": "operator"}, Precedence: []string{"admin", "operator"}}
	rmProposed = rolemap.Document{Groups: map[string]string{"platform-admins": "admin", "platform-ops": "auditor", "platform-approvers": "change-approver"},
		Precedence: []string{"admin", "auditor"}}
)

// rmFixture is a harness whose service writes role mappings through a Cache over the Postgres store with
// bootstrap group bootstrap; the cache's clock never moves, so only Invalidate makes it read the store again.
type rmFixture struct {
	*harness
	cache *rolemap.Cache
	store *rolemap.PostgresStore
	logs  *logBuffer
}

func newRMFixture(t *testing.T, fx *pgFixture, bootstrap string, wrap func(RoleMappings) RoleMappings) *rmFixture {
	t.Helper()
	frozen := time.Now()
	f := &rmFixture{store: rolemap.NewPostgresStore(fx.app, bootstrap), logs: &logBuffer{}}
	f.cache = rolemap.NewCache(f.store, bootstrap, rolemap.CacheTTL, func() time.Time { return frozen })
	var rm RoleMappings = f.cache
	if wrap != nil {
		rm = wrap(f.cache)
	}
	f.harness = newHarness(t, fx, WithRoleMappings(rm, bootstrap), WithLogger(slog.New(slog.NewJSONHandler(f.logs, nil))))
	return f
}

func rmPayload(doc rolemap.Document, base int) map[string]any {
	groups := map[string]any{}
	for g, r := range doc.Groups {
		groups[g] = r
	}
	precedence := []any{}
	for _, r := range doc.Precedence {
		precedence = append(precedence, r)
	}
	return map[string]any{"document": map[string]any{"groups": groups, "precedence": precedence}, "base_revision": base}
}

func (f *rmFixture) file(t *testing.T, tenant string, doc rolemap.Document, base int) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"kind": KindRoleMapping, "payload": rmPayload(doc, base)})
	return f.do(t, as(t, tenant, "admin", admin1), http.MethodPost, "/v1/change-requests", string(body))
}

func (f *rmFixture) resolve(t *testing.T, tenant string, groups ...string) string {
	t.Helper()
	role, _, err := f.cache.Resolve(context.Background(), tenant, groups)
	if err != nil {
		t.Fatal(err)
	}
	return role
}

func rmCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func rmRevisions(t *testing.T, fx *pgFixture, tenant string) []map[string]any {
	t.Helper()
	rows, err := fx.admin.Query(`SELECT revision, source, coalesce(change_id::text, ''), coalesce(created_by::text, ''), document::text
		FROM role_mappings WHERE tenant_id = $1 ORDER BY revision`, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var (
			revision                          int64
			source, change, createdBy, rawDoc string
		)
		if err = rows.Scan(&revision, &source, &change, &createdBy, &rawDoc); err != nil {
			t.Fatal(err)
		}
		var doc rolemap.Document
		_ = json.Unmarshal([]byte(rawDoc), &doc)
		out = append(out, map[string]any{"revision": revision, "source": source, "change_id": change, "created_by": createdBy, "document": doc})
	}
	return out
}

// TestApproveRoleMappingAppendsRevisionWithChangeID: an admin files, a change-approver approves; the approve
// transaction writes revision base+1 with source change_request, the change id and the checker, records the change
// executed with its audit row and event, and clears this replica's cache entry at once; the workflow's execute step
// then changes nothing; another tenant is untouched.
func TestApproveRoleMappingAppendsRevisionWithChangeID(t *testing.T) {
	fx := mustFixture(t)
	f := newRMFixture(t, fx, "", nil)
	ctx := rmCtx(t)
	tenant := rmTenantA
	if ok, err := f.store.SeedIfEmpty(ctx, tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	if role := f.resolve(t, tenant, "platform-ops"); role != "operator" {
		t.Fatalf("before: %q", role)
	}
	code, out := f.file(t, tenant, rmProposed, 1)
	if code != http.StatusCreated || out["state"] != StatePending || out["subject"] != RoleMappingSubject {
		t.Fatalf("file = %d %v", code, out)
	}
	id := out["id"].(string)
	code, out = f.decide(t, tenant, "change-approver", approver1, id, "approve")
	if code != http.StatusOK || out["state"] != StateApproved || out["execution_state"] != ExecExecuted {
		t.Fatalf("approve = %d %v", code, out)
	}
	revs := rmRevisions(t, fx, tenant)
	if len(revs) != 2 {
		t.Fatalf("revisions %v, want 2", revs)
	}
	last := revs[1]
	if last["revision"] != int64(2) || last["source"] != rolemap.SourceChangeRequest || last["change_id"] != id || last["created_by"] != approver1 {
		t.Fatalf("revision 2: %v", last)
	}
	if got := last["document"].(rolemap.Document); got.Groups["platform-ops"] != "auditor" || len(got.Groups) != 3 {
		t.Fatalf("revision 2 document: %+v", got)
	}
	if role := f.resolve(t, tenant, "platform-ops"); role != "auditor" {
		t.Fatalf("after the approval this replica resolves %q, want auditor at once (Invalidate)", role)
	}
	execRow := lastAudit(t, fx, tenant, "agp.change.execute")
	if execRow["_outcome"] != "success" || execRow["execution_state"] != ExecExecuted || execRow["role_mapping_revision"] != "2" {
		t.Fatalf("execute audit row: %v", execRow)
	}
	var events int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = $2`, tenant, EventExecuted).Scan(&events); err != nil || events != 1 {
		t.Fatalf("executed events %d (%v), want 1", events, err)
	}
	wctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if outcome, err := (WorkflowActivities{Service: f.svc}).ExecuteChange(wctx, tenant, id); err != nil || outcome != ExecExecuted {
		t.Fatalf("workflow execute after the approval: %q %v", outcome, err)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 2 {
		t.Fatalf("%d revisions after the workflow's execute, want 2", n)
	}
	if n := len(rmRevisions(t, fx, rmTenantB)); n != 0 {
		t.Fatalf("tenant B has %d revisions", n)
	}
	if role := f.resolve(t, rmTenantB, "platform-ops"); role != "" {
		t.Fatalf("tenant B resolves %q", role)
	}
}

// racingWriter is a RoleMappings whose AppendTx first lets a concurrent setup save take the next revision (in its
// own transaction, committed), then writes.
type racingWriter struct {
	RoleMappings
	racer *rolemap.PostgresStore
	actor string
}

func (w racingWriter) AppendTx(ctx context.Context, tx *sql.Tx, tenantID string, doc rolemap.Document, source string, changeID, actor *string,
	expectRevision int64, now time.Time) (rolemap.Revision, error) {
	setup := w.actor
	if _, err := w.racer.Append(context.Background(), tenantID, rmSeed, rolemap.SourceSetup, nil, &setup, expectRevision); err != nil {
		return rolemap.Revision{}, err
	}
	return w.RoleMappings.AppendTx(ctx, tx, tenantID, doc, source, changeID, actor, expectRevision, now)
}

// TestApproveStaleBaseRevisionRecordsFailed: another write lands between the approval's applicability check
// and its write; the approval stands, the change is recorded failed with a failed execute audit row, no
// change_request revision is written, and the refusal is logged with its cause only.
func TestApproveStaleBaseRevisionRecordsFailed(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantC
	f := newRMFixture(t, fx, "", func(rm RoleMappings) RoleMappings {
		return racingWriter{RoleMappings: rm, racer: rolemap.NewPostgresStore(fx.app, ""), actor: operator1}
	})
	ctx := rmCtx(t)
	if ok, err := f.store.SeedIfEmpty(ctx, tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	code, out := f.file(t, tenant, rmProposed, 1)
	if code != http.StatusCreated {
		t.Fatalf("file = %d %v", code, out)
	}
	id := out["id"].(string)
	code, out = f.decide(t, tenant, "change-approver", approver1, id, "approve")
	if code != http.StatusOK || out["state"] != StateApproved || out["execution_state"] != ExecFailed {
		t.Fatalf("approve after a concurrent write = %d %v, want 200 approved failed", code, out)
	}
	revs := rmRevisions(t, fx, tenant)
	if len(revs) != 2 || revs[1]["source"] != rolemap.SourceSetup {
		t.Fatalf("revisions %v, want the seed and the setup save only", revs)
	}
	if row := lastAudit(t, fx, tenant, "agp.change.execute"); row["_outcome"] != "failed" || row["role_mapping_revision"] != nil {
		t.Fatalf("execute audit row: %v", row)
	}
	refused := f.logs.entries(t, "sod.role_mapping_apply_refused")
	if len(refused) != 1 || refused[0]["cause"] != "version" {
		t.Fatalf("refused log lines %v", refused)
	}
	// Recovery: the failed change cannot be approved again; a new change filed on the new latest revision can.
	if code, out = f.decide(t, tenant, "change-approver", approver2, id, "approve"); code != http.StatusPreconditionFailed {
		t.Fatalf("second approve of the failed change = %d %v, want 412", code, out)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 2 {
		t.Fatalf("%d revisions after the second approve, want 2", n)
	}
	if code, out = f.file(t, tenant, rmProposed, 2); code != http.StatusCreated {
		t.Fatalf("file again on the new base = %d %v, want 201", code, out)
	}
}

// TestApproveRoleMappingStaleBaseIsNotApplicable: a write that landed before the approval makes the approval
// 412 role_mapping_not_applicable (audited), the change stays pending and can still be rejected.
func TestApproveRoleMappingStaleBaseIsNotApplicable(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantD
	f := newRMFixture(t, fx, "", nil)
	ctx := rmCtx(t)
	if ok, err := f.store.SeedIfEmpty(ctx, tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	code, out := f.file(t, tenant, rmProposed, 1)
	if code != http.StatusCreated {
		t.Fatalf("file = %d %v", code, out)
	}
	id := out["id"].(string)
	setup := operator1
	if _, err := f.store.Append(ctx, tenant, rmSeed, rolemap.SourceSetup, nil, &setup, 1); err != nil {
		t.Fatal(err)
	}
	code, out = f.decide(t, tenant, "change-approver", approver1, id, "approve")
	if code != http.StatusPreconditionFailed || out["details"].([]any)[0] != ReasonRoleMappingNotApplicable {
		t.Fatalf("approve on a stale base = %d %v", code, out)
	}
	if deny := lastAudit(t, fx, tenant, "agp.change.deny"); deny["reason"] != ReasonRoleMappingNotApplicable {
		t.Fatalf("deny row %v", deny)
	}
	if state := requestState(t, fx, id); state != StatePending {
		t.Fatalf("state %s", state)
	}
	if code, out = f.decide(t, tenant, "change-approver", approver1, id, "reject"); code != http.StatusOK || out["state"] != StateRejected {
		t.Fatalf("reject = %d %v", code, out)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 2 {
		t.Fatalf("%d revisions, want 2", n)
	}
}

// TestRoleMappingLockoutGuardAtFileAndApprove: filing a document that maps the bootstrap group
// is 412 role_mapping_bootstrap_group; one that maps no group to change-approver is 412 role_mapping_no_checker
// ; with no bootstrap group, filing one without an admin is 412 role_mapping_no_admin; a document filed while a bootstrap group was set and approved after it was removed is
// 412 role_mapping_no_admin at approve and writes nothing. Every refusal is audited and stores nothing.
func TestRoleMappingLockoutGuardAtFileAndApprove(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantE
	withGroup := newRMFixture(t, fx, "platform-bootstrap", nil)
	ctx := rmCtx(t)
	if ok, err := withGroup.store.SeedIfEmpty(ctx, tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	mapsBootstrap := rolemap.Document{Groups: map[string]string{"platform-bootstrap": "operator", "platform-admins": "admin"}}
	if code, out := withGroup.file(t, tenant, mapsBootstrap, 1); code != http.StatusPreconditionFailed || out["details"].([]any)[0] != ReasonRoleMappingBootstrapGroup {
		t.Fatalf("file mapping the bootstrap group = %d %v", code, out)
	}
	noChecker := rolemap.Document{Groups: map[string]string{"platform-admins": "admin", "platform-ops": "operator"}}
	if code, out := withGroup.file(t, tenant, noChecker, 1); code != http.StatusPreconditionFailed || out["details"].([]any)[0] != ReasonRoleMappingNoChecker {
		t.Fatalf("file mapping no change-approver = %d %v", code, out)
	}
	opsOnly := rolemap.Document{Groups: map[string]string{"platform-ops": "operator", "platform-approvers": "change-approver"}}
	code, out := withGroup.file(t, tenant, opsOnly, 1)
	if code != http.StatusCreated {
		t.Fatalf("file without admin while a bootstrap group is set = %d %v", code, out)
	}
	id := out["id"].(string)
	withoutGroup := newRMFixture(t, fx, "", nil)
	if code, out = withoutGroup.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusPreconditionFailed ||
		out["details"].([]any)[0] != ReasonRoleMappingNoAdmin {
		t.Fatalf("approve without admin after the bootstrap group was removed = %d %v", code, out)
	}
	if code, out = withoutGroup.file(t, tenant, opsOnly, 1); code != http.StatusPreconditionFailed || out["details"].([]any)[0] != ReasonRoleMappingNoAdmin {
		t.Fatalf("file without admin and without a bootstrap group = %d %v", code, out)
	}
	denies := auditRows(t, fx, tenant, "agp.change.deny")
	if len(denies) != 4 {
		t.Fatalf("%d deny rows, want 4: %v", len(denies), denies)
	}
	if state := requestState(t, fx, id); state != StatePending {
		t.Fatalf("state %s", state)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 1 {
		t.Fatalf("%d revisions, want the seed only", n)
	}
}

// TestRoleMappingWorkerNeverApplies: an approved role_mapping change still waiting (never applied by its
// approval) is recorded failed by the workflow's execute step, which writes no role mapping.
func TestRoleMappingWorkerNeverApplies(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantF
	logs := &logBuffer{}
	worker := newHarness(t, fx, WithLogger(slog.New(slog.NewJSONHandler(logs, nil)))) // the worker has no role mappings
	id := "01900000-0000-7000-8000-0000000075f1"
	insertChange(t, fx, id, tenant, KindRoleMapping, rmPayload(rmProposed, 0), StateApproved, ExecWaiting)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if outcome, err := (WorkflowActivities{Service: worker.svc}).ExecuteChange(ctx, tenant, id); err != nil || outcome != ExecFailed {
		t.Fatalf("worker execute: %q %v, want failed", outcome, err)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 0 {
		t.Fatalf("%d revisions, want none", n)
	}
	if lines := logs.entries(t, "sod.role_mapping_unavailable"); len(lines) != 1 || lines[0]["cause"] != "not_applied" {
		t.Fatalf("log lines %v", lines)
	}
}

// TestRoleMappingRefusesOtherRoles: every role of rbac.Roles() but admin, and an unknown role, is refused (403)
// filing a role_mapping change; every role but change-approver, and an unknown role, is refused (403) approving
// one; the change stays pending and the tenant keeps its seed revision.
func TestRoleMappingRefusesOtherRoles(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantG
	f := newRMFixture(t, fx, "", nil)
	if ok, err := f.store.SeedIfEmpty(rmCtx(t), tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	// Roles that may read change requests reach the audited maker and checker rules; reviewer, adjudicator and
	// unknown roles are refused by authorize before the body, unaudited, as for every kind.
	auditedFile := map[string]bool{"operator": true, "agent-owner": true, "auditor": true, "security-lead": true, "change-approver": true}
	auditedApprove := map[string]bool{"admin": true, "operator": true, "agent-owner": true, "auditor": true, "security-lead": true}
	refused := func(what, role string, audited bool, code int, out map[string]any, deniesBefore int) {
		t.Helper()
		if code != http.StatusForbidden || out["code"] != "ERROR_CODE_V1_PERMISSION_DENIED" {
			t.Fatalf("%s as %s = %d %v, want 403 ERROR_CODE_V1_PERMISSION_DENIED", what, role, code, out)
		}
		want := deniesBefore
		if audited {
			want++
		}
		if got := len(denyRows(t, fx, tenant)); got != want {
			t.Fatalf("%s as %s: %d deny rows, want %d", what, role, got, want)
		}
	}
	body, _ := json.Marshal(map[string]any{"kind": KindRoleMapping, "payload": rmPayload(rmProposed, 1)})
	for _, role := range append(rbac.Roles(), "superadmin") {
		if role == "admin" {
			continue
		}
		before := len(denyRows(t, fx, tenant))
		code, out := f.do(t, as(t, tenant, role, rmOther), http.MethodPost, "/v1/change-requests", string(body))
		refused("filing", role, auditedFile[role], code, out, before)
	}
	code, out := f.file(t, tenant, rmProposed, 1)
	if code != http.StatusCreated {
		t.Fatalf("admin files = %d %v", code, out)
	}
	id := out["id"].(string)
	for _, role := range append(rbac.Roles(), "superadmin") {
		if role == "change-approver" {
			continue
		}
		before := len(denyRows(t, fx, tenant))
		code, out := f.decide(t, tenant, role, rmOther, id, "approve")
		refused("approving", role, auditedApprove[role], code, out, before)
	}
	if state := requestState(t, fx, id); state != StatePending {
		t.Fatalf("state %s", state)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 1 {
		t.Fatalf("%d revisions, want the seed only", n)
	}
}

// TestFileRoleMappingPayloadBound: a stored change-request payload is at most 16384 bytes (governance 0016's
// payload CHECK): 120 groups of 100-byte names (about 14 KiB) file; 160 (about 18.5 KiB) are 400 without repeating
// a group name, and nothing is stored.
func TestFileRoleMappingPayloadBound(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantH
	f := newRMFixture(t, fx, "", nil)
	if ok, err := f.store.SeedIfEmpty(rmCtx(t), tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	groups := func(n int) rolemap.Document {
		doc := rolemap.Document{Groups: map[string]string{"platform-admins": "admin", "platform-approvers": "change-approver"}}
		for i := range n - 2 {
			doc.Groups[fmt.Sprintf("bound-%03d-%s", i, strings.Repeat("g", 90))] = "operator"
		}
		return doc
	}
	if code, out := f.file(t, tenant, groups(160), 1); code != http.StatusBadRequest || strings.Contains(fmt.Sprint(out), "bound-") {
		t.Fatalf("160 long group names = %d %v, want 400", code, out)
	}
	code, out := f.file(t, tenant, groups(120), 1)
	if code != http.StatusCreated {
		t.Fatalf("120 long group names = %d %v, want 201", code, out)
	}
	var stored int
	if err := fx.admin.QueryRow(`SELECT count(*) FROM sod_change_requests WHERE tenant_id = $1 AND kind = 'role_mapping'`, tenant).Scan(&stored); err != nil || stored != 1 {
		t.Fatalf("%d role_mapping change requests (%v), want the 120-group one only", stored, err)
	}
}

// guardRefused is a RoleMappings whose AppendTx writes through the real cache with the change's maker as the actor,
// so governance 0054's guard refuses the row (42501, which AppendTx reports as rolemap.ErrUnavailable).
type guardRefused struct {
	RoleMappings
	maker string
}

func (w guardRefused) AppendTx(ctx context.Context, tx *sql.Tx, tenantID string, doc rolemap.Document, source string, changeID, _ *string,
	expectRevision int64, now time.Time) (rolemap.Revision, error) {
	maker := w.maker
	return w.RoleMappings.AppendTx(ctx, tx, tenantID, doc, source, changeID, &maker, expectRevision, now)
}

// unavailableWriter is a RoleMappings whose AppendTx reports a store outage without touching the transaction.
type unavailableWriter struct{ RoleMappings }

func (unavailableWriter) AppendTx(context.Context, *sql.Tx, string, rolemap.Document, string, *string, *string, int64, time.Time) (rolemap.Revision, error) {
	return rolemap.Revision{}, rolemap.ErrUnavailable
}

// TestApproveRoleMappingApplyOutageIs503: an AppendTx error other than a lost race (here the database guard's
// real refusal) refuses the whole approval: 503 ERROR_CODE_V1_UNAVAILABLE, the change still pending with no checker,
// no approve or execute row, the seed only, one sod.role_mapping_unavailable line with cause apply; the change can
// then be rejected, which writes no revision. A stored payload that does not read back is 503 with cause payload.
func TestApproveRoleMappingApplyOutageIs503(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantI
	f := newRMFixture(t, fx, "", func(rm RoleMappings) RoleMappings { return guardRefused{RoleMappings: rm, maker: admin1} })
	if ok, err := f.store.SeedIfEmpty(rmCtx(t), tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	code, out := f.file(t, tenant, rmProposed, 1)
	if code != http.StatusCreated {
		t.Fatalf("file = %d %v", code, out)
	}
	id := out["id"].(string)
	code, out = f.decide(t, tenant, "change-approver", approver1, id, "approve")
	if code != http.StatusServiceUnavailable || out["code"] != "ERROR_CODE_V1_UNAVAILABLE" {
		t.Fatalf("approve refused by the guard = %d %v, want 503", code, out)
	}
	var state string
	var checker sql.NullString
	if err := fx.admin.QueryRow(`SELECT state, checker_principal_id::text FROM sod_change_requests WHERE id = $1`, id).Scan(&state, &checker); err != nil ||
		state != StatePending || checker.Valid {
		t.Fatalf("after the refused approve: %s %v (%v), want pending without checker", state, checker, err)
	}
	if n := len(auditRows(t, fx, tenant, "agp.change.approve")) + len(auditRows(t, fx, tenant, "agp.change.execute")); n != 0 {
		t.Fatalf("%d approve or execute rows, want 0", n)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 1 {
		t.Fatalf("%d revisions, want the seed only", n)
	}
	if lines := f.logs.entries(t, "sod.role_mapping_unavailable"); len(lines) != 1 || lines[0]["cause"] != "apply" {
		t.Fatalf("log lines %v, want one with cause apply", lines)
	}
	if code, out = f.decide(t, tenant, "change-approver", approver1, id, "reject"); code != http.StatusOK || out["state"] != StateRejected {
		t.Fatalf("reject after the refused approve = %d %v", code, out)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 1 {
		t.Fatalf("%d revisions after the reject, want the seed only", n)
	}

	// A store outage reported by AppendTx without any statement on the transaction: the same refusal.
	outageTenant := "01900000-0000-7000-8000-0000000075ad"
	h := newRMFixture(t, fx, "", func(rm RoleMappings) RoleMappings { return unavailableWriter{rm} })
	if ok, err := h.store.SeedIfEmpty(rmCtx(t), outageTenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	code, out = h.file(t, outageTenant, rmProposed, 1)
	if code != http.StatusCreated {
		t.Fatalf("file = %d %v", code, out)
	}
	outageID := out["id"].(string)
	code, out = h.decide(t, outageTenant, "change-approver", approver1, outageID, "approve")
	if code != http.StatusServiceUnavailable || out["code"] != "ERROR_CODE_V1_UNAVAILABLE" {
		t.Fatalf("approve with the store down = %d %v, want 503", code, out)
	}
	checker = sql.NullString{}
	if err := fx.admin.QueryRow(`SELECT state, checker_principal_id::text FROM sod_change_requests WHERE id = $1`, outageID).Scan(&state, &checker); err != nil ||
		state != StatePending || checker.Valid {
		t.Fatalf("after the outage: %s %v (%v), want pending without checker", state, checker, err)
	}
	if n := len(auditRows(t, fx, outageTenant, "agp.change.execute")); n != 0 {
		t.Fatalf("%d execute rows after the outage, want 0", n)
	}
	if n := len(rmRevisions(t, fx, outageTenant)); n != 1 {
		t.Fatalf("%d revisions after the outage, want the seed only", n)
	}
	if lines := h.logs.entries(t, "sod.role_mapping_unavailable"); len(lines) != 1 || lines[0]["cause"] != "apply" {
		t.Fatalf("log lines %v, want one with cause apply", lines)
	}

	// A hand-written change whose stored payload does not read back.
	payloadTenant := rmTenantJ
	g := newRMFixture(t, fx, "", nil)
	malformed := "01900000-0000-7000-8000-0000000075f2"
	insertChange(t, fx, malformed, payloadTenant, KindRoleMapping, map[string]any{"document": "superadmin", "base_revision": 0}, StatePending, ExecWaiting)
	code, out = g.decide(t, payloadTenant, "change-approver", approver1, malformed, "approve")
	if code != http.StatusServiceUnavailable || out["code"] != "ERROR_CODE_V1_UNAVAILABLE" {
		t.Fatalf("approve of a malformed stored payload = %d %v, want 503", code, out)
	}
	if lines := g.logs.entries(t, "sod.role_mapping_unavailable"); len(lines) != 1 || lines[0]["cause"] != "payload" {
		t.Fatalf("log lines %v, want one with cause payload", lines)
	}
	if state := requestState(t, fx, malformed); state != StatePending {
		t.Fatalf("state %s", state)
	}
}

// TestRoleMappingWriteOnDecidingApproval: under a tenant matrix that requires two checkers for role_mapping,
// the first change-approver's approval is recorded and writes nothing; the second, distinct one decides the change
// and writes revision base+1 by that checker with one success execute row.
func TestRoleMappingWriteOnDecidingApproval(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantK
	f := newRMFixture(t, fx, "", nil)
	f.bootstrapMatrix(t, tenant, map[string]any{"role_mapping": row([]string{"admin"}, "2")})
	if ok, err := f.store.SeedIfEmpty(rmCtx(t), tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	code, out := f.file(t, tenant, rmProposed, 1)
	if code != http.StatusCreated {
		t.Fatalf("file = %d %v", code, out)
	}
	id := out["id"].(string)
	if code, out = f.decide(t, tenant, "change-approver", approver1, id, "approve"); code != http.StatusOK || out["state"] != StatePending {
		t.Fatalf("first approval = %d %v, want 200 pending", code, out)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 1 {
		t.Fatalf("%d revisions after the first approval, want the seed only", n)
	}
	if code, out = f.decide(t, tenant, "change-approver", approver2, id, "approve"); code != http.StatusOK || out["state"] != StateApproved ||
		out["execution_state"] != ExecExecuted {
		t.Fatalf("second approval = %d %v", code, out)
	}
	revs := rmRevisions(t, fx, tenant)
	if len(revs) != 2 || revs[1]["created_by"] != approver2 || revs[1]["change_id"] != id {
		t.Fatalf("revisions %v, want revision 2 by the second checker", revs)
	}
	var executed int
	for _, r := range auditRows(t, fx, tenant, "agp.change.execute") {
		if r["_outcome"] == "success" && r["role_mapping_revision"] == "2" {
			executed++
		}
	}
	if executed != 1 {
		t.Fatalf("%d success execute rows for revision 2, want 1", executed)
	}
}

// TestRoleMappingConcurrentApprovalsSerialize: two changes filed on the same base and approved at once
// serialize on the subject lock: exactly one revision is written, one change is executed, and the other is 412
// role_mapping_not_applicable and stays pending (never recorded failed).
func TestRoleMappingConcurrentApprovalsSerialize(t *testing.T) {
	fx := mustFixture(t)
	tenant := rmTenantL
	f := newRMFixture(t, fx, "", nil)
	if ok, err := f.store.SeedIfEmpty(rmCtx(t), tenant, rmSeed); !ok || err != nil {
		t.Fatalf("seed: %v %v", ok, err)
	}
	other := rolemap.Document{Groups: map[string]string{"platform-admins": "admin", "platform-ops": "agent-owner", "platform-approvers": "change-approver"}}
	ids := make([]string, 2)
	for i, doc := range []rolemap.Document{rmProposed, other} {
		code, out := f.file(t, tenant, doc, 1)
		if code != http.StatusCreated {
			t.Fatalf("file %d = %d %v", i, code, out)
		}
		ids[i] = out["id"].(string)
	}
	type result struct {
		code int
		out  map[string]any
	}
	results := make(chan result, 2)
	for i, checker := range []string{approver1, approver2} {
		go func() {
			code, out := f.decide(t, tenant, "change-approver", checker, ids[i], "approve")
			results <- result{code, out}
		}()
	}
	var ok, stale int
	deadline := time.After(30 * time.Second)
	for range 2 {
		select {
		case r := <-results:
			switch {
			case r.code == http.StatusOK && r.out["execution_state"] == ExecExecuted:
				ok++
			case r.code == http.StatusPreconditionFailed && r.out["details"].([]any)[0] == ReasonRoleMappingNotApplicable:
				stale++
			default:
				t.Fatalf("concurrent approval = %d %v", r.code, r.out)
			}
		case <-deadline:
			t.Fatal("concurrent approvals did not finish within 30 s")
		}
	}
	if ok != 1 || stale != 1 {
		t.Fatalf("%d executed and %d stale, want 1 and 1", ok, stale)
	}
	if n := len(rmRevisions(t, fx, tenant)); n != 2 {
		t.Fatalf("%d revisions, want 2", n)
	}
	pending := 0
	for _, id := range ids {
		if requestState(t, fx, id) == StatePending {
			pending++
		}
	}
	if pending != 1 {
		t.Fatalf("%d changes pending, want 1", pending)
	}
}
