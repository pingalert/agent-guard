//go:build integration

package agent

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// against real Postgres: the resume of a taint_lost run, the end of one, and the run
// list and lineage reading the state. Runs are started non-attached through the API (no runtime hook, so
// they stay running) and set taint_lost by the migration owner, as the runtime's mark would. Each test owns
// fresh tenants (mustID) and keys unique to them (outbox keys are read across tenants).

// stagedTaint is one recorded Stage call.
type stagedTaint struct {
	tenant types.TenantID
	run    types.AgentRunID
	taint  taint.Taint
}

// recordingStager records each Stage and answers err.
type recordingStager struct {
	mu     sync.Mutex
	err    error
	staged []stagedTaint
}

func (s *recordingStager) Stage(_ context.Context, tenant types.TenantID, run types.AgentRunID, restored taint.Taint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.staged = append(s.staged, stagedTaint{tenant: tenant, run: run, taint: restored})
	return s.err
}

func (s *recordingStager) answer(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func (s *recordingStager) calls() []stagedTaint {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.staged)
}

// resumeHandler is the agent handler with stager composed (nil: none).
func resumeHandler(db *sql.DB, stager TaintStager) http.Handler {
	opts := []Option{WithPack(func(context.Context) bool { return true })}
	if stager != nil {
		opts = append(opts, WithTaintStager(stager))
	}
	return NewHandler(NewService(db, opts...))
}

// loseTaint sets a running run taint_lost as the migration owner (the runtime's mark, without its audit).
func loseTaint(t *testing.T, fx *pgFixture, run string) {
	t.Helper()
	result, err := fx.admin.Exec(`UPDATE agent_runs SET state = 'taint_lost' WHERE id = $1 AND state = 'running'`, run)
	if err != nil {
		t.Fatalf("set %s taint_lost: %v", run, err)
	}
	if n, _ := result.RowsAffected(); n != 1 {
		t.Fatalf("set %s taint_lost: %d rows", run, n)
	}
}

func runState(t *testing.T, fx *pgFixture, run string) string {
	t.Helper()
	var state string
	if err := fx.admin.QueryRow(`SELECT state::text FROM agent_runs WHERE id = $1`, run).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func resume(t *testing.T, handler http.Handler, tenant, role string, a seededAgent, run, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	return call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs/"+run+"/taint-resume", tenant, role, key, "", bytes.NewBufferString(body))
}

// tkey is a key unique to tenant.
func tkey(tenant, name string) string { return "ah0139." + name + "." + tenant[len(tenant)-12:] }

// recordLabels records Tool Gateway decisions of agent a on run carrying labels, at most 32 per row.
func recordLabels(t *testing.T, fx *pgFixture, tenant string, a seededAgent, run string, labels []string) {
	t.Helper()
	for len(labels) > 0 {
		n := min(len(labels), 32)
		gatewayCall(t, fx.app, tenant, agentLink(a, run, "allowed", labels[:n]...), false)
		labels = labels[n:]
	}
}

func numbered(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%03d", prefix, i)
	}
	return out
}

const resumeBody = `{"classification":["confidential"],"labels":["finance"]}`

// TestTaintResumeRestoresRun (F26, F27, F30, F31).
func TestTaintResumeRestoresRun(t *testing.T) {
	fx := mustFixture(t)
	tenant := mustID(t)
	stager := &recordingStager{}
	handler := resumeHandler(fx.app, stager)
	a, b := seedAgent(t, handler, tenant, "tr-restore-a"), seedAgent(t, handler, tenant, "tr-restore-b")
	run := string(startRun(t, handler, tenant, a, tkey(tenant, "start"), "support.agent", false).ID)
	gatewayCall(t, fx.app, tenant, agentLink(a, run, "allowed", "pii", "taint-invalid"), false)
	gatewayCall(t, fx.app, tenant, agentLink(b, run, "allowed", "other"), false) // another agent naming R: not carried
	loseTaint(t, fx, run)

	// 1. The resume restores the run with the declared taint, A's recorded labels and restored.
	k1 := tkey(tenant, "resume-1")
	first := resume(t, handler, tenant, "operator", a, run, k1, resumeBody)
	resumed := decodeOK[Run](t, first, http.StatusOK)
	if resumed.State != RunRunning || string(resumed.ID) != run || runState(t, fx, run) != RunRunning {
		t.Fatalf("resumed run = %s, stored %s", first.Body.String(), runState(t, fx, run))
	}
	staged := stager.calls()
	if len(staged) != 1 || string(staged[0].tenant) != tenant || string(staged[0].run) != run ||
		!slices.Equal(staged[0].taint.Classes, []taint.Classification{taint.Confidential}) ||
		!slices.Equal(staged[0].taint.Labels, []taint.Label{"finance", "pii", "restored", "taint-invalid"}) {
		t.Fatalf("staged = %+v", staged)
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.agent.run.taint_resume'`, tenant); n != 1 {
		t.Fatalf("%d taint_resume audit rows, want 1", n)
	}
	if data := auditData(t, fx, tenant, "agp.agent.run.taint_resume"); data["recorded_labels"] != "2" {
		t.Fatalf("taint_resume audit payload = %v, want recorded_labels 2", data)
	}
	if n := countRows(t, fx.admin, `SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = 'agp.agent.run.taint-resumed' AND idempotency_key = $2`, tenant, k1); n != 1 {
		t.Fatalf("%d taint-resumed events, want 1", n)
	}

	// 2. The key replays while the run is running; a new key on the running run is 412.
	writes := tenantWrites(t, fx, tenant)
	replay := resume(t, handler, tenant, "operator", a, run, k1, resumeBody)
	if got := decodeOK[Run](t, replay, http.StatusOK); got.State != RunRunning || string(got.ID) != run {
		t.Fatalf("replay = %s", replay.Body.String())
	}
	if after := tenantWrites(t, fx, tenant); after != writes || len(stager.calls()) != 1 {
		t.Fatalf("replay wrote %v -> %v, staged %d", writes, after, len(stager.calls()))
	}
	assertError(t, resume(t, handler, tenant, "operator", a, run, tkey(tenant, "resume-2"), resumeBody), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "run taint is not lost")

	// 3. Lost again: the old key is 409, a new key resumes it.
	loseTaint(t, fx, run)
	assertError(t, resume(t, handler, tenant, "operator", a, run, k1, resumeBody), 409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
	if got := decodeOK[Run](t, resume(t, handler, tenant, "admin", a, run, tkey(tenant, "resume-3"), resumeBody), http.StatusOK); got.State != RunRunning {
		t.Fatalf("second resume = %+v", got)
	}
	if len(stager.calls()) != 2 {
		t.Fatalf("staged %d times, want 2", len(stager.calls()))
	}

	// 4. The wrong verb and the old path name are not served.
	loseTaint(t, fx, run)
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"GET":           call(t, handler, http.MethodGet, "/v1/agents/"+a.agent+"/runs/"+run+"/taint-resume", tenant, "operator", tkey(tenant, "verb"), "", nil),
		"PUT":           call(t, handler, http.MethodPut, "/v1/agents/"+a.agent+"/runs/"+run+"/taint-resume", tenant, "operator", tkey(tenant, "verb"), "", bytes.NewBufferString(resumeBody)),
		"taint-restore": call(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs/"+run+"/taint-restore", tenant, "operator", tkey(tenant, "verb"), "", bytes.NewBufferString(resumeBody)),
	} {
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s = %d %s, want 404", name, rec.Code, rec.Body.String())
		}
	}
	if runState(t, fx, run) != RunTaintLost || len(stager.calls()) != 2 {
		t.Fatalf("an unserved resume changed the run: %s, staged %d", runState(t, fx, run), len(stager.calls()))
	}
}

// TestTaintResumeRefusals (F25, F27 to F29, F37 to F39, F43).
func TestTaintResumeRefusals(t *testing.T) {
	fx := mustFixture(t)
	tenant, other := mustID(t), mustID(t)
	stager := &recordingStager{}
	handler := resumeHandler(fx.app, stager)
	a, b := seedAgent(t, handler, tenant, "tr-refuse-a"), seedAgent(t, handler, tenant, "tr-refuse-b")
	n := 0
	lostRun := func(x seededAgent, labels ...string) string {
		t.Helper()
		n++
		run := string(startRun(t, handler, tenant, x, tkey(tenant, fmt.Sprintf("start-%d", n)), "support.agent", false).ID)
		recordLabels(t, fx, tenant, x, run, labels)
		loseTaint(t, fx, run)
		return run
	}
	// check asserts a refusal and that nothing was staged or written and the run is still taint_lost.
	check := func(name string, run string, status int, code, message string, do func() *httptest.ResponseRecorder) {
		t.Helper()
		writes, stages := tenantWrites(t, fx, tenant), len(stager.calls())
		rec := do()
		assertError(t, rec, status, code, message)
		if after := tenantWrites(t, fx, tenant); after != writes || len(stager.calls()) != stages {
			t.Fatalf("%s: wrote %v -> %v, staged %d -> %d", name, writes, after, stages, len(stager.calls()))
		}
		if state := runState(t, fx, run); state != RunTaintLost {
			t.Fatalf("%s: run is %s, want taint_lost", name, state)
		}
	}
	const cannot = "run taint cannot be restored"
	const fp = "ERROR_CODE_V1_FAILED_PRECONDITION"

	run := lostRun(a, "pii")
	check("other tenant", run, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", func() *httptest.ResponseRecorder {
		return resume(t, handler, other, "admin", a, run, tkey(tenant, "other-tenant"), resumeBody)
	})
	check("other agent's path", run, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", func() *httptest.ResponseRecorder {
		return resume(t, handler, tenant, "admin", b, run, tkey(tenant, "other-agent"), resumeBody)
	})
	for _, role := range []string{"auditor", "agent-owner"} {
		check(role, run, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied", func() *httptest.ResponseRecorder {
			return resume(t, handler, tenant, role, a, run, tkey(tenant, "role-"+role), resumeBody)
		})
	}

	// The stage fails: the transaction rolls back and the run stays taint_lost, with no audit row.
	for i, c := range []struct {
		err     error
		status  int
		code    string
		message string
	}{
		{taint.ErrRunStoreUnavailable, 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable"},
		{taint.ErrRunTenantMismatch, 412, fp, cannot},
		{taint.ErrInvalidTaint, 412, fp, cannot},
	} {
		stager.answer(c.err)
		writes, stages := tenantWrites(t, fx, tenant), len(stager.calls())
		assertError(t, resume(t, handler, tenant, "operator", a, run, tkey(tenant, fmt.Sprintf("stage-%d", i)), resumeBody), c.status, c.code, c.message)
		if after := tenantWrites(t, fx, tenant); after != writes || len(stager.calls()) != stages+1 {
			t.Fatalf("stage %v: wrote %v -> %v, staged %d -> %d", c.err, writes, after, stages, len(stager.calls()))
		}
		if state := runState(t, fx, run); state != RunTaintLost {
			t.Fatalf("stage %v: run is %s", c.err, state)
		}
	}
	stager.answer(nil)

	// The recorded floor: above 96 labels, a label outside the grammar or of a secret shape is 412, unstaged.
	over := lostRun(a, numbered("r", 97)...)
	check("97 recorded labels", over, 412, fp, cannot, func() *httptest.ResponseRecorder {
		return resume(t, handler, tenant, "operator", a, over, tkey(tenant, "over"), resumeBody)
	})
	for i, label := range []string{"secret-sauce", "a-----begin", "sk-abcdefghijklm"} {
		bad := lostRun(a, "pii", label)
		check(label, bad, 412, fp, cannot, func() *httptest.ResponseRecorder {
			return resume(t, handler, tenant, "operator", a, bad, tkey(tenant, fmt.Sprintf("bad-%d", i)), resumeBody)
		})
	}
	at := lostRun(a, numbered("r", 96)...)
	if got := decodeOK[Run](t, resume(t, handler, tenant, "operator", a, at, tkey(tenant, "at-bound"), resumeBody), http.StatusOK); got.State != RunRunning {
		t.Fatalf("96 recorded labels = %+v", got)
	}
	staged := stager.calls()
	last := staged[len(staged)-1]
	want := []taint.Label{"finance"}
	for _, l := range numbered("r", 96) {
		want = append(want, taint.Label(l))
	}
	want = append(want, taint.Restored)
	slices.Sort(want)
	if string(last.run) != at || !slices.Equal(last.taint.Labels, want) {
		t.Fatalf("staged at the bound = %+v, want all 96 recorded labels", last)
	}

	// No stager composed: 503 before the database.
	bare := resumeHandler(fx.app, nil)
	check("no stager", run, 503, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", func() *httptest.ResponseRecorder {
		return resume(t, bare, tenant, "operator", a, run, tkey(tenant, "no-stager"), resumeBody)
	})

	// The agent gate: a suspended agent's run is 412, a deleted agent's run 404.
	suspended, deleted := seedAgent(t, handler, tenant, "tr-refuse-suspended"), seedAgent(t, handler, tenant, "tr-refuse-deleted")
	suspendedRun, deletedRun := lostRun(suspended, "pii"), lostRun(deleted, "pii")
	suspend(t, fx, suspended.agent)
	if _, err := fx.admin.Exec(`UPDATE agents SET deleted_at = now() WHERE id = $1`, deleted.agent); err != nil {
		t.Fatalf("delete agent: %v", err)
	}
	check("suspended agent", suspendedRun, 412, fp, "agent is suspended pending a sponsor", func() *httptest.ResponseRecorder {
		return resume(t, handler, tenant, "operator", suspended, suspendedRun, tkey(tenant, "suspended"), resumeBody)
	})
	check("deleted agent", deletedRun, 404, "ERROR_CODE_V1_NOT_FOUND", "not found", func() *httptest.ResponseRecorder {
		return resume(t, handler, tenant, "operator", deleted, deletedRun, tkey(tenant, "deleted"), resumeBody)
	})

	// Ending is the path left: the 97-label run and the suspended agent's run end cancelled.
	for name, c := range map[string]struct {
		agent seededAgent
		run   string
	}{"over": {a, over}, "suspended": {suspended, suspendedRun}} {
		ended := decodeOK[Run](t, endRun(t, handler, tenant, "operator", c.agent, c.run, tkey(tenant, "end-"+name), "cancelled"), http.StatusOK)
		if ended.State != RunCancelled || ended.EndedAt == nil {
			t.Fatalf("end of the %s run = %+v", name, ended)
		}
	}
}

// TestEndTaintLostRun (F32).
func TestEndTaintLostRun(t *testing.T) {
	fx := mustFixture(t)
	tenant, other := mustID(t), mustID(t)
	handler := runHandler(fx.app)
	a, b := seedAgent(t, handler, tenant, "tr-end-a"), seedAgent(t, handler, tenant, "tr-end-b")
	n := 0
	lostRun := func() string {
		t.Helper()
		n++
		run := string(startRun(t, handler, tenant, a, tkey(tenant, fmt.Sprintf("start-%d", n)), "support.agent", false).ID)
		loseTaint(t, fx, run)
		return run
	}

	run := lostRun()
	key := tkey(tenant, "end")
	first := endRun(t, handler, tenant, "operator", a, run, key, "cancelled")
	ended := decodeOK[Run](t, first, http.StatusOK)
	if ended.State != RunCancelled || ended.EndedAt == nil || ended.Attached {
		t.Fatalf("end of a taint_lost run = %s", first.Body.String())
	}
	if data := auditData(t, fx, tenant, "agp.agent.run.end"); data["attached"] != "false" || data["state"] != RunCancelled {
		t.Fatalf("end audit payload = %v, want attached=false", data)
	}
	writes := tenantWrites(t, fx, tenant)
	replay := endRun(t, handler, tenant, "operator", a, run, key, "cancelled")
	if replay.Code != http.StatusOK || canonicalJSON(t, replay.Body.Bytes()) != canonicalJSON(t, first.Body.Bytes()) {
		t.Fatalf("replayed end = %d %s", replay.Code, replay.Body.String())
	}
	if after := tenantWrites(t, fx, tenant); after != writes {
		t.Fatalf("replayed end wrote %v -> %v", writes, after)
	}

	second := lostRun()
	assertError(t, endRun(t, handler, tenant, "operator", a, second, tkey(tenant, "end-succeeded"), "succeeded"), 400, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
	assertError(t, agentCall(t, handler, http.MethodPost, "/v1/agents/"+a.agent+"/runs/"+second+"/end", tenant, a.agent, tkey(tenant, "end-agent"), `{"state":"cancelled"}`),
		412, "ERROR_CODE_V1_FAILED_PRECONDITION", "run is not attached")

	// A non-attached run the runtime store ended is not ended here (no replay of this key).
	byRuntime := string(startRun(t, handler, tenant, a, tkey(tenant, "start-runtime"), "support.agent", false).ID)
	if _, err := fx.admin.Exec(`UPDATE agent_runs SET state = 'failed', ended_at = started_at WHERE id = $1`, byRuntime); err != nil {
		t.Fatal(err)
	}
	assertError(t, endRun(t, handler, tenant, "operator", a, byRuntime, tkey(tenant, "end-runtime"), "failed"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "run is not attached")

	// Refusals of the taint_lost run: nothing written, the run stays taint_lost.
	for name, c := range map[string]struct {
		rec     func() *httptest.ResponseRecorder
		status  int
		code    string
		message string
	}{
		"other tenant": {func() *httptest.ResponseRecorder {
			return endRun(t, handler, other, "admin", a, second, tkey(tenant, "end-other-tenant"), "cancelled")
		}, 404, "ERROR_CODE_V1_NOT_FOUND", "not found"},
		"other agent's path": {func() *httptest.ResponseRecorder {
			return endRun(t, handler, tenant, "admin", b, second, tkey(tenant, "end-other-agent"), "cancelled")
		}, 404, "ERROR_CODE_V1_NOT_FOUND", "not found"},
		"auditor": {func() *httptest.ResponseRecorder {
			return endRun(t, handler, tenant, "auditor", a, second, tkey(tenant, "end-auditor"), "cancelled")
		}, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied"},
	} {
		writes := tenantWrites(t, fx, tenant)
		assertError(t, c.rec(), c.status, c.code, c.message)
		if after := tenantWrites(t, fx, tenant); after != writes {
			t.Fatalf("%s: wrote %v -> %v", name, writes, after)
		}
		if state := runState(t, fx, second); state != RunTaintLost {
			t.Fatalf("%s: run is %s, want taint_lost", name, state)
		}
	}
}

// TestTaintLostRunFilters (F33).
func TestTaintLostRunFilters(t *testing.T) {
	fx := mustFixture(t)
	tenant, other := mustID(t), mustID(t)
	handler := runHandler(fx.app)
	a, o := seedAgent(t, handler, tenant, "tr-filter-a"), seedAgent(t, handler, other, "tr-filter-o")
	start := func(tenant string, x seededAgent, name string) string {
		t.Helper()
		return string(startRun(t, handler, tenant, x, tkey(tenant, name), "support.agent", false).ID)
	}
	lost1, lost2, running := start(tenant, a, "f1"), start(tenant, a, "f2"), start(tenant, a, "f3")
	elsewhere := start(other, o, "f4")
	for _, run := range []string{lost1, lost2, elsewhere} {
		loseTaint(t, fx, run)
	}
	page := decodeOK[RunPage](t, call(t, handler, http.MethodGet, "/v1/agent-runs?state=taint_lost", tenant, "auditor", "", "", nil), http.StatusOK)
	var got []string
	for _, item := range page.Items {
		if item.State != RunTaintLost {
			t.Fatalf("listed run %s in state %s", item.ID, item.State)
		}
		got = append(got, string(item.ID))
	}
	slices.Sort(got)
	want := []string{lost1, lost2}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("taint_lost runs = %v, want %v (not %s, not %s)", got, want, running, elsewhere)
	}
	assertError(t, startChild(t, handler, tenant, "operator", a, tkey(tenant, "child"), lost1, "", "local"), 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "parent run is not running")
}
