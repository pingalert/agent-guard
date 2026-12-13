//go:build integration

package sod

// the tool_attributes change request kind. An admin or operator (tool.classify) files
// the output and egress attributes of one tool version at a base revision; a change-approver who is not
// the version's author approves them; the execute step writes tool_version_attributes, whose governance
// 0043 guard accepts only that approved, waiting request with its checker, values and revision. A refused
// write is retried, logged with its cause class and recorded failed.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

const (
	taTenantA = "01900000-0000-7000-8000-0000000072a1"
	taTenantB = "01900000-0000-7000-8000-0000000072a2"
	taTenantC = "01900000-0000-7000-8000-0000000072a3"
	taTenantD = "01900000-0000-7000-8000-0000000072a4"
	taTenantE = "01900000-0000-7000-8000-0000000072a5"
	taTenantF = "01900000-0000-7000-8000-0000000072a6"
	taTenantG = "01900000-0000-7000-8000-0000000072a7"

	taGuardMessage    = "tool version attributes change only through an approved tool_attributes change request"
	taStartMessage    = "tool version attributes start at revision one"
	taAdvanceMessage  = "tool version attributes advance by one revision with a new change request"
	taNeverRemoved    = "tool version attributes are never removed"
	taRefusedLogEvent = "sod.tool_attributes_apply_refused"
)

var taSeq struct {
	sync.Mutex
	n int
}

// taID returns a fresh request id for the owner-inserted requests of these tests.
func taID() string {
	taSeq.Lock()
	defer taSeq.Unlock()
	taSeq.n++
	return fmt.Sprintf("01900000-0000-7000-8000-%012x", 0x7300000+taSeq.n)
}

// taAttrs is one set of attributes and the revision it was filed against.
type taAttrs struct {
	class                  string
	reads, ingests, egress bool
	schema                 string // "" is null
	base                   int
	tool                   string
	version                int
}

func (a taAttrs) payload() map[string]any {
	var schema any
	if a.schema != "" {
		_ = json.Unmarshal([]byte(a.schema), &schema)
	}
	return map[string]any{"tool_name": a.tool, "tool_version": a.version, "output_classification": a.class,
		"reads_private_data": a.reads, "ingests_untrusted_content": a.ingests, "external_egress": a.egress,
		"output_schema": schema, "base_revision": a.base}
}

// fileAttrs posts a tool_attributes change request and returns the status and body.
func (h *harness) fileAttrs(t *testing.T, tenant, role, maker string, payload map[string]any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"kind": KindToolAttributes, "payload": payload})
	return h.do(t, as(t, tenant, role, maker), http.MethodPost, "/v1/change-requests", string(body))
}

func (h *harness) mustFileAttrs(t *testing.T, tenant string, a taAttrs) string {
	t.Helper()
	code, out := h.fileAttrs(t, tenant, "operator", operator1, a.payload())
	if code != http.StatusCreated {
		t.Fatalf("file %+v = %d %v", a, code, out)
	}
	return out["id"].(string)
}

func (h *harness) mustApprove(t *testing.T, tenant, id string) {
	t.Helper()
	if code, out := h.decide(t, tenant, "change-approver", approver2, id, "approve"); code != http.StatusOK || out["state"] != StateApproved {
		t.Fatalf("approve %s = %d %v", id, code, out)
	}
}

// executeAttrs runs ExecuteChange under its own 10 s context and returns the outcome, the error and the time taken.
func (h *harness) executeAttrs(tenant, id string) (string, error, time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	outcome, err := (WorkflowActivities{Service: h.svc}).ExecuteChange(ctx, tenant, id)
	return outcome, err, time.Since(start)
}

func (h *harness) mustExecute(t *testing.T, tenant, id, want string) {
	t.Helper()
	outcome, err, took := h.executeAttrs(tenant, id)
	if err != nil || outcome != want {
		t.Fatalf("execute %s = %q %v, want %s", id, outcome, err, want)
	}
	if took >= 5*time.Second {
		t.Fatalf("execute %s took %s, want under 5s", id, took)
	}
}

// insertAttrsRequest writes one decided change request as the owner (valid under governance 0016 and
// 0032), bypassing the service's checks: kind, payload, maker, checker, state and execution as given.
func insertAttrsRequest(t *testing.T, fx *pgFixture, tenant string, kind Kind, payload map[string]any, maker, checker, execution string) string {
	t.Helper()
	id := taID()
	raw, _ := json.Marshal(payload)
	prefix := "tool-attrs:"
	if kind != KindToolAttributes {
		prefix = "tool-class:"
	}
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, evidence_ref, evidence_sha256, created_at, expires_at, decided_at, executed_at,
		idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, $3, $4 || ($5::jsonb->>'tool_name') || '@' || ($5::jsonb->>'tool_version'), $5::jsonb,
		repeat('a', 64), $6::uuid, 'operator', $7::uuid, 'change-approver', 'approved', $8::text,
		'tenants/' || $2::uuid::text || '/sod/' || $2::uuid::text || '/' || $1::uuid::text || '.json', repeat('e', 64),
		now() - interval '1 hour', now() + interval '71 hours', now(), CASE WHEN $8::text = 'waiting' THEN NULL ELSE now() END,
		'decided-' || $1::uuid::text, repeat('b', 64))`, id, tenant, string(kind), prefix, string(raw), maker, checker, execution); err != nil {
		t.Fatalf("insert decided request: %v", err)
	}
	return id
}

// approvedAttrs is an approved, waiting tool_attributes request made by operator1 and checked by approver2
// (neither the version's author author1 nor the maker).
func approvedAttrs(t *testing.T, fx *pgFixture, tenant string, a taAttrs) string {
	return insertAttrsRequest(t, fx, tenant, KindToolAttributes, a.payload(), operator1, approver2, ExecWaiting)
}

// taRow is one tool_version_attributes row as the owner reads it.
type taRow struct {
	class                  string
	reads, ingests, egress bool
	schema                 sql.NullString
	revision               int
	change, by             string
}

func attrsRow(t *testing.T, fx *pgFixture, tenant, toolID string, ordinal int) (taRow, bool) {
	t.Helper()
	var r taRow
	err := fx.admin.QueryRow(`SELECT output_classification, reads_private_data, ingests_untrusted_content, external_egress, output_schema::text,
		revision, change_request_id::text, approved_by::text FROM tool_version_attributes WHERE tenant_id = $1 AND tool_id = $2 AND ordinal = $3`,
		tenant, toolID, ordinal).Scan(&r.class, &r.reads, &r.ingests, &r.egress, &r.schema, &r.revision, &r.change, &r.by)
	if errors.Is(err, sql.ErrNoRows) {
		return taRow{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return r, true
}

func requireAttrsDeny(t *testing.T, fx *pgFixture, tenant string, before int, reason string) {
	t.Helper()
	rows := denyRows(t, fx, tenant)
	if len(rows) != before+1 || rows[len(rows)-1]["reason"] != reason || rows[len(rows)-1]["kind"] != string(KindToolAttributes) {
		t.Fatalf("deny audit %v (had %d), want one more with %s and kind tool_attributes", rows, before, reason)
	}
}

// logBuffer is a mutex-guarded log sink for the service's slog logger.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// refusedCauses returns the cause of each sod.tool_attributes_apply_refused line logged since the last
// call, and checks that the line carries nothing but its cause.
func (b *logBuffer) refusedCauses(t *testing.T) []string {
	t.Helper()
	b.mu.Lock()
	text := b.buf.String()
	b.buf.Reset()
	b.mu.Unlock()
	var causes []string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if entry["msg"] != taRefusedLogEvent {
			continue
		}
		if len(entry) != 4 || entry["level"] != "WARN" {
			t.Fatalf("refused line carries more than its cause: %s", line)
		}
		causes = append(causes, fmt.Sprint(entry["cause"]))
	}
	return causes
}

func requireCauses(t *testing.T, what string, got []string, cause string, n int) {
	t.Helper()
	if len(got) != n {
		t.Fatalf("%s: refused log causes %v, want %d × %s", what, got, n, cause)
	}
	for _, c := range got {
		if c != cause {
			t.Fatalf("%s: refused log causes %v, want every one %s", what, got, cause)
		}
	}
}

func newLoggedHarness(t *testing.T, fx *pgFixture) (*harness, *logBuffer) {
	t.Helper()
	logs := &logBuffer{}
	return newHarness(t, fx, WithLogger(slog.New(slog.NewJSONHandler(logs, nil)))), logs
}

func softDelete(t *testing.T, fx *pgFixture, toolID string) {
	t.Helper()
	if _, err := fx.admin.Exec(`UPDATE tools SET deleted_at = now(), version = version + 1 WHERE id = $1`, toolID); err != nil {
		t.Fatal(err)
	}
}

// TestToolAttributesChangeRequestFlow: filing needs a live tool, an existing version and the current
// base revision; only admin and operator file; neither the version's author nor an auditor approves; the
// approved change writes the row with its checker and revision; a duplicate execute writes nothing; a
// second change advances the revision; a schema that jsonb expands past the payload cap is 400; another
// tenant cannot file for the tool; a deleted tool takes no filing.
func TestToolAttributesChangeRequestFlow(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := taTenantA
	repo := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007201", "repo.fetch_url")
	seedVersion(t, fx, tenant, repo, 1, "declared", "high", "irreversible", author1)
	first := taAttrs{tool: "repo.fetch_url", version: 1, class: "internal", reads: false, ingests: true, egress: true, schema: `{"type":"object"}`}

	code, a := h.fileAttrs(t, tenant, "operator", operator1, first.payload())
	if code != http.StatusCreated || a["subject"] != "tool-attrs:repo.fetch_url@1" || a["state"] != StatePending {
		t.Fatalf("file = %d %v", code, a)
	}
	idA := a["id"].(string)

	// A version that does not exist: 412, audited, no row.
	missing := first
	missing.version = 9
	rows, denies := changeRows(t, fx, tenant), len(denyRows(t, fx, tenant))
	code, out := h.fileAttrs(t, tenant, "operator", operator1, missing.payload())
	requireDetails(t, "file for ordinal 9", code, out, http.StatusPreconditionFailed, ReasonToolAttributesNotApplicable)
	requireAttrsDeny(t, fx, tenant, denies, ReasonToolAttributesNotApplicable)
	if changeRows(t, fx, tenant) != rows {
		t.Fatal("a refused request wrote a row")
	}
	code, out = h.fileAttrs(t, tenant, "agent-owner", agentOwner1, first.payload())
	requireDetails(t, "file as agent-owner", code, out, http.StatusForbidden, ReasonConflictingRoles)

	code, out = h.decide(t, tenant, "change-approver", author1, idA, "approve")
	requireDetails(t, "the version's author approves", code, out, http.StatusForbidden, ReasonSelfApproval)
	code, out = h.decide(t, tenant, "auditor", auditor1, idA, "approve")
	requireDetails(t, "an auditor approves", code, out, http.StatusForbidden, ReasonConflictingRoles)
	h.mustApprove(t, tenant, idA)
	h.mustExecute(t, tenant, idA, ExecExecuted)
	want := taRow{class: "internal", reads: false, ingests: true, egress: true, schema: sql.NullString{String: `{"type": "object"}`, Valid: true},
		revision: 1, change: idA, by: approver2}
	if got, found := attrsRow(t, fx, tenant, repo, 1); !found || got != want {
		t.Fatalf("row after A = %+v (found %t), want %+v", got, found, want)
	}

	// A second execute of the executed request: executed, nothing written, one execute audit row.
	h.mustExecute(t, tenant, idA, ExecExecuted)
	if got, _ := attrsRow(t, fx, tenant, repo, 1); got != want {
		t.Fatalf("row after a duplicate execute = %+v", got)
	}
	if n := len(auditRows(t, fx, tenant, "agp.change.execute")); n != 1 {
		t.Fatalf("agp.change.execute audit rows = %d, want 1", n)
	}

	// A second change at base 1 advances the revision and clears the schema.
	second := first
	second.egress, second.schema, second.base = false, "", 1
	idB := h.mustFileAttrs(t, tenant, second)
	h.mustApprove(t, tenant, idB)
	h.mustExecute(t, tenant, idB, ExecExecuted)
	want = taRow{class: "internal", reads: false, ingests: true, egress: false, revision: 2, change: idB, by: approver2}
	if got, _ := attrsRow(t, fx, tenant, repo, 1); got != want {
		t.Fatalf("row after B = %+v, want %+v", got, want)
	}

	// 60 numbers 1e300: under 8 KiB compact, past 16384 bytes of jsonb text (each prints 301 digits): 400.
	numbers := strings.TrimSuffix(strings.Repeat("1e300,", 60), ",")
	body := `{"kind":"tool_attributes","payload":{"tool_name":"repo.fetch_url","tool_version":1,"output_classification":"secret",` +
		`"reads_private_data":true,"ingests_untrusted_content":true,"external_egress":true,"base_revision":2,` +
		`"output_schema":{"type":"object","examples":[` + numbers + `]}}}`
	if len(body) >= 8<<10 {
		t.Fatalf("expansion body is %d bytes", len(body))
	}
	rows = changeRows(t, fx, tenant)
	if code, out = h.do(t, as(t, tenant, "operator", operator1), http.MethodPost, "/v1/change-requests", body); code != http.StatusBadRequest {
		t.Fatalf("schema expanding past the payload cap = %d %v, want 400", code, out)
	}
	if changeRows(t, fx, tenant) != rows {
		t.Fatal("the refused expansion wrote a row")
	}

	// Tenant B files for repo.fetch_url@1, which only this tenant has: 412 with a deny row in B.
	denies = len(denyRows(t, fx, taTenantB))
	code, out = h.fileAttrs(t, taTenantB, "operator", operator1, first.payload())
	requireDetails(t, "tenant B files for tenant A's tool", code, out, http.StatusPreconditionFailed, ReasonToolAttributesNotApplicable)
	requireAttrsDeny(t, fx, taTenantB, denies, ReasonToolAttributesNotApplicable)

	// The tool is soft-deleted: filing at the current base (2) is 412.
	softDelete(t, fx, repo)
	current := first
	current.base = 2
	code, out = h.fileAttrs(t, tenant, "operator", operator1, current.payload())
	requireDetails(t, "file for a deleted tool at base 2", code, out, http.StatusPreconditionFailed, ReasonToolAttributesNotApplicable)
}

// TestToolAttributesStaleRevision: two requests filed on the same base are both approvable, but only the
// first executed applies; the second is recorded failed and the row keeps the first's values; filing on
// the stale base is 412; a request at the current base executes; approving one left on a moved base is 412.
func TestToolAttributesStaleRevision(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant := taTenantC
	repo := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007202", "repo.fetch_url")
	seedVersion(t, fx, tenant, repo, 1, "declared", "high", "irreversible", author1)
	base0a := taAttrs{tool: "repo.fetch_url", version: 1, class: "confidential", reads: true, ingests: false, egress: true}
	base0b := taAttrs{tool: "repo.fetch_url", version: 1, class: "public", reads: false, ingests: false, egress: false}
	idA, idB := h.mustFileAttrs(t, tenant, base0a), h.mustFileAttrs(t, tenant, base0b)
	h.mustApprove(t, tenant, idA)
	h.mustApprove(t, tenant, idB)
	h.mustExecute(t, tenant, idA, ExecExecuted)
	h.mustExecute(t, tenant, idB, ExecFailed)
	want := taRow{class: "confidential", reads: true, ingests: false, egress: true, revision: 1, change: idA, by: approver2}
	if got, _ := attrsRow(t, fx, tenant, repo, 1); got != want {
		t.Fatalf("row after the stale execute = %+v, want %+v", got, want)
	}
	code, out := h.fileAttrs(t, tenant, "operator", operator1, base0b.payload())
	requireDetails(t, "file on the stale base 0", code, out, http.StatusPreconditionFailed, ReasonToolAttributesNotApplicable)

	d := base0b
	d.base = 1
	e := base0a
	e.class, e.base = "secret", 1
	idD := h.mustFileAttrs(t, tenant, d)
	idE := h.mustFileAttrs(t, tenant, e)
	h.mustApprove(t, tenant, idE)
	h.mustExecute(t, tenant, idE, ExecExecuted)
	if got, _ := attrsRow(t, fx, tenant, repo, 1); got.revision != 2 || got.change != idE || got.class != "secret" {
		t.Fatalf("row after E = %+v, want revision 2 by E", got)
	}
	code, out = h.decide(t, tenant, "change-approver", approver2, idD, "approve")
	requireDetails(t, "approve D after E moved the revision", code, out, http.StatusPreconditionFailed, ReasonToolAttributesNotApplicable)
}

// TestToolAttributesRefusedApplyRecordedFailed: an approved request the table's CHECK refuses (an unknown
// classification the guard lets through) is retried, logged with cause constraint, and recorded failed.
func TestToolAttributesRefusedApplyRecordedFailed(t *testing.T) {
	fx := mustFixture(t)
	h, logs := newLoggedHarness(t, fx)
	tenant := taTenantD
	repo := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007203", "repo.fetch_url")
	seedVersion(t, fx, tenant, repo, 1, "declared", "high", "irreversible", author1)
	id := approvedAttrs(t, fx, tenant, taAttrs{tool: "repo.fetch_url", version: 1, class: "restricted", reads: true, ingests: true, egress: true})
	_ = logs.refusedCauses(t)
	h.mustExecute(t, tenant, id, ExecFailed)
	if _, found := attrsRow(t, fx, tenant, repo, 1); found {
		t.Fatal("a refused apply wrote a row")
	}
	requireCauses(t, "restricted classification", logs.refusedCauses(t), "constraint", 3)
}

// TestToolAttributesGuard: as tenancy_app, a row is written only under an approved, waiting tool_attributes
// request naming exactly this tool, version, values and base revision, by its checker, who is not the
// version's author, for a live tool; a revision starts at one and advances by one; a row is never deleted;
// tenant B neither reads nor writes tenant A's rows.
func TestToolAttributesGuard(t *testing.T) {
	fx := mustFixture(t)
	h := newHarness(t, fx)
	tenant, other := taTenantE, taTenantF
	repo := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007204", "repo.fetch_url")
	seedVersion(t, fx, tenant, repo, 1, "declared", "high", "irreversible", author1)
	seedVersion(t, fx, tenant, repo, 2, "declared", "high", "irreversible", author1)
	kb := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007205", "kb.search")
	seedVersion(t, fx, tenant, kb, 1, "declared", "high", "irreversible", author1)
	gone := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007206", "old.tool")
	seedVersion(t, fx, tenant, gone, 1, "declared", "high", "irreversible", author1)

	type write struct {
		bound, tenant, tool string
		ordinal             int
		a                   taAttrs
		revision            int
		change, by          string
	}
	insert := func(w write) error {
		var schema any
		if w.a.schema != "" {
			schema = w.a.schema
		}
		return appExec(fx, w.bound, `INSERT INTO tool_version_attributes (tenant_id, tool_id, ordinal, output_classification, reads_private_data,
			ingests_untrusted_content, external_egress, output_schema, revision, change_request_id, approved_by, approved_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, now())`, w.tenant, w.tool, w.ordinal, w.a.class, w.a.reads, w.a.ingests,
			w.a.egress, schema, w.revision, w.change, w.by)
	}
	update := func(w write) error {
		var schema any
		if w.a.schema != "" {
			schema = w.a.schema
		}
		return appExec(fx, w.bound, `UPDATE tool_version_attributes SET output_classification = $4, reads_private_data = $5, ingests_untrusted_content = $6,
			external_egress = $7, output_schema = $8::jsonb, revision = $9, change_request_id = $10, approved_by = $11, approved_at = now()
			WHERE tenant_id = $1 AND tool_id = $2 AND ordinal = $3`, w.tenant, w.tool, w.ordinal, w.a.class, w.a.reads, w.a.ingests, w.a.egress,
			schema, w.revision, w.change, w.by)
	}
	refused := func(what string, err error, code, message string) {
		t.Helper()
		var pe *pq.Error
		if !errors.As(err, &pe) || string(pe.Code) != code || pe.Message != message {
			t.Fatalf("%s: %v, want %s %q", what, err, code, message)
		}
	}
	match := taAttrs{tool: "repo.fetch_url", version: 1, class: "confidential", reads: false, ingests: true, egress: false, schema: `{"type":"object"}`}
	// row writes match under change, by approver2, at revision 1, bound to the tenant.
	row := func(a taAttrs, change string) write {
		return write{bound: tenant, tenant: tenant, tool: repo, ordinal: 1, a: a, revision: 1, change: change, by: approver2}
	}
	with := func(mutate func(*taAttrs)) taAttrs {
		a := match
		mutate(&a)
		return a
	}

	// c: a rejected request, decided by the checker the row names, execution waiting, payload matching
	// (filed and rejected through the service); and a pending request.
	rejected := h.mustFileAttrs(t, tenant, match)
	if code, out := h.decide(t, tenant, "change-approver", approver2, rejected, "reject"); code != http.StatusOK || out["state"] != StateRejected {
		t.Fatalf("reject = %d %v", code, out)
	}
	pending := h.mustFileAttrs(t, tenant, match)

	// b: a tool_classification request whose payload has every attribute field.
	classified := insertAttrsRequest(t, fx, tenant, KindToolClassification, match.payload(), operator1, approver2, ExecWaiting)
	refused("b kind tool_classification", insert(row(match, classified)), "42501", taGuardMessage)
	refused("c rejected request", insert(row(match, rejected)), "42501", taGuardMessage)
	refused("c pending request", insert(row(match, pending)), "42501", taGuardMessage)
	executed := insertAttrsRequest(t, fx, tenant, KindToolAttributes, match.payload(), operator1, approver2, ExecExecuted)
	refused("d executed request", insert(row(match, executed)), "42501", taGuardMessage)
	e := row(match, approvedAttrs(t, fx, tenant, match))
	e.by = approver1
	refused("e approved_by not the checker", insert(e), "42501", taGuardMessage)
	f := row(match, insertAttrsRequest(t, fx, tenant, KindToolAttributes, match.payload(), operator1, author1, ExecWaiting))
	f.by = author1
	refused("f approved by the version's author", insert(f), "42501", taGuardMessage)
	gonePayload := with(func(a *taAttrs) { a.tool = "old.tool" })
	g := row(gonePayload, approvedAttrs(t, fx, tenant, gonePayload))
	g.tool = gone
	softDelete(t, fx, gone)
	refused("g deleted tool", insert(g), "42501", taGuardMessage)
	matchChange := approvedAttrs(t, fx, tenant, match)
	refused("h output_classification differs", insert(row(with(func(a *taAttrs) { a.class = "public" }), matchChange)), "42501", taGuardMessage)
	refused("i external_egress differs", insert(row(with(func(a *taAttrs) { a.egress = true }), matchChange)), "42501", taGuardMessage)
	nullSchema := with(func(a *taAttrs) { a.schema = "" })
	refused("j output_schema where the payload's is null", insert(row(match, approvedAttrs(t, fx, tenant, nullSchema))), "42501", taGuardMessage)
	refused("k payload base 3, row revision 1", insert(row(match, approvedAttrs(t, fx, tenant, with(func(a *taAttrs) { a.base = 3 })))), "42501", taGuardMessage)
	v2Base1 := with(func(a *taAttrs) { a.version, a.base = 2, 1 })
	l := row(v2Base1, approvedAttrs(t, fx, tenant, v2Base1))
	l.ordinal, l.revision = 2, 2
	refused("l insert at revision 2", insert(l), "40001", taStartMessage)
	refused("p payload names another live tool", insert(row(match, approvedAttrs(t, fx, tenant, with(func(a *taAttrs) { a.tool = "kb.search" })))), "42501", taGuardMessage)
	refused("q payload names version 2", insert(row(match, approvedAttrs(t, fx, tenant, with(func(a *taAttrs) { a.version = 2 })))), "42501", taGuardMessage)
	refused("r reads_private_data differs", insert(row(with(func(a *taAttrs) { a.reads = true }), matchChange)), "42501", taGuardMessage)
	refused("s ingests_untrusted_content differs", insert(row(with(func(a *taAttrs) { a.ingests = false }), matchChange)), "42501", taGuardMessage)
	refused("t no change request", insert(row(match, taID())), "42501", taGuardMessage)
	u := row(match, matchChange)
	u.bound = other
	refused("u tenant B writes tenant A's row", insert(u), "42501", taGuardMessage)

	// a: the matching request by its checker.
	if err := insert(row(match, matchChange)); err != nil {
		t.Fatalf("a matching insert: %v", err)
	}
	want := taRow{class: "confidential", reads: false, ingests: true, egress: false, schema: sql.NullString{String: `{"type": "object"}`, Valid: true},
		revision: 1, change: matchChange, by: approver2}
	if got, found := attrsRow(t, fx, tenant, repo, 1); !found || got != want {
		t.Fatalf("row after a = %+v (found %t)", got, found)
	}

	// o and v: tenant B, bound, neither counts nor updates tenant A's rows.
	var visible, updated int64
	if err := appTx(fx, other, func(ctx context.Context, tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM tool_version_attributes`).Scan(&visible)
	}); err != nil || visible != 0 {
		t.Fatalf("o tenant B counts %d of tenant A's rows (%v), want 0", visible, err)
	}
	if err := appTx(fx, other, func(ctx context.Context, tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE tool_version_attributes SET revision = revision + 1 WHERE tool_id = $1`, repo)
		if err != nil {
			return err
		}
		updated, err = res.RowsAffected()
		return err
	}); err != nil || updated != 0 {
		t.Fatalf("v tenant B updates %d of tenant A's rows (%v), want 0", updated, err)
	}
	if got, _ := attrsRow(t, fx, tenant, repo, 1); got != want {
		t.Fatalf("tenant A's row after tenant B's update = %+v", got)
	}

	// m: a second valid write makes revision 2; an update back to revision 1 (payload base 0) is 40001.
	next := with(func(a *taAttrs) { a.class, a.base = "secret", 1 })
	advance := row(next, approvedAttrs(t, fx, tenant, next))
	advance.revision = 2
	if err := update(advance); err != nil {
		t.Fatalf("a valid advance to revision 2: %v", err)
	}
	back := row(match, approvedAttrs(t, fx, tenant, match))
	refused("m update back to revision 1", update(back), "40001", taAdvanceMessage)

	// n: the owner's DELETE.
	_, err := fx.admin.Exec(`DELETE FROM tool_version_attributes WHERE tool_id = $1`, repo)
	refused("n owner's delete", err, "42501", taNeverRemoved)
}

// appTx runs fn as tenancy_app with tenant bound in one transaction, committed when fn succeeds.
func appTx(fx *pgFixture, tenant string, fn func(context.Context, *sql.Tx) error) error {
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		return err
	}
	tx, err := fx.app.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	if err = fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// TestToolAttributesToolDeletedAfterApproval: a tool soft-deleted between approval and execute takes no
// approval and no attributes: the execution matches no live tool, is logged not_applicable and recorded failed.
func TestToolAttributesToolDeletedAfterApproval(t *testing.T) {
	fx := mustFixture(t)
	h, logs := newLoggedHarness(t, fx)
	tenant := taTenantG
	repo := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007207", "repo.fetch_url")
	seedVersion(t, fx, tenant, repo, 1, "declared", "high", "irreversible", author1)
	x := taAttrs{tool: "repo.fetch_url", version: 1, class: "internal", reads: true, ingests: true, egress: false}
	y := x
	y.class = "public"
	idX, idY := h.mustFileAttrs(t, tenant, x), h.mustFileAttrs(t, tenant, y)
	h.mustApprove(t, tenant, idX)
	softDelete(t, fx, repo)
	code, out := h.decide(t, tenant, "change-approver", approver2, idY, "approve")
	requireDetails(t, "approve Y after the delete", code, out, http.StatusPreconditionFailed, ReasonToolAttributesNotApplicable)
	_ = logs.refusedCauses(t)
	h.mustExecute(t, tenant, idX, ExecFailed)
	if _, found := attrsRow(t, fx, tenant, repo, 1); found {
		t.Fatal("attributes written for a deleted tool")
	}
	requireCauses(t, "deleted tool", logs.refusedCauses(t), "not_applicable", 3)
}

// TestToolAttributesConcurrentExecute: two approved requests on the same base executed at once: one
// applies, the other is recorded failed, and the row is the winner's; at base 0 the loser's INSERT is a
// duplicate, at base 1 its UPDATE re-checks the committed revision and matches nothing.
func TestToolAttributesConcurrentExecute(t *testing.T) {
	fx := mustFixture(t)
	h, logs := newLoggedHarness(t, fx)
	tenant := "01900000-0000-7000-8000-0000000072a8"
	repo := seedTool(t, fx, tenant, "01900000-0000-7000-8000-000000007208", "repo.fetch_url")
	seedVersion(t, fx, tenant, repo, 1, "declared", "high", "irreversible", author1)

	race := func(phase string, first, second taAttrs, revision int, cause string) {
		t.Helper()
		ids := []string{approvedAttrs(t, fx, tenant, first), approvedAttrs(t, fx, tenant, second)}
		classes := map[string]string{ids[0]: first.class, ids[1]: second.class}
		_ = logs.refusedCauses(t)
		type result struct {
			id, outcome string
			err         error
		}
		results := make(chan result, 2)
		var barrier, done sync.WaitGroup
		barrier.Add(1)
		for _, id := range ids {
			done.Add(1)
			go func(id string) {
				defer done.Done()
				barrier.Wait()
				outcome, err, _ := h.executeAttrs(tenant, id)
				results <- result{id, outcome, err}
			}(id)
		}
		barrier.Done()
		done.Wait()
		close(results)
		outcomes := map[string]string{}
		winner := ""
		for r := range results {
			if r.err != nil {
				t.Fatalf("%s: execute %s: %v", phase, r.id, r.err)
			}
			outcomes[r.outcome] = r.id
			if r.outcome == ExecExecuted {
				winner = r.id
			}
		}
		if len(outcomes) != 2 || outcomes[ExecExecuted] == "" || outcomes[ExecFailed] == "" {
			t.Fatalf("%s: outcomes %v, want one executed and one failed", phase, outcomes)
		}
		got, found := attrsRow(t, fx, tenant, repo, 1)
		if !found || got.revision != revision || got.change != winner || got.class != classes[winner] || got.by != approver2 {
			t.Fatalf("%s: row %+v, want revision %d by the winner %s (%s)", phase, got, revision, winner, classes[winner])
		}
		requireCauses(t, phase, logs.refusedCauses(t), cause, 3)
	}
	base := taAttrs{tool: "repo.fetch_url", version: 1, reads: true, ingests: true, egress: true}
	internal, confidential := base, base
	internal.class, confidential.class = "internal", "confidential"
	race("base 0 (insert)", internal, confidential, 1, "duplicate")
	secret, public := base, base
	secret.class, public.class, secret.base, public.base = "secret", "public", 1, 1
	public.egress = false
	race("base 1 (update)", secret, public, 2, "not_applicable")
}
