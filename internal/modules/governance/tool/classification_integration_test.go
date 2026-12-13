//go:build integration

package tool

// a tool version that lowers base_risk or reversibility against the previous
// version's effective class, or a first version below high and irreversible, is stored held and
// reported pending_classification; the database insert guard holds the same rule; a held version
// waits while another version of the tool is under an open classification review.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

var uuidShaped = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// handlerClock is the fixed base of newHandler's tool service clock (C).
var handlerClock = time.Date(2026, 9, 29, 0, 0, 0, 0, time.UTC)

func versionBody(risk, rev string, description *string) io.Reader {
	in := map[string]any{"json_schema": map[string]any{"type": "object"}, "base_risk": risk, "reversibility": rev, "environments": []string{"local"}}
	if description != nil {
		in["description"] = *description
	}
	raw, _ := json.Marshal(in)
	return strings.NewReader(string(raw))
}

func createTool(t *testing.T, handler http.Handler, tenant, name, description string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"name": name, "description": description})
	rec := call(t, handler, http.MethodPost, "/v1/tools", tenant, "admin", "tool-"+name, "", strings.NewReader(string(raw)))
	if rec.Code != 201 {
		t.Fatalf("create tool %s = %d %s", name, rec.Code, rec.Body.String())
	}
}

// postVersion posts one version and returns the decoded 201 body.
func postVersion(t *testing.T, handler http.Handler, tenant, name, key, risk, rev string, description *string) map[string]any {
	t.Helper()
	rec := call(t, handler, http.MethodPost, "/v1/tools/"+name+"/versions", tenant, "agent-owner", key, "", versionBody(risk, rev, description))
	if rec.Code != 201 {
		t.Fatalf("%s %s/%s = %d %s", name, risk, rev, rec.Code, rec.Body.String())
	}
	return decode(t, rec.Body.Bytes())
}

func requireClassification(t *testing.T, got map[string]any, ordinal int, classification string) {
	t.Helper()
	if got["ordinal"] != float64(ordinal) || got["classification"] != classification {
		t.Fatalf("version %v classification %v, want %d %s (%v)", got["ordinal"], got["classification"], ordinal, classification, got)
	}
}

// TestVersionClassificationHold: lowering versions are held (each axis, a first version below
// high and irreversible, a version after a pending one); raising or keeping is declared; the
// version takes its own description or the tool's; the event and audit carry the classification
// and the description digest and never a principal id.
func TestVersionClassificationHold(t *testing.T) {
	fx := startFixture(t)
	handler := newHandler(t, fx.app, true, nil)
	createTool(t, handler, tenantA, "class.hold.t", "Tool T as registered")
	v2 := "v2"

	v1 := postVersion(t, handler, tenantA, "class.hold.t", "t-v1", RiskLow, Reversible, nil)
	requireClassification(t, v1, 1, StatePending)
	if v1["classified_by"] != principal || v1["approved_by"] != nil || v1["classification_change_request_id"] != nil || v1["description"] != "Tool T as registered" {
		t.Fatalf("held v1 = %v", v1)
	}
	got := postVersion(t, handler, tenantA, "class.hold.t", "t-v2", RiskHigh, Irreversible, &v2)
	requireClassification(t, got, 2, StateDeclared)
	if got["description"] != "v2" || got["classified_by"] != principal {
		t.Fatalf("declared v2 = %v", got)
	}
	requireClassification(t, postVersion(t, handler, tenantA, "class.hold.t", "t-v3", RiskMedium, Irreversible, nil), 3, StatePending)

	createTool(t, handler, tenantA, "class.hold.u", "Tool U")
	requireClassification(t, postVersion(t, handler, tenantA, "class.hold.u", "u-v1", RiskHigh, Irreversible, nil), 1, StateDeclared)
	requireClassification(t, postVersion(t, handler, tenantA, "class.hold.u", "u-v2", RiskHigh, Compensable, nil), 2, StatePending)
	// v2 is held with no change request: v3 is compared with high and irreversible.
	requireClassification(t, postVersion(t, handler, tenantA, "class.hold.u", "u-v3", RiskLow, Reversible, nil), 3, StatePending)
	requireClassification(t, postVersion(t, handler, tenantA, "class.hold.u", "u-v4", RiskHigh, Irreversible, nil), 4, StateDeclared)

	// The event of the held v1: its classification and the digest of the stored description.
	var data string
	if err := fx.admin.QueryRow(`SELECT payload->'data' FROM outbox_events WHERE tenant_id = $1 AND idempotency_key = 't-v1'`, tenantA).Scan(&data); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(data), &fields); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("Tool T as registered"))
	if fields["classification"] != StatePending || fields["description_sha256"] != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("held version event data = %v", fields)
	}
	for _, query := range []string{
		`SELECT payload->'data'::text FROM outbox_events WHERE tenant_id = $1 AND event_type = 'agp.tool.version.created'`,
		`SELECT payload_redacted::text FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.version.create'`,
	} {
		rows, err := fx.admin.Query(query, tenantA)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for rows.Next() {
			var text string
			if err = rows.Scan(&text); err != nil {
				t.Fatal(err)
			}
			n++
			if uuidShaped.MatchString(text) || strings.Contains(text, "Tool T as registered") {
				t.Fatalf("%s: a UUID or the description in %s", query, text)
			}
		}
		rows.Close()
		if n != 7 {
			t.Fatalf("%s: %d rows, want 7", query, n)
		}
	}

	// GET and list report the same fields.
	assertJSON(t, call(t, handler, http.MethodGet, "/v1/tools/class.hold.t/versions/1", tenantA, "admin", "", "", nil), 200, v1)
	list := decode(t, call(t, handler, http.MethodGet, "/v1/tools/class.hold.t/versions", tenantA, "admin", "", "", nil).Body.Bytes())
	items, _ := list["items"].([]any)
	if len(items) != 3 || canonical(t, items[0]) != canonical(t, v1) || canonical(t, items[1]) != canonical(t, got) {
		t.Fatalf("list = %v", list)
	}
	// Replay with the same key and body returns the same version; another description under it is 409.
	assertJSON(t, call(t, handler, http.MethodPost, "/v1/tools/class.hold.t/versions", tenantA, "agent-owner", "t-v2", "", versionBody(RiskHigh, Irreversible, &v2)), 201, got)
	other := "another description"
	assertError(t, call(t, handler, http.MethodPost, "/v1/tools/class.hold.t/versions", tenantA, "agent-owner", "t-v2", "", versionBody(RiskHigh, Irreversible, &other)),
		409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict")
}

// inAppTenant runs fn as tenancy_app with tenant bound and commits.
func inAppTenant(fx *pgFixture, tenant string, fn func(ctx context.Context, tx *sql.Tx) error) error {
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

func pqCode(err error) (*pq.Error, bool) {
	var pe *pq.Error
	return pe, errors.As(err, &pe)
}

// TestDBRefusesUnheldLowering: governance 0034's insert guard and CHECK hold the rule whatever
// writes the row; versions and the tool's description cannot be changed.
func TestDBRefusesUnheldLowering(t *testing.T) {
	fx := startFixture(t)
	const tool = "01999999-0000-7000-8000-0000000000a7"
	if _, err := fx.admin.Exec(`INSERT INTO tools (id, tenant_id, name, description, version, created_at, updated_at, idempotency_key)
		VALUES ($1, $2, 'class.db.t', 'T', 1, now(), now(), 'db-tool')`, tool, tenantA); err != nil {
		t.Fatal(err)
	}
	n := 0
	insert := func(columns, values string, args ...any) error {
		n++
		return inAppTenant(fx, tenantA, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, fmt.Sprintf(`INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, json_schema, environments, created_at,
				idempotency_key%s) VALUES ('01999999-0000-7000-8000-%012d', $1, $2, $3, '{"type":"object"}', ARRAY['local'], now(), 'db-v%d'%s)`,
				columns, 0xd00+n, n, values), append([]any{tenantA, tool}, args...)...)
			return err
		})
	}
	classified := func(ordinal int, class, risk, rev string) error {
		return insert(", classification, classified_by, description, base_risk, reversibility", ", $4, $5, 'd', $6::agp_tool_base_risk, $7::agp_tool_reversibility",
			ordinal, class, principal, risk, rev)
	}
	const guardMessage = "a tool version is held exactly when it lowers the previous class"
	requireGuard := func(err error, what string) {
		t.Helper()
		if pe, ok := pqCode(err); !ok || pe.Code != "23514" || pe.Message != guardMessage {
			t.Fatalf("%s: %v, want 23514 %q", what, err, guardMessage)
		}
	}
	// No default: a row that names no classification is refused.
	err := insert(", base_risk, reversibility", ", 'high', 'irreversible'", 1)
	if pe, ok := pqCode(err); !ok || pe.Code != "23502" {
		t.Fatalf("insert without a classification: %v, want 23502", err)
	}
	requireGuard(classified(1, ClassDeclared, RiskLow, Reversible), "a declared first version below high and irreversible")
	requireGuard(classified(1, ClassHeld, RiskHigh, Irreversible), "a held first version at high and irreversible")
	if err = classified(1, ClassHeld, RiskLow, Reversible); err != nil {
		t.Fatalf("a held first version: %v", err)
	}
	// v1 is held without an approval: v2 is compared with high and irreversible.
	requireGuard(classified(2, ClassDeclared, RiskLow, Reversible), "a declared v2 after a pending v1")
	if err = classified(2, ClassHeld, RiskLow, Reversible); err != nil {
		t.Fatalf("a held v2: %v", err)
	}
	err = insert(", classification, description, base_risk, reversibility", ", 'held', 'd', 'low', 'reversible'", 3)
	if pe, ok := pqCode(err); !ok || pe.Code != "23514" || pe.Constraint != "tool_versions_classification" {
		t.Fatalf("a held version without its classifying principal: %v, want 23514 tool_versions_classification", err)
	}
	// Versions stay immutable (0002): the application role holds no UPDATE, and the trigger refuses everyone.
	err = inAppTenant(fx, tenantA, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE tool_versions SET classification = 'declared' WHERE tool_id = $1`, tool)
		return err
	})
	if pe, ok := pqCode(err); !ok || pe.Code != "42501" {
		t.Fatalf("application role updates a version: %v, want 42501", err)
	}
	_, err = fx.admin.Exec(`UPDATE tool_versions SET classification = 'declared' WHERE tool_id = $1`, tool)
	if pe, ok := pqCode(err); !ok || pe.Code != "40001" {
		t.Fatalf("owner updates a version: %v, want 40001", err)
	}
	err = inAppTenant(fx, tenantA, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE tools SET description = 'x' WHERE id = $1`, tool)
		return err
	})
	if pe, ok := pqCode(err); !ok || pe.Code != "42501" {
		t.Fatalf("application role updates a tool description: %v, want 42501", err)
	}
}

// insertChangeRequest writes one tool_classification change request as the superuser (valid
// under governance 0016 and 0032): pending, or rejected by a change-approver.
func insertChangeRequest(t *testing.T, fx *pgFixture, id, tenant, toolName, state string, created, expires time.Time) {
	t.Helper()
	insertChangeRequestBy(t, fx, id, tenant, toolName, "operator", created, expires)
	if state == "rejected" {
		rejectChangeRequest(t, fx, id)
	}
}

// insertChangeRequestBy writes one pending tool_classification change request made by makerRole.
func insertChangeRequestBy(t *testing.T, fx *pgFixture, id, tenant, toolName, makerRole string, created, expires time.Time) {
	t.Helper()
	payload := fmt.Sprintf(`{"tool_name":%q,"tool_version":1,"base_risk":"low","reversibility":"reversible"}`, toolName)
	if _, err := fx.admin.Exec(`INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		state, created_at, expires_at, idempotency_key, request_sha256)
		VALUES ($1::uuid, $2::uuid, 'tool_classification', 'tool-class:' || $3::text || '@1', $4::jsonb, repeat('a', 64), $5::uuid, $8, 'pending', $6, $7,
		'cr-' || $1::uuid::text, repeat('b', 64))`, id, tenant, toolName, payload, principal, created, expires, makerRole); err != nil {
		t.Fatal(err)
	}
}

// TestPreRollAgentOwnerRequestHoldsLowering: a tool_classification request an
// agent-owner filed under the v1 matrix (fixture SQL, as v1 stored it) still blocks the tool's
// risk-lowering versions while it is pending and unexpired: 412 classification_pending naming the
// request, and nothing written. Once the clock passes its expires_at, the same version is created
// and held. The block ignores the maker role (openClassification), so the upgrade fails closed.
func TestPreRollAgentOwnerRequestHoldsLowering(t *testing.T) {
	fx := startFixture(t)
	handler := newHandler(t, fx.app, true, nil)
	c := handlerClock
	createTool(t, handler, tenantA, "class.preroll.t", "T")
	requireClassification(t, postVersion(t, handler, tenantA, "class.preroll.t", "pr-v1", RiskHigh, Irreversible, nil), 1, StateDeclared)
	const preRoll = "01999999-0000-7000-8000-0000000000f4"
	expires := c.Add(72 * time.Hour)
	insertChangeRequestBy(t, fx, preRoll, tenantA, "class.preroll.t", "agent-owner", c, expires)

	before := counts(t, fx.admin, tenantA)
	rec := call(t, handler, http.MethodPost, "/v1/tools/class.preroll.t/versions", tenantA, "operator", "pr-held", "", versionBody(RiskLow, Reversible, nil))
	assertError(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "classification pending")
	var body struct {
		Details []string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Details) != 2 || body.Details[0] != "classification_pending" || body.Details[1] != "change_request_id="+preRoll {
		t.Fatalf("412 details = %v", body.Details)
	}
	if after := counts(t, fx.admin, tenantA); after != before {
		t.Fatalf("the refused version wrote state: %v -> %v", before, after)
	}

	// The harness clock past expires_at: the same version is created and held.
	late := NewHandler(NewService(fx.app, WithClock(func() time.Time { return expires.Add(time.Minute) }),
		WithPack(func(context.Context) bool { return true })))
	rec = call(t, late, http.MethodPost, "/v1/tools/class.preroll.t/versions", tenantA, "operator", "pr-held", "", versionBody(RiskLow, Reversible, nil))
	if rec.Code != 201 {
		t.Fatalf("after expiry = %d %s", rec.Code, rec.Body.String())
	}
	requireClassification(t, decode(t, rec.Body.Bytes()), 2, StatePending)
}

func rejectChangeRequest(t *testing.T, fx *pgFixture, id string) {
	t.Helper()
	if _, err := fx.admin.Exec(`UPDATE sod_change_requests SET state = 'rejected', checker_principal_id = '01999999-0000-7000-8000-0000000000ab',
		checker_role = 'change-approver', decided_at = created_at + interval '1 minute',
		evidence_ref = 'tenants/' || tenant_id::text || '/sod/' || tenant_id::text || '/' || id::text || '.json', evidence_sha256 = repeat('e', 64)
		WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
}

// TestHeldVersionWaitsForOpenReview: a version that would be held while another
// version of the tool has a pending, unexpired tool_classification change request in the same
// tenant is 412 classification_pending naming it and writes nothing; raising versions pass; a
// decided or expired request no longer blocks.
func TestHeldVersionWaitsForOpenReview(t *testing.T) {
	fx := startFixture(t)
	handler := newHandler(t, fx.app, true, nil)
	c := handlerClock
	createTool(t, handler, tenantA, "class.wait.t", "T")
	const foreign = "01999999-0000-7000-8000-0000000000f1"
	insertChangeRequest(t, fx, foreign, tenantB, "class.wait.t", "pending", c, c.Add(72*time.Hour))
	requireClassification(t, postVersion(t, handler, tenantA, "class.wait.t", "w-v1", RiskLow, Reversible, nil), 1, StatePending)

	const open = "01999999-0000-7000-8000-0000000000f2"
	insertChangeRequest(t, fx, open, tenantA, "class.wait.t", "pending", c, c.Add(72*time.Hour))
	before := counts(t, fx.admin, tenantA)
	rec := call(t, handler, http.MethodPost, "/v1/tools/class.wait.t/versions", tenantA, "agent-owner", "w-held", "", versionBody(RiskMedium, Compensable, nil))
	assertError(t, rec, 412, "ERROR_CODE_V1_FAILED_PRECONDITION", "classification pending")
	var body struct {
		Details []string `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Details) != 2 || body.Details[0] != "classification_pending" || body.Details[1] != "change_request_id="+open {
		t.Fatalf("412 details = %v", body.Details)
	}
	if after := counts(t, fx.admin, tenantA); after != before {
		t.Fatalf("the refused version wrote state: %v -> %v", before, after)
	}
	requireClassification(t, postVersion(t, handler, tenantA, "class.wait.t", "w-v2", RiskHigh, Irreversible, nil), 2, StateDeclared)

	rejectChangeRequest(t, fx, open)
	requireClassification(t, postVersion(t, handler, tenantA, "class.wait.t", "w-v3", RiskLow, Reversible, nil), 3, StatePending)

	// A pending request whose window has passed does not block.
	createTool(t, handler, tenantA, "class.wait.e", "E")
	insertChangeRequest(t, fx, "01999999-0000-7000-8000-0000000000f3", tenantA, "class.wait.e", "pending", c.Add(-2*time.Hour), c.Add(-time.Hour))
	requireClassification(t, postVersion(t, handler, tenantA, "class.wait.e", "e-v1", RiskLow, Reversible, nil), 1, StatePending)
}
