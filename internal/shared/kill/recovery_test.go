package kill

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"gopkg.in/yaml.v3"
)

// recovery unit tests. The state machine itself (decideAcknowledge,
// decideReenable, validateReenable, ActiveAt) is pure and storage-free, so it is
// exercised directly with constructed KillRecord fixtures (the same style as this
// package's existing rec()/testKey()/actorCtx() helpers in precedence_test.go). The
// HTTP-level 401/403/400/503 checks reuse http.go's NewService(nil, pub)/serve/assertError
// convention from TestEngageAPIFailureModes: db == nil is checked immediately after
// authorize(), before any lookup, so those statuses are reachable without Postgres.
// Cross-tenant/unknown-id 404 for these lookups needs a real RLS-scoped SELECT (Postgres);
// it is not named by this change's unit -run selector and is recorded as a limitation --
// the identical WHERE tenant_id = ... RLS mechanism is already integration-tested for
// kill_records by TestKillEngageIdempotentReplayAndConflict.

func ackedRecord(scope Scope, scopeID string, ackAt *time.Time) KillRecord {
	r := rec(scope, scopeID)
	if ackAt != nil {
		principal := operatorID
		r.AckAt, r.AckPrincipalID = ackAt, &principal
	}
	return r
}

func reenableBody(scope, scopeID string, evidence *string) ReenableInput {
	return ReenableInput{Scope: &scope, ScopeID: &scopeID, Evidence: evidence}
}

// TestScopeValidation: validateReenable/decideReenable reject malformed and mismatched
// scope confirmations before ever considering the acknowledgement/idempotency state
// (spec "Re-enable of a different scope fails closed").
func TestScopeValidation(t *testing.T) {
	ack := t0
	record := ackedRecord(ScopeAgent, agentA, &ack)

	cases := map[string]ReenableInput{
		"missing_scope":              {ScopeID: strPtr(agentA)},
		"missing_scope_id":           {Scope: strPtr("agent")},
		"unknown_scope":              reenableBody("workspace", agentA, nil),
		"malformed_scope_id":         reenableBody("agent", "not-a-uuid", nil),
		"different_scope":            reenableBody("tool", "dataset.write", nil),
		"different_scope_id":         reenableBody("agent", agentB, nil),
		"right_id_shape_wrong_scope": reenableBody("agent_version", agentA, nil),
		"bad_evidence_chars":         reenableBody("agent", agentA, strPtr("evil\x00control")),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := validateReenable(record, in); err != ErrInvalid {
				t.Fatalf("validateReenable(%s) = %v, want ErrInvalid", name, err)
			}
			if _, outcome, err := decideReenable(record, in, t0); err != ErrInvalid || outcome != outcomeApply {
				t.Fatalf("decideReenable(%s) = (%v, %v), want (outcomeApply, ErrInvalid)", name, outcome, err)
			}
		})
	}

	valid := reenableBody("agent", agentA, strPtr("post-incident: confirmed benign"))
	req, err := validateReenable(record, valid)
	if err != nil {
		t.Fatalf("validateReenable(valid) = %v", err)
	}
	if req.scope != ScopeAgent || req.scopeID != agentA || req.digest == "" {
		t.Fatalf("validateReenable(valid) = %+v", req)
	}
	// Evidence changes the digest (it is part of what a replay must match).
	reqNoEvidence, err := validateReenable(record, reenableBody("agent", agentA, nil))
	if err != nil {
		t.Fatal(err)
	}
	if reqNoEvidence.digest == req.digest {
		t.Fatal("evidence did not change the digest")
	}
}

func strPtr(s string) *string { return &s }

// TestExpiry: ActiveAt combines natural expiry and re-enable; a re-enabled kill is
// inactive regardless of expires_at, and MTTKMs (viewOf) is ack_at - created_at in ms.
func TestExpiry(t *testing.T) {
	base := rec(ScopeTool, "dataset.write")
	base.CreatedAt = t0

	t.Run("no_expiry_stays_active", func(t *testing.T) {
		if !base.ActiveAt(t0.Add(365 * 24 * time.Hour)) {
			t.Fatal("persistent kill (no expiry) went inactive")
		}
	})

	t.Run("future_expiry_active_then_inactive", func(t *testing.T) {
		exp := t0.Add(time.Hour)
		r := base
		r.ExpiresAt = &exp
		if !r.ActiveAt(t0.Add(30 * time.Minute)) {
			t.Fatal("kill inactive before its expiry")
		}
		if r.ActiveAt(t0.Add(2 * time.Hour)) {
			t.Fatal("kill still active after its expiry")
		}
	})

	t.Run("reenabled_is_inactive_even_before_natural_expiry", func(t *testing.T) {
		exp := t0.Add(24 * time.Hour) // far in the future: would still be "active" on expiry alone
		reenabledAt := t0.Add(5 * time.Minute)
		principal := operatorID
		r := base
		r.ExpiresAt, r.ReenabledAt, r.ReenablePrincipalID = &exp, &reenabledAt, &principal
		if r.ActiveAt(t0.Add(6 * time.Minute)) {
			t.Fatal("re-enabled kill is still reported active (recovery would not restore the scope)")
		}
	})

	t.Run("persistent_kill_reenabled_is_inactive", func(t *testing.T) {
		reenabledAt := t0.Add(time.Minute)
		principal := operatorID
		r := base // ExpiresAt nil: persistent
		r.ReenabledAt, r.ReenablePrincipalID = &reenabledAt, &principal
		if r.ActiveAt(t0.Add(365 * 24 * time.Hour)) {
			t.Fatal("re-enabled persistent kill is still reported active")
		}
	})

	t.Run("mttk_ms_is_ack_minus_engaged", func(t *testing.T) {
		ack := t0.Add(1500 * time.Millisecond)
		r := ackedRecord(ScopeTool, "dataset.write", &ack)
		r.CreatedAt = t0
		view := viewOf(r, t0)
		if view.MTTKMs == nil || *view.MTTKMs != 1500 {
			t.Fatalf("mttk_ms = %v, want 1500", view.MTTKMs)
		}
	})

	t.Run("mttk_ms_absent_before_acknowledge", func(t *testing.T) {
		r := rec(ScopeTool, "dataset.write")
		view := viewOf(r, t0)
		if view.MTTKMs != nil {
			t.Fatalf("mttk_ms = %v, want nil before acknowledge", view.MTTKMs)
		}
	})

	// recoveryStatus/viewOf.Status expose "expired" per the
	// spec's engaged -> acknowledged -> reenabled|expired diagram. Reenabled always wins
	// (terminal); expiry can follow either engaged or acknowledged; neither beats reenabled.
	t.Run("status_engaged", func(t *testing.T) {
		if got := recoveryStatus(base, t0); got != "engaged" {
			t.Fatalf("status = %q, want engaged", got)
		}
	})

	t.Run("status_acknowledged", func(t *testing.T) {
		ack := t0.Add(time.Minute)
		r := ackedRecord(ScopeTool, "dataset.write", &ack)
		if got := recoveryStatus(r, t0.Add(2*time.Minute)); got != "acknowledged" {
			t.Fatalf("status = %q, want acknowledged", got)
		}
	})

	t.Run("status_expired_never_acknowledged", func(t *testing.T) {
		exp := t0.Add(time.Hour)
		r := base
		r.ExpiresAt = &exp
		if got := recoveryStatus(r, exp); got != "expired" {
			t.Fatalf("status at exactly expires_at = %q, want expired", got)
		}
		if got := recoveryStatus(r, exp.Add(time.Hour)); got != "expired" {
			t.Fatalf("status long after expires_at = %q, want expired", got)
		}
	})

	t.Run("status_expired_after_acknowledged", func(t *testing.T) {
		exp := t0.Add(time.Hour)
		ack := t0.Add(30 * time.Minute)
		r := ackedRecord(ScopeTool, "dataset.write", &ack)
		r.ExpiresAt = &exp
		// Before expiry: acknowledged. After: expired -- spec's acknowledged -> expired edge.
		if got := recoveryStatus(r, t0.Add(45*time.Minute)); got != "acknowledged" {
			t.Fatalf("status before expiry = %q, want acknowledged", got)
		}
		if got := recoveryStatus(r, exp.Add(time.Minute)); got != "expired" {
			t.Fatalf("status after expiry = %q, want expired", got)
		}
	})

	t.Run("status_reenabled_beats_expired", func(t *testing.T) {
		exp := t0.Add(time.Hour)
		reenabledAt := t0.Add(30 * time.Minute)
		principal := operatorID
		r := base
		r.ExpiresAt, r.ReenabledAt, r.ReenablePrincipalID = &exp, &reenabledAt, &principal
		if got := recoveryStatus(r, exp.Add(time.Hour)); got != "reenabled" {
			t.Fatalf("status = %q, want reenabled even long after expires_at", got)
		}
	})
}

func newRecoveryHandler(t *testing.T) http.Handler {
	t.Helper()
	resetHTTP()
	t.Cleanup(resetHTTP)
	signer, verifier := testKey(t, "kill-test-1")
	pub := newTestPublisher(t, NewMemoryRecords(), newMem(), mustFileStore(t), signer, verifier, newClock(t0))
	svc := NewService(nil, pub)
	if err := RegisterRecoveryRoutes(svc); err != nil {
		t.Fatal(err)
	}
	return NewHandler(svc)
}

func mustFileStore(t *testing.T) *FileStore {
	t.Helper()
	fs, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func ackRequestFor(t testing.TB, ctx context.Context, id, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/kill/"+id+"/ack", strings.NewReader(body))
	return r.WithContext(ctx)
}

// TestAcknowledgement: decideAcknowledge is first-write-wins and idempotent (never 409),
// except that an expired, never-acknowledged kill refuses acknowledge entirely
// (expired is terminal). The HTTP surface enforces
// authn/authz/body-shape before ever reaching storage.
func TestAcknowledgement(t *testing.T) {
	if outcome, err := decideAcknowledge(rec(ScopeAgent, agentA), t0); outcome != outcomeApply || err != nil {
		t.Fatalf("unacknowledged record = (%v, %v), want (outcomeApply, nil)", outcome, err)
	}
	ack := t0
	if outcome, err := decideAcknowledge(ackedRecord(ScopeAgent, agentA, &ack), t0); outcome != outcomeReplay || err != nil {
		t.Fatalf("already-acknowledged record = (%v, %v), want (outcomeReplay, nil)", outcome, err)
	}
	// Expired and never acknowledged: acknowledge is refused (terminal), not silently applied.
	expiredUnacked := rec(ScopeAgent, agentA)
	exp := t0.Add(time.Hour)
	expiredUnacked.ExpiresAt = &exp
	if outcome, err := decideAcknowledge(expiredUnacked, exp.Add(time.Minute)); err != ErrPrecondition {
		t.Fatalf("expired unacknowledged record = (%v, %v), want (_, ErrPrecondition)", outcome, err)
	}
	// Acknowledged before it later expired: acknowledge still replays (the original success
	// is preserved), it never suddenly starts erroring just because time has passed.
	ackedThenExpired := ackedRecord(ScopeAgent, agentA, &ack)
	ackedThenExpired.ExpiresAt = &exp
	if outcome, err := decideAcknowledge(ackedThenExpired, exp.Add(time.Minute)); outcome != outcomeReplay || err != nil {
		t.Fatalf("acknowledged-then-expired record = (%v, %v), want (outcomeReplay, nil)", outcome, err)
	}

	h := newRecoveryHandler(t)
	noTenant := WithActor(context.Background(), Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "k-ack-1"})
	assertError(t, serve(h, ackRequestFor(t, noTenant, agentA, "{}")), 401, "ERROR_CODE_V1_UNAUTHENTICATED")

	for _, role := range []string{"reviewer", "auditor", "unknown"} {
		assertError(t, serve(h, ackRequestFor(t, actorCtx(t, tenantA, role), agentA, "{}")), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	}

	operator := actorCtx(t, tenantA, "operator")
	for name, body := range map[string]string{
		"empty":         ``,
		"null":          `null`,
		"unknown_field": `{"reason":"trust me"}`,
		"trailing":      `{}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			assertError(t, serve(h, ackRequestFor(t, operator, agentA, body)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}

	// Well-formed and authorized, but no Postgres wired (db == nil): 503, matching
	// http.go's own TestEngageAPIFailureModes precedent for the same nil-db case.
	assertError(t, serve(h, ackRequestFor(t, operator, agentA, "{}")), 503, "ERROR_CODE_V1_UNAVAILABLE")
}

func reenableRequestFor(t testing.TB, ctx context.Context, id, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/kill/"+id+"/reenable", strings.NewReader(body))
	return r.WithContext(ctx)
}

// TestRecoveryStateTransitions: the full engaged -> acknowledged -> reenabled|expired
// machine (spec), pure and exhaustive, plus the HTTP surface's pre-storage failure modes.
func TestRecoveryStateTransitions(t *testing.T) {
	engaged := rec(ScopeAgent, agentA)
	ackAt := t0
	acked := ackedRecord(ScopeAgent, agentA, &ackAt)
	reenabledAt := t0.Add(time.Minute)
	principal := operatorID
	confirmed, err := validateReenable(acked, reenableBody("agent", agentA, strPtr("resolved")))
	if err != nil {
		t.Fatal(err)
	}
	reenabled := acked
	reenabled.ReenabledAt, reenabled.ReenablePrincipalID, reenabled.ReenableDigest = &reenabledAt, &principal, confirmed.digest

	t.Run("engaged_unacknowledged_reenable_is_invalid", func(t *testing.T) {
		_, outcome, err := decideReenable(engaged, reenableBody("agent", agentA, nil), t0)
		if err != ErrInvalid || outcome != outcomeApply {
			t.Fatalf("decideReenable(engaged) = (%v, %v), want (outcomeApply, ErrInvalid)", outcome, err)
		}
	})

	t.Run("acknowledged_matching_scope_applies", func(t *testing.T) {
		req, outcome, err := decideReenable(acked, reenableBody("agent", agentA, strPtr("resolved")), t0)
		if err != nil || outcome != outcomeApply {
			t.Fatalf("decideReenable(acked) = (%+v, %v, %v)", req, outcome, err)
		}
	})

	t.Run("acknowledged_different_scope_fails_closed", func(t *testing.T) {
		_, outcome, err := decideReenable(acked, reenableBody("tool", "dataset.write", nil), t0)
		if err != ErrInvalid || outcome != outcomeApply {
			t.Fatalf("decideReenable(acked, wrong scope) = (%v, %v), want (outcomeApply, ErrInvalid)", outcome, err)
		}
	})

	t.Run("reenabled_same_confirmation_replays", func(t *testing.T) {
		_, outcome, err := decideReenable(reenabled, reenableBody("agent", agentA, strPtr("resolved")), t0)
		if err != nil || outcome != outcomeReplay {
			t.Fatalf("decideReenable(reenabled, same body) = (%v, %v), want (outcomeReplay, nil)", outcome, err)
		}
	})

	t.Run("reenabled_different_confirmation_conflicts", func(t *testing.T) {
		_, outcome, err := decideReenable(reenabled, reenableBody("agent", agentA, strPtr("a different note")), t0)
		if err != ErrConflict {
			t.Fatalf("decideReenable(reenabled, different body) = (%v, %v), want ErrConflict", outcome, err)
		}
		_, outcome2, err2 := decideReenable(reenabled, reenableBody("agent", agentA, nil), t0)
		if err2 != ErrConflict {
			t.Fatalf("decideReenable(reenabled, no-evidence body) = (%v, %v), want ErrConflict", outcome2, err2)
		}
	})

	// Expired is terminal for re-enable too, whether or not
	// the kill was ever acknowledged, and regardless of an otherwise-valid confirmation.
	t.Run("expired_unacknowledged_reenable_is_precondition_failed", func(t *testing.T) {
		exp := t0.Add(time.Hour)
		expired := engaged
		expired.ExpiresAt = &exp
		_, outcome, err := decideReenable(expired, reenableBody("agent", agentA, nil), exp.Add(time.Minute))
		if err != ErrPrecondition {
			t.Fatalf("decideReenable(expired, unacknowledged) = (%v, %v), want ErrPrecondition", outcome, err)
		}
	})

	t.Run("expired_acknowledged_reenable_is_precondition_failed", func(t *testing.T) {
		exp := t0.Add(time.Hour)
		expiredAcked := acked
		expiredAcked.ExpiresAt = &exp
		_, outcome, err := decideReenable(expiredAcked, reenableBody("agent", agentA, strPtr("resolved")), exp.Add(time.Minute))
		if err != ErrPrecondition {
			t.Fatalf("decideReenable(expired, acknowledged) = (%v, %v), want ErrPrecondition", outcome, err)
		}
	})

	t.Run("reenabled_before_expiry_stays_reenabled_not_expired", func(t *testing.T) {
		// Already terminal-reenabled: the replay/conflict branch runs first, regardless of
		// how much time (even past a would-be expiry) has since passed.
		exp := t0.Add(time.Hour)
		reenabledWithExpiry := reenabled
		reenabledWithExpiry.ExpiresAt = &exp
		_, outcome, err := decideReenable(reenabledWithExpiry, reenableBody("agent", agentA, strPtr("resolved")), exp.Add(24*time.Hour))
		if err != nil || outcome != outcomeReplay {
			t.Fatalf("decideReenable(reenabled, long after expiry) = (%v, %v), want (outcomeReplay, nil)", outcome, err)
		}
	})

	// HTTP surface: authn/authz/body-shape are enforced before storage, exactly as for ack.
	h := newRecoveryHandler(t)
	noTenant := WithActor(context.Background(), Actor{PrincipalID: operatorID, Role: "operator", RequestID: requestID,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "k-reenable-1"})
	assertError(t, serve(h, reenableRequestFor(t, noTenant, agentA, `{"scope":"agent","scope_id":"`+agentA+`"}`)), 401, "ERROR_CODE_V1_UNAUTHENTICATED")

	operator := actorCtx(t, tenantA, "operator")
	for _, role := range []string{"reviewer", "auditor"} {
		assertError(t, serve(h, reenableRequestFor(t, actorCtx(t, tenantA, role), agentA, `{"scope":"agent","scope_id":"`+agentA+`"}`)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	}
	for name, body := range map[string]string{
		"empty":            ``,
		"null":             `null`,
		"missing_scope":    `{"scope_id":"` + agentA + `"}`,
		"missing_scope_id": `{"scope":"agent"}`,
		"unknown_field":    `{"scope":"agent","scope_id":"` + agentA + `","effect":"allow"}`,
	} {
		t.Run("http_400_"+name, func(t *testing.T) {
			assertError(t, serve(h, reenableRequestFor(t, operator, agentA, body)), 400, "ERROR_CODE_V1_INVALID_ARGUMENT")
		})
	}
	// Well-formed, authorized, but no Postgres wired: 503 (never reaches decideReenable's
	// scope/ack checks -- matching the same nil-db ordering as Engage and Acknowledge).
	assertError(t, serve(h, reenableRequestFor(t, operator, agentA, `{"scope":"agent","scope_id":"`+agentA+`"}`)), 503, "ERROR_CODE_V1_UNAVAILABLE")

	// The engage route, and the reenable route this change adds, coexist without collision
	// (httpregister.go's RegisterHTTP dedupe/reserved checks).
	assertError(t, serve(h, engageRequestFor(t, operator, `{"scope":"tool","scope_id":"dataset.write","reason":"r"}`)), 503, "ERROR_CODE_V1_UNAVAILABLE")
}

// Who and when on the kill views. viewDB below stands in for Postgres on the paths the views
// take (read, list, acknowledge, re-enable), so these tests run without Docker; tenancy and the
// real SQL are list_integration_test.go's (TestListItemsAreTenantScoped).

const (
	ackerID       = "01999999-0000-7000-8000-0000000000c2"
	reenablerID   = "01999999-0000-7000-8000-0000000000c3"
	firstAckerID  = "01999999-0000-7000-8000-0000000000c4"
	firstReenable = "01999999-0000-7000-8000-0000000000c5"
	readerID      = "01999999-0000-7000-8000-0000000000c6"
	viewKey       = "kill-view-key-1"
	viewEvidence  = "placeholder evidence note"
)

// viewEngagedAt is when every viewDB fixture kill was engaged: microseconds, the column's precision.
var viewEngagedAt = time.Date(2026, 9, 29, 11, 0, 0, 123456000, time.UTC)

// viewDB is a test-only database/sql driver ("kill-view-test"): SELECTs of kill_records answer
// its records filtered by the id and tenant the query binds (newest first for the list); an
// UPDATE of kill_records affects one row and changes nothing, unless loseNext holds a winner:
// then that UPDATE affects no row and the winner replaces the stored record of its id, as if
// a concurrent call had committed first; the tenant binding, the audit chain and the outbox
// insert succeed. Any other statement fails, so a path it does not know shows up as a 503.
type viewDB struct {
	mu       sync.Mutex
	tenant   string
	records  []KillRecord
	loseNext *KillRecord
}

var (
	registerViewDriver sync.Once
	viewDBs            sync.Map // DSN -> *viewDB
	viewDBSeq          struct {
		sync.Mutex
		n int
	}
)

type viewDriver struct{}

type viewConn struct{ db *viewDB }

type viewStmt struct {
	db    *viewDB
	query string
}

type viewRows struct {
	columns []string
	rows    [][]driver.Value
}

func (viewDriver) Open(dsn string) (driver.Conn, error) {
	db, ok := viewDBs.Load(dsn)
	if !ok {
		return nil, fmt.Errorf("kill-view-test: unknown database %q", dsn)
	}
	return viewConn{db: db.(*viewDB)}, nil
}
func (c viewConn) Prepare(query string) (driver.Stmt, error) {
	return viewStmt{db: c.db, query: query}, nil
}
func (viewConn) Close() error                { return nil }
func (c viewConn) Begin() (driver.Tx, error) { return c, nil }
func (viewConn) Commit() error               { return nil }
func (viewConn) Rollback() error             { return nil }
func (viewStmt) Close() error                { return nil }
func (viewStmt) NumInput() int               { return -1 }

func (s viewStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	if winner := s.db.loseNext; winner != nil && strings.Contains(s.query, "UPDATE kill_records") {
		s.db.loseNext = nil
		for i := range s.db.records {
			if s.db.records[i].ID == winner.ID {
				s.db.records[i] = *winner
			}
		}
		return driver.RowsAffected(0), nil
	}
	for _, known := range []string{"set_config('app.tenant_id'", "pg_advisory_xact_lock", "INSERT INTO audit_events", "INSERT INTO outbox_events", "UPDATE kill_records", "UPDATE a2a_peer_calls"} {
		if strings.Contains(s.query, known) {
			return driver.RowsAffected(1), nil
		}
	}
	return nil, fmt.Errorf("kill-view-test: unexpected statement %q", s.query)
}

func (s viewStmt) Query(args []driver.Value) (driver.Rows, error) {
	s.db.mu.Lock()
	defer s.db.mu.Unlock()
	switch {
	case strings.Contains(s.query, "current_setting('app.tenant_id'"):
		return &viewRows{columns: []string{"current_setting"}, rows: [][]driver.Value{{s.db.tenant}}}, nil
	case strings.Contains(s.query, "SHOW transaction_isolation"):
		return &viewRows{columns: []string{"transaction_isolation"}, rows: [][]driver.Value{{"read committed"}}}, nil
	case strings.Contains(s.query, "FROM audit_events"):
		return &viewRows{columns: []string{"event_hash"}}, nil
	case strings.Contains(s.query, "FROM kill_records"):
		return s.db.killRows(s.query, args), nil
	}
	return nil, fmt.Errorf("kill-view-test: unexpected query %q", s.query)
}

// killRows answers a SELECT of recordColumns: findByID binds (id, tenant), List binds the
// tenant first, loadRecords binds nothing and reads the bound tenant's rows.
func (db *viewDB) killRows(query string, args []driver.Value) *viewRows {
	arg := func(i int) string {
		if i < len(args) {
			if v, ok := args[i].(string); ok {
				return v
			}
		}
		return ""
	}
	var picked []KillRecord
	for _, r := range db.records {
		switch {
		case strings.Contains(query, "WHERE id = $1"):
			if r.ID == arg(0) && r.TenantID == arg(1) {
				picked = append(picked, r)
			}
		case strings.Contains(query, "WHERE tenant_id = $1"):
			if r.TenantID == arg(0) {
				picked = append(picked, r)
			}
		default:
			if r.TenantID == db.tenant {
				picked = append(picked, r)
			}
		}
	}
	sort.SliceStable(picked, func(i, j int) bool {
		if !picked[i].CreatedAt.Equal(picked[j].CreatedAt) {
			return picked[i].CreatedAt.After(picked[j].CreatedAt)
		}
		return picked[i].ID > picked[j].ID
	})
	rows := &viewRows{columns: strings.Split(recordColumns, ", ")}
	for _, r := range picked {
		rows.rows = append(rows.rows, []driver.Value{r.ID, r.TenantID, string(r.Scope), r.ScopeID, r.Reason, timeValue(r.ExpiresAt),
			r.ActorPrincipalID, r.CreatedAt, timeValue(r.AckAt), stringValue(r.AckPrincipalID), timeValue(r.ReenabledAt),
			stringValue(r.ReenablePrincipalID), textValue(r.ReenableDigest), stringValue(r.RecoveryAuditEventID), textValue(r.AgentID)})
	}
	return rows
}

func timeValue(t *time.Time) driver.Value {
	if t == nil {
		return nil
	}
	return *t
}

func stringValue(s *string) driver.Value {
	if s == nil {
		return nil
	}
	return *s
}

func textValue(s string) driver.Value {
	if s == "" {
		return nil
	}
	return s
}

func (r *viewRows) Columns() []string { return r.columns }
func (r *viewRows) Close() error      { return nil }
func (r *viewRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

// newViewHandler serves the kill routes over a viewDB holding records (tenant A).
func newViewHandler(t *testing.T, records ...KillRecord) (http.Handler, *Service) {
	t.Helper()
	h, svc, _ := newViewHandlerDB(t, records...)
	return h, svc
}

// newViewHandlerDB is newViewHandler that also returns the viewDB, to script a lost race.
func newViewHandlerDB(t *testing.T, records ...KillRecord) (http.Handler, *Service, *viewDB) {
	t.Helper()
	registerViewDriver.Do(func() { sql.Register("kill-view-test", viewDriver{}) })
	viewDBSeq.Lock()
	viewDBSeq.n++
	dsn := fmt.Sprintf("view-%d", viewDBSeq.n)
	viewDBSeq.Unlock()
	vdb := &viewDB{tenant: tenantA, records: records}
	viewDBs.Store(dsn, vdb)
	t.Cleanup(func() { viewDBs.Delete(dsn) })
	db, err := sql.Open("kill-view-test", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	resetHTTP()
	t.Cleanup(resetHTTP)
	signer, verifier := testKey(t, "kill-test-1")
	pub := newTestPublisher(t, NewMemoryRecords(), newMem(), mustFileStore(t), signer, verifier, newClock(t0))
	svc := NewService(db, pub, WithClock(func() time.Time { return viewEngagedAt.Add(time.Hour) }),
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err := RegisterRecoveryRoutes(svc); err != nil {
		t.Fatal(err)
	}
	return NewHandler(svc), svc, vdb
}

// actorAs is actorCtx with a chosen principal and idempotency key.
func actorAs(t testing.TB, tenant, principal, role, key string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID,
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: key})
}

// viewFixture is a kill of tenant A engaged by operatorID at viewEngagedAt. Its ids are fresh
// UUIDv7s, never one of the fixed fixture ids (newTestID's first id is tenant A's).
func viewFixture(scope Scope, scopeID string) KillRecord {
	r := rec(scope, scopeID)
	r.ID, r.CreatedAt, r.Reason = freshID(), viewEngagedAt, "view fixture "+scopeID
	return r
}

func freshID() string {
	id, err := NewID()
	if err != nil {
		panic(err)
	}
	return id
}

func acknowledgedBy(r KillRecord, principal string) KillRecord {
	at, auditID := viewEngagedAt.Add(90*time.Second), freshID()
	r.AckAt, r.AckPrincipalID, r.RecoveryAuditEventID = &at, &principal, &auditID
	return r
}

func reenabledBy(r KillRecord, principal, evidence string) KillRecord {
	at, auditID := viewEngagedAt.Add(3*time.Minute), freshID()
	ev := evidence
	r.ReenabledAt, r.ReenablePrincipalID, r.RecoveryAuditEventID = &at, &principal, &auditID
	r.ReenableDigest = reenableDigest(r.Scope, r.ScopeID, ev)
	return r
}

// decodeObject decodes a 200 JSON object answer.
func decodeObject(t *testing.T, what string, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatalf("%s = %d: %s", what, w.Code, w.Body.String())
	}
	return body
}

// objectOf is v as the JSON object a client reads.
func objectOf(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	var object map[string]any
	if err != nil || json.Unmarshal(raw, &object) != nil {
		t.Fatalf("marshal %+v: %v", v, err)
	}
	return object
}

// assertWhoWhen checks the who-and-when fields of one kill view: engaged at viewEngagedAt by
// operatorID; ack_principal_id present, null unless acker is given; reenable_principal_id only
// when reenabler is given.
func assertWhoWhen(t *testing.T, what string, view map[string]any, acker, reenabler string) {
	t.Helper()
	created, _ := view["created_at"].(string)
	if at, err := time.Parse(time.RFC3339Nano, created); err != nil || !at.Equal(viewEngagedAt) {
		t.Fatalf("%s: created_at = %v, want the engage time %s", what, view["created_at"], viewEngagedAt.Format(time.RFC3339Nano))
	}
	if view["actor_principal_id"] != operatorID {
		t.Fatalf("%s: actor_principal_id = %v, want the engaging principal %s", what, view["actor_principal_id"], operatorID)
	}
	ack, present := view["ack_principal_id"]
	switch {
	case !present:
		t.Fatalf("%s: ack_principal_id absent, want it present (null until acknowledged): %v", what, view)
	case acker == "" && ack != nil:
		t.Fatalf("%s: ack_principal_id = %v, want null before acknowledge", what, ack)
	case acker != "" && ack != acker:
		t.Fatalf("%s: ack_principal_id = %v, want the acknowledger %s", what, ack, acker)
	}
	re, present := view["reenable_principal_id"]
	switch {
	case reenabler == "" && present:
		t.Fatalf("%s: reenable_principal_id = %v, want it absent until re-enabled", what, re)
	case reenabler != "" && re != reenabler:
		t.Fatalf("%s: reenable_principal_id = %v, want the re-enabler %s", what, re, reenabler)
	}
}

// TestRecoveryViewNamesWhoAndWhen: GET /v1/kill/{id} says when the kill was engaged and by
// whom, who acknowledged it (null until then) and who re-enabled it (absent until then), for
// an engaged, an acknowledged and a re-enabled kill; Service.View answers the same.
func TestRecoveryViewNamesWhoAndWhen(t *testing.T) {
	engaged := viewFixture(ScopeTool, "dataset.write")
	acked := acknowledgedBy(viewFixture(ScopePurpose, "support.triage"), ackerID)
	reenabled := reenabledBy(acknowledgedBy(viewFixture(ScopeAgent, agentB), ackerID), reenablerID, viewEvidence)
	h, svc := newViewHandler(t, engaged, acked, reenabled)
	// The reader is none of the principals the views name, so a view naming its caller fails.
	operator := actorAs(t, tenantA, readerID, "operator", "")
	for _, c := range []struct {
		name             string
		record           KillRecord
		acker, reenabler string
		status           string
	}{
		{"engaged", engaged, "", "", "engaged"},
		{"acknowledged", acked, ackerID, "", "acknowledged"},
		{"reenabled", reenabled, ackerID, reenablerID, "reenabled"},
	} {
		view := decodeObject(t, "view of "+c.name, serve(h, viewRequest(operator, c.record.ID)))
		assertWhoWhen(t, "view of "+c.name, view, c.acker, c.reenabler)
		if view["status"] != c.status || view["id"] != c.record.ID {
			t.Fatalf("view of %s: id %v status %v", c.name, view["id"], view["status"])
		}
		if _, ok := view["agent_id"]; ok {
			t.Fatalf("view of %s (scope %s) carries agent_id: %v", c.name, c.record.Scope, view)
		}
		direct, err := svc.View(operator, c.record.ID)
		if err != nil {
			t.Fatalf("Service.View of %s: %v", c.name, err)
		}
		assertWhoWhen(t, "Service.View of "+c.name, objectOf(t, direct), c.acker, c.reenabler)
	}
}

// TestVersionKillViewCarriesAgentID: an agent_version kill's view, single and in the list,
// names the agent of its version; a version kill stored without one, and every other scope,
// carry no agent_id, even if a record of another scope held one (the schema forbids it; the
// view does not rely on that).
func TestVersionKillViewCarriesAgentID(t *testing.T) {
	owned := viewFixture(ScopeAgentVersion, agentVersionA)
	owned.AgentID = agentA
	unowned := viewFixture(ScopeAgentVersion, agentVersionB)
	agentKill := viewFixture(ScopeAgent, agentA)
	h, _ := newViewHandler(t, owned, unowned, agentKill)
	operator := actorCtx(t, tenantA, "operator")

	view := decodeObject(t, "view of the owned version kill", serve(h, viewRequest(operator, owned.ID)))
	if view["agent_id"] != agentA {
		t.Fatalf("version kill view: agent_id = %v, want the version's agent %s", view["agent_id"], agentA)
	}
	for name, r := range map[string]KillRecord{"unowned version kill": unowned, "agent kill": agentKill} {
		if v := decodeObject(t, "view of the "+name, serve(h, viewRequest(operator, r.ID))); v["agent_id"] != nil {
			t.Fatalf("%s view: agent_id = %v, want it absent", name, v["agent_id"])
		}
	}
	page := decodeObject(t, "list", serve(h, listRequest(operator, "")))
	items, _ := page["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("list holds %d items, want 3: %v", len(items), page)
	}
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		agent, has := item["agent_id"]
		if want := item["id"] == owned.ID; has != want || (want && agent != agentA) {
			t.Fatalf("version kill list item %v: agent_id = %v (present %v)", item["id"], agent, has)
		}
	}
	tool := viewFixture(ScopeTool, "dataset.write")
	tool.AgentID = agentA
	if v := objectOf(t, viewOf(tool, viewEngagedAt)); v["agent_id"] != nil {
		t.Fatalf("a tool kill's view carries agent_id %v", v["agent_id"])
	}
}

// TestAckAnswerNamesAcknowledger: the answer of POST /v1/kill/{id}/ack names the principal
// who acknowledged, beside who engaged and when; a repeat by someone else names the first
// acknowledger (first write wins).
func TestAckAnswerNamesAcknowledger(t *testing.T) {
	engaged := viewFixture(ScopeTool, "dataset.write")
	already := acknowledgedBy(viewFixture(ScopeTool, "dataset.read"), firstAckerID)
	h, _ := newViewHandler(t, engaged, already)
	acker := actorAs(t, tenantA, ackerID, "operator", "kill-ack-view-1")

	answer := decodeObject(t, "ack answer", serve(h, ackRequestFor(t, acker, engaged.ID, "{}")))
	assertWhoWhen(t, "ack answer", answer, ackerID, "")
	if answer["status"] != "acknowledged" {
		t.Fatalf("ack answer status = %v", answer["status"])
	}
	replay := decodeObject(t, "ack replay", serve(h, ackRequestFor(t, acker, already.ID, "{}")))
	assertWhoWhen(t, "ack replay", replay, firstAckerID, "")
}

// TestReenableAnswerNamesReenabler: the answer of POST /v1/kill/{id}/reenable names the
// principal who re-enabled, beside the acknowledger and who engaged; a replay of the same
// confirmation by someone else names the first re-enabler.
func TestReenableAnswerNamesReenabler(t *testing.T) {
	acked := acknowledgedBy(viewFixture(ScopeTool, "dataset.write"), ackerID)
	already := reenabledBy(acknowledgedBy(viewFixture(ScopeTool, "dataset.read"), ackerID), firstReenable, viewEvidence)
	h, _ := newViewHandler(t, acked, already)
	reenabler := actorAs(t, tenantA, reenablerID, "operator", "kill-reenable-view-1")
	body := func(r KillRecord) string {
		return `{"scope":"tool","scope_id":"` + r.ScopeID + `","evidence":"` + viewEvidence + `"}`
	}

	answer := decodeObject(t, "reenable answer", serve(h, reenableRequestFor(t, reenabler, acked.ID, body(acked))))
	assertWhoWhen(t, "reenable answer", answer, ackerID, reenablerID)
	if answer["status"] != "reenabled" {
		t.Fatalf("reenable answer status = %v", answer["status"])
	}
	replay := decodeObject(t, "reenable replay", serve(h, reenableRequestFor(t, reenabler, already.ID, body(already))))
	assertWhoWhen(t, "reenable replay", replay, ackerID, firstReenable)
}

// viewKeys is every key a kill view may carry; enforced_at only on the single read.
var viewKeys = map[string]bool{"id": true, "scope": true, "scope_id": true, "reason": true, "expires_at": true, "ack_at": true,
	"reenabled_at": true, "mttk_ms": true, "audit_event_id": true, "status": true, "created_at": true, "actor_principal_id": true,
	"agent_id": true, "ack_principal_id": true, "reenable_principal_id": true}

// enforcedAtKeys is every key of an enforced_at entry (EnforcementPointV1).
var enforcedAtKeys = map[string]bool{"point": true, "applies": true, "status": true, "last_poll_at": true}

// forbiddenKey matches a key no kill answer may carry at any depth.
var forbiddenKey = regexp.MustCompile(`tenant|idempotency|digest|sha256|evidence`)

// checkAnswerKeys walks every key of a kill answer: the list envelope is exactly items and
// next_cursor, each view holds only the view's keys (enforced_at on single reads only), each
// enforced_at entry only its own keys, and no key at any depth matches forbiddenKey.
func checkAnswerKeys(t *testing.T, name string, body map[string]any, single bool) {
	t.Helper()
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for key, child := range v {
				if forbiddenKey.MatchString(key) {
					t.Fatalf("%s carries key %s.%s, which no kill answer may carry", name, path, key)
				}
				walk(path+"."+key, child)
			}
		case []any:
			for _, child := range v {
				walk(path+"[]", child)
			}
		}
	}
	walk(name, body)
	view := func(v map[string]any) {
		for key, child := range v {
			switch {
			case viewKeys[key]:
			case key == "enforced_at" && single:
				entries, _ := child.([]any)
				for _, entry := range entries {
					for k := range entry.(map[string]any) {
						if !enforcedAtKeys[k] {
							t.Fatalf("%s carries key enforced_at[].%s, which an enforcement point never returns", name, k)
						}
					}
				}
			default:
				t.Fatalf("%s carries key %q, which a kill view never returns: %v", name, key, v)
			}
		}
	}
	if items, ok := body["items"].([]any); ok {
		if _, cursor := body["next_cursor"]; !cursor || len(body) != 2 {
			t.Fatalf("%s envelope keys are not exactly items and next_cursor: %v", name, body)
		}
		for _, item := range items {
			view(item.(map[string]any))
		}
		return
	}
	view(body)
}

// TestKillViewsNeverCarryDigestEvidenceOrKey: the list, the single read and the ack and
// re-enable answers carry only their documented keys at every depth, and never the tenant, the
// idempotency key sent, the re-enable evidence, a re-enable request digest or the reason's
// digest, by key or by value.
func TestKillViewsNeverCarryDigestEvidenceOrKey(t *testing.T) {
	engaged := viewFixture(ScopeTool, "dataset.write")
	acked := acknowledgedBy(viewFixture(ScopeTool, "dataset.read"), ackerID)
	reenabled := reenabledBy(acknowledgedBy(viewFixture(ScopeAgentVersion, agentVersionA), ackerID), reenablerID, viewEvidence)
	reenabled.AgentID = agentA
	h, _ := newViewHandler(t, engaged, acked, reenabled)
	operator := actorAs(t, tenantA, reenablerID, "operator", viewKey)
	reasonSum := sha256.Sum256([]byte("ent-harness/kill/reason/v1:" + reenabled.Reason))
	never := map[string]string{"the tenant": tenantA, "the idempotency key": viewKey, "the evidence": viewEvidence,
		"the re-enable digest": reenabled.ReenableDigest, "the reason's digest": hex.EncodeToString(reasonSum[:]),
		"the live re-enable digest": reenableDigest(acked.Scope, acked.ScopeID, viewEvidence)}

	type answer struct {
		w      *httptest.ResponseRecorder
		single bool
	}
	answers := map[string]answer{"list": {serve(h, listRequest(operator, "")), false}}
	for _, r := range []KillRecord{engaged, acked, reenabled} {
		answers["view of "+r.ScopeID] = answer{serve(h, viewRequest(operator, r.ID)), true}
	}
	answers["ack answer"] = answer{serve(h, ackRequestFor(t, operator, engaged.ID, "{}")), false}
	answers["reenable answer"] = answer{serve(h, reenableRequestFor(t, operator, acked.ID,
		`{"scope":"tool","scope_id":"dataset.read","evidence":"`+viewEvidence+`"}`)), false}
	for name, a := range answers {
		body := decodeObject(t, name, a.w)
		if items, ok := body["items"].([]any); ok && len(items) != 3 {
			t.Fatalf("list holds %d items, want 3", len(items))
		}
		checkAnswerKeys(t, name, body, a.single)
		for what, value := range never {
			if strings.Contains(a.w.Body.String(), value) {
				t.Fatalf("%s carries %s: %s", name, what, a.w.Body.String())
			}
		}
	}
}

// TestRaceLoserAnswerNamesTheWinner: an acknowledge or re-enable that loses its race to a
// concurrent one answers the stored winner's state, naming the winner's acknowledger or
// re-enabler, never the losing caller.
func TestRaceLoserAnswerNamesTheWinner(t *testing.T) {
	engaged := viewFixture(ScopeTool, "dataset.write")
	acked := acknowledgedBy(viewFixture(ScopeTool, "dataset.read"), ackerID)
	h, _, vdb := newViewHandlerDB(t, engaged, acked)

	ackWinner := acknowledgedBy(engaged, firstAckerID)
	vdb.mu.Lock()
	vdb.loseNext = &ackWinner
	vdb.mu.Unlock()
	answer := decodeObject(t, "ack race loser", serve(h, ackRequestFor(t, actorAs(t, tenantA, ackerID, "operator", "kill-ack-race-1"), engaged.ID, "{}")))
	assertWhoWhen(t, "ack race loser", answer, firstAckerID, "")

	reenableWinner := reenabledBy(acked, firstReenable, viewEvidence)
	vdb.mu.Lock()
	vdb.loseNext = &reenableWinner
	vdb.mu.Unlock()
	body := `{"scope":"tool","scope_id":"dataset.read","evidence":"` + viewEvidence + `"}`
	answer = decodeObject(t, "reenable race loser", serve(h, reenableRequestFor(t, actorAs(t, tenantA, reenablerID, "operator", "kill-reenable-race-1"), acked.ID, body)))
	assertWhoWhen(t, "reenable race loser", answer, ackerID, firstReenable)
}

// TestKillViewMatchesSpec: the kill view's schemas in api/openapi/platform-v1.yaml (the list
// item, the single read's view, the ack and re-enable answers) document exactly the keys a fully
// populated view sends, require exactly the keys a minimal view sends, and type the who-and-when
// fields as sent.
func TestKillViewMatchesSpec(t *testing.T) {
	raw, err := os.ReadFile("../../../api/openapi/platform-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	dig := func(v any, path ...string) map[string]any {
		for _, key := range path {
			if list, ok := v.([]any); ok && key == "0" && len(list) > 0 {
				v = list[0]
				continue
			}
			m, _ := v.(map[string]any)
			v = m[key]
		}
		m, _ := v.(map[string]any)
		return m
	}
	ok200 := []string{"responses", "200", "content", "application/json", "schema"}
	paths := dig(spec, "paths")
	schemas := map[string]map[string]any{
		"GET /v1/kill items":          dig(dig(paths, "/v1/kill", "get"), append(ok200, "properties", "items", "items")...),
		"GET /v1/kill/{id}":           dig(dig(paths, "/v1/kill/{id}", "get"), append(ok200, "allOf", "0")...),
		"POST /v1/kill/{id}/ack":      dig(dig(paths, "/v1/kill/{id}/ack", "post"), ok200...),
		"POST /v1/kill/{id}/reenable": dig(dig(paths, "/v1/kill/{id}/reenable", "post"), ok200...),
	}
	full := reenabledBy(acknowledgedBy(viewFixture(ScopeAgentVersion, agentVersionA), ackerID), reenablerID, viewEvidence)
	full.AgentID = agentA
	expires := viewEngagedAt.Add(24 * time.Hour)
	full.ExpiresAt = &expires
	fullKeys := keysOf(objectOf(t, viewOf(full, viewEngagedAt.Add(time.Hour))))
	minimalKeys := keysOf(objectOf(t, viewOf(viewFixture(ScopeTool, "dataset.write"), viewEngagedAt.Add(time.Hour))))
	if len(minimalKeys) != 11 || len(fullKeys) != 15 {
		t.Fatalf("a minimal view sends %d keys and a full one %d, want 11 and 15", len(minimalKeys), len(fullKeys))
	}
	for name, schema := range schemas {
		props, _ := schema["properties"].(map[string]any)
		if props == nil {
			t.Fatalf("%s: no view schema found", name)
		}
		if got := keysOf(props); !reflect.DeepEqual(got, fullKeys) {
			t.Fatalf("%s: documented properties = %v, a full view sends %v", name, got, fullKeys)
		}
		var required []string
		list, _ := schema["required"].([]any)
		for _, key := range list {
			required = append(required, fmt.Sprint(key))
		}
		sort.Strings(required)
		if !reflect.DeepEqual(required, minimalKeys) {
			t.Fatalf("%s: required = %v, a minimal view sends %v", name, required, minimalKeys)
		}
		for field, want := range map[string]string{"ack_principal_id": "[string null]", "reenable_principal_id": "string",
			"agent_id": "string", "created_at": "string date-time", "actor_principal_id": "string uuid"} {
			prop, _ := props[field].(map[string]any)
			got := fmt.Sprint(prop["type"])
			if strings.Contains(want, " ") && !strings.HasPrefix(want, "[") {
				got += " " + fmt.Sprint(prop["format"])
			}
			if got != want {
				t.Fatalf("%s: %s type = %s, the view sends %s", name, field, got, want)
			}
		}
	}
}

// keysOf is m's keys, sorted.
func keysOf(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
