package kill

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
