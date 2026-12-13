package main

import (
	"context"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

func auditRecord(outcome string) identity.AuditRecord {
	return identity.AuditRecord{Outcome: outcome, Result: "ok", IssuerName: "agent-guard", TenantID: tenantA, PrincipalID: principalA,
		ActionID: "01900000-0000-7000-8000-0000000000d1", RequestID: "01900000-0000-7000-8000-0000000000d1",
		TraceID: "0123456789abcdef0123456789abcdef", SpanID: "0123456789abcdef", IdempotencyKey: "session-secret"}
}

// TestIdentityAuditSinkRefuses (F20): a record without a UUIDv7 tenant or principal, or with an
// unknown outcome, is refused before any query; no database or a failing database is an error
// (so identity fails the login or logout closed); each refusal is counted as failed.
func TestIdentityAuditSinkRefuses(t *testing.T) {
	db, _ := fakeEntDB(t)
	m := newCompositionMetrics()
	d := &deps{metrics: m}
	if err := d.registerCompletionMetrics(); err != nil {
		t.Fatal(err)
	}
	sink := identityAuditSink{db: db, result: d.completionMetrics.identityAudit}
	for name, rec := range map[string]identity.AuditRecord{
		"tenant_not_uuid": func() identity.AuditRecord { r := auditRecord("login"); r.TenantID = "tenant-a"; return r }(),
		"tenant_v4": func() identity.AuditRecord {
			r := auditRecord("login")
			r.TenantID = "01900000-0000-4000-8000-00000000000a"
			return r
		}(),
		"principal_empty":    func() identity.AuditRecord { r := auditRecord("logout"); r.PrincipalID = ""; return r }(),
		"principal_not_uuid": func() identity.AuditRecord { r := auditRecord("logout"); r.PrincipalID = "alice"; return r }(),
		"unknown_outcome":    auditRecord("login_failed"),
	} {
		if err := sink.Record(context.Background(), rec); !errors.Is(err, errIdentityAuditInvalid) {
			t.Fatalf("%s: %v, want errIdentityAuditInvalid", name, err)
		}
	}
	if err := (identityAuditSink{}).Record(context.Background(), auditRecord("login")); err == nil {
		t.Fatal("no database accepted")
	}
	// The fake database answers only the tenant binding: the audit append fails, so Record fails.
	if err := sink.Record(context.Background(), auditRecord("login")); err == nil {
		t.Fatal("database failure swallowed")
	}
	if got := metricValue(t, m, "control_api_identity_audit_total", "result", "failed"); got != 6 {
		t.Fatalf("failed counted %v, want 6", got)
	}
}

// TestIdentityAuditOnlyWithDatabase (F21): the /auth handler's audit sink is the audit chain
// only when a database is configured; without one Audit stays nil (unchanged).
func TestIdentityAuditOnlyWithDatabase(t *testing.T) {
	_, with, _ := testComposition(t, nil)
	if _, ok := with.identityDeps().Audit.(identityAuditSink); !ok {
		t.Fatalf("with a database the audit sink is %T", with.identityDeps().Audit)
	}
	_, without, _ := testComposition(t, func(d *deps) { d.db = nil })
	if without.identityDeps().Audit != nil {
		t.Fatalf("without a database the audit sink is %T, want nil", without.identityDeps().Audit)
	}
	if without.identityDeps().Store == nil {
		t.Fatal("session store not passed to /auth")
	}
}
