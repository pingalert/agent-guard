package main

// Login and logout audit (X20). identity.Deps.Audit is the P0 audit hash chain
// when a database is configured: every login, logout and session expiry appends one audit row
// in a tenant-bound read-committed transaction. The actor is a digest of tenant and principal
// (as the runtime registry and the entitlement store write it); the session id (the record's
// idempotency key, a credential) and the event id are never stored. Any failure is returned, so
// the identity service fails the login or logout closed (503, session deleted).

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
)

var errIdentityAuditInvalid = errors.New("identity audit: invalid record")

// identityAuditActions maps the identity outcome to the audit action and the CloudEvent type.
var identityAuditActions = map[string][2]string{
	"login":           {"identity.login", "identity.session.created"},
	"logout":          {"identity.logout", "identity.session.revoked"},
	"session_expired": {"identity.session_expire", "identity.session.expired"},
}

// identityAuditSink is identity.AuditSink over the audit hash chain.
type identityAuditSink struct {
	db     *sql.DB
	result *prometheus.CounterVec // control_api_identity_audit_total{result}
}

var _ identity.AuditSink = identityAuditSink{}

func (s identityAuditSink) Record(ctx context.Context, rec identity.AuditRecord) (err error) {
	defer func() {
		if s.result != nil {
			label := "ok"
			if err != nil {
				label = "failed"
			}
			s.result.WithLabelValues(label).Inc()
		}
	}()
	if !uuidV7.MatchString(rec.TenantID) || !uuidV7.MatchString(rec.PrincipalID) {
		return errIdentityAuditInvalid
	}
	action, ok := identityAuditActions[rec.Outcome]
	if !ok || s.db == nil {
		return errIdentityAuditInvalid
	}
	payload, err := json.Marshal(map[string]string{"issuer": rec.IssuerName, "event_type": action[1]})
	if err != nil {
		return err
	}
	ctx, err = tenancy.WithTenant(ctx, rec.TenantID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + rec.TenantID + ":" + rec.PrincipalID))
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: rec.TenantID, Actor: "principal:" + hex.EncodeToString(sum[:]), Action: action[0], Resource: "session",
		Outcome: rec.Result, RequestID: rec.ActionID, TraceID: rec.TraceID, PolicyBundle: "unbound", Payload: payload,
	}); err != nil {
		return err
	}
	return tx.Commit()
}
