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
	"regexp"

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
	// Console P0-2: a session ended through the session routes, by its own principal or an admin.
	"session_revoked": {"identity.session_revoke", "identity.session.revoked"},
}

// revokeCapabilities are the capabilities a session_revoked record may name (console P0-2).
var revokeCapabilities = map[string]bool{"session.revoke": true, "session.manage": true}

// sessionRefShape is a session ref (identity.SessionRef): 32 lowercase hex characters.
var sessionRefShape = regexp.MustCompile(`^[0-9a-f]{32}$`)

// identityActor is the audit actor digest of a tenant's principal (as the runtime registry and the entitlement
// store write it): the principal is never stored raw.
func identityActor(tenantID, principalID string) string {
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + principalID))
	return "principal:" + hex.EncodeToString(sum[:])
}

// identityAuditRow is rec's audit action, actor and payload, or errIdentityAuditInvalid. A session_revoked record
// (console P0-2) must name session.revoke or session.manage; its actor is rec.ActorID when set (the admin who ended
// another person's session; that session's principal is then the payload's session_principal digest), and the
// admin's reason is in the payload.
func identityAuditRow(rec identity.AuditRecord) (action, actor string, payload []byte, err error) {
	if !uuidV7.MatchString(rec.TenantID) || !uuidV7.MatchString(rec.PrincipalID) || (rec.ActorID != "" && !uuidV7.MatchString(rec.ActorID)) {
		return "", "", nil, errIdentityAuditInvalid
	}
	names, ok := identityAuditActions[rec.Outcome]
	if !ok {
		return "", "", nil, errIdentityAuditInvalid
	}
	fields := map[string]string{"issuer": rec.IssuerName, "event_type": names[1]}
	actorID := rec.PrincipalID
	if rec.Outcome == "session_revoked" {
		if !revokeCapabilities[rec.Capability] || !sessionRefShape.MatchString(rec.SessionRef) {
			return "", "", nil, errIdentityAuditInvalid
		}
		fields["capability"] = rec.Capability
		fields["session_ref"] = rec.SessionRef
		if rec.ActorID != "" && rec.ActorID != rec.PrincipalID {
			actorID = rec.ActorID
			fields["session_principal"] = identityActor(rec.TenantID, rec.PrincipalID)
		}
		if rec.Reason != "" {
			fields["reason"] = rec.Reason
		}
	}
	payload, err = json.Marshal(fields)
	if err != nil {
		return "", "", nil, err
	}
	return names[0], identityActor(rec.TenantID, actorID), payload, nil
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
	action, actor, payload, err := identityAuditRow(rec)
	if err != nil {
		return err
	}
	if s.db == nil {
		return errIdentityAuditInvalid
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
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: rec.TenantID, Actor: actor, Action: action, Resource: "session",
		Outcome: rec.Result, RequestID: rec.ActionID, TraceID: rec.TraceID, PolicyBundle: "unbound", Payload: payload,
	}); err != nil {
		return err
	}
	return tx.Commit()
}
