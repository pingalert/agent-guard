package main

// SCIM composition (3-4). With CONTROL_API_SCIM=enabled mountShared
// assigns scim.NewHandler over these adapters:
//
//   - scimTokenDir: the bearer lookup. scim.BearerSecretName(token) is "scim/token/<sha256 hex>";
//     the file <dir>/<hex> (a key of the mounted token Secret) holds the tenant UUIDv7. Only that
//     exact name grammar is read, so no request input becomes a path.
//   - scimAuditSink: one tenant-bound transaction with a replay pre-check, the audit row and the
//     outbox event (the outbox requires the audit row in the same transaction, 0004_outbox). The
//     key is derived from the principal id and its recorded deactivation instant, so a retry of
//     one deprovision is a replay and a deprovision after reactivation is audited again. For a
//     user it also records the pending deprovision cascade row (governance 0033); a
//     failed insert fails the transaction.
//   - loginResolver: the user's login principal, minted from the OIDC issuer (as the
//     adapter puts it in the claims) and the external id as subject, so the deprovision revokes
//     that principal's sessions too and the cascade (deprovision_cascade.go) revokes its grants
//     and approvals.
//   - scimLoginGate: the per-request check that refuses a session whose principal SCIM has
//     deactivated. Login sessions are keyed by a principal id minted from issuer and subject,
//     never the SCIM id, so the revoker reaches them only through loginResolver (when the
//     external id is the OIDC subject); the gate matches the session's subject
//     against external_id, else its user name, and caches each resolution per session id for
//     loginGateTTL (a deprovision takes effect within 60 seconds; at most one query per session
//     per minute). GET /auth/session applies the same gate (sessionAdmit).
//   - scimMetrics and scimLog: bounded labels only; no tenant, principal or name.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/deprovision"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/events"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	scimTokenPrefix = "scim/token/"
	// loginGateTTL bounds how long a cached login resolution is served (coordinator ruling 1).
	loginGateTTL = 60 * time.Second
	// loginGateMaxEntries bounds the gate cache; clearing it only costs queries.
	loginGateMaxEntries = 65536

	scimAuditActor       = "scim:provisioner"
	scimAuditResource    = "principal"
	scimPolicyBundle     = "unbound"
	sessionRefusedAction = "identity.session.refused"
)

var scimTokenName = regexp.MustCompile(`^scim/token/[0-9a-f]{64}$`)

// scimTokenDir is the token Secret directory as a SecretProvider.
type scimTokenDir string

var _ secrets.SecretProvider = scimTokenDir("")

func (d scimTokenDir) Get(_ context.Context, name string) ([]byte, error) {
	if d == "" || !scimTokenName.MatchString(name) {
		return nil, errors.New("scim token unknown")
	}
	v, err := readSecretFile(filepath.Join(string(d), strings.TrimPrefix(name, scimTokenPrefix)))
	if err != nil || v == "" {
		return nil, errors.New("scim token unavailable")
	}
	return []byte(v), nil
}

// scimOutboxKey is the deprovision's audit and outbox idempotency key (spec §3 as amended by
// the decision of 2026-10-07): a digest of the tenant, the principal id and the
// instant of the principal's latest active-to-inactive transition (principals.deactivated_at).
// Every retry of one deprovision finds the same instant, so it is a replay; a deprovision after
// a reactivation is a new transition with a new instant, so it writes one new audit row and one
// new outbox event. The client's Idempotency-Key does not take part: the same deprovision may
// arrive under several keys (or none), and a reused key must not hide a new one.
func scimOutboxKey(tenantID, principalID string, deactivatedAt time.Time) string {
	return "scim:deprovision:" + scimDigest(tenantID+"\x00"+principalID+"\x00"+deactivatedAt.UTC().Format(time.RFC3339Nano))
}

func scimDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// scimAuditSink is scim.AuditSink over audit.AuditWriter and events.OutboxWriter.
type scimAuditSink struct{ db *sql.DB }

var _ scim.AuditSink = scimAuditSink{}

// Record writes the deprovision audit row and outbox event in one tenant-bound transaction. A
// second Record for the same deactivation of the same principal (a replay, or a retry after
// MarkAudited failed) finds the committed event and writes nothing. A principal that is active,
// absent or has no recorded deactivation instant is an error. Any failure is
// scim.ErrUnavailable, so the deprovision answers 503 and the principal is not marked audited.
func (s scimAuditSink) Record(ctx context.Context, rec scim.AuditRecord) error {
	if err := s.record(ctx, rec); err != nil {
		return scim.ErrUnavailable
	}
	return nil
}

func (s scimAuditSink) record(ctx context.Context, rec scim.AuditRecord) error {
	if s.db == nil {
		return errors.New("audit database unavailable")
	}
	ctx, err := tenancy.WithTenant(ctx, rec.TenantID)
	if err != nil {
		return err
	}
	event, err := contracts.ParseCloudEventJSON(rec.Event)
	if err != nil {
		return err
	}
	if event.Tenantid != rec.TenantID {
		return tenancy.ErrTenantContextRequired
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	var deactivatedAt sql.NullTime
	if err = tx.QueryRowContext(ctx, `SELECT deactivated_at FROM principals WHERE id = $1 AND tenant_id = $2 AND NOT active`,
		rec.PrincipalID, rec.TenantID).Scan(&deactivatedAt); err != nil {
		return err
	}
	if !deactivatedAt.Valid {
		return errors.New("principal has no recorded deactivation")
	}
	key := scimOutboxKey(rec.TenantID, rec.PrincipalID, deactivatedAt.Time)
	var one int
	switch err = tx.QueryRowContext(ctx, `SELECT 1 FROM outbox_events WHERE idempotency_key = $1`, key).Scan(&one); {
	case err == nil:
		return nil // replay: the first commit holds both rows
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	payload, err := json.Marshal(map[string]string{
		// Strings only: audit_crypto.payload_safe refuses JSON numbers (P0 quirk).
		"revoked_sessions": strconv.Itoa(rec.Revoked),
		"principal_sha256": scimDigest(rec.PrincipalID),
		"envelope_sha256":  scimDigest(string(rec.Envelope)),
	})
	if err != nil {
		return err
	}
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: rec.TenantID, OccurredAt: time.Now().UTC(), Actor: scimAuditActor, Action: rec.Action,
		Resource: scimAuditResource, Outcome: rec.Result, RequestID: rec.ActionID, TraceID: traceIDFrom(event.Traceparent),
		PolicyBundle: scimPolicyBundle, Payload: payload,
	}); err != nil {
		return err
	}
	event.Idempotencykey = key
	if err = (events.OutboxWriter{}).AddTx(ctx, tx, event); err != nil {
		return err
	}
	if rec.User {
		// the cascade row, in the deprovision's own transaction (one per committed
		// deprovision of a user); a failed insert fails the whole transaction (503, IdP retries).
		cascadeID, err := types.NewUUIDv7()
		if err != nil {
			return fmt.Errorf("deprovision cascade id: %w", err)
		}
		cascade := deprovision.Request{ID: cascadeID, TenantID: rec.TenantID, SCIMPrincipalID: rec.PrincipalID,
			DeactivatedAt: deactivatedAt.Time, LoginPrincipalID: rec.LoginPrincipalID, SessionsRevoked: rec.Revoked,
			CreatedAt: time.Now().UTC()}
		if err = deprovision.InsertTx(ctx, tx, cascade); err != nil {
			return fmt.Errorf("deprovision cascade row: %w", err)
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// traceIDFrom is the trace id of a W3C traceparent ("00-<trace>-<span>-<flags>"), or "".
func traceIDFrom(traceparent string) string {
	parts := strings.Split(traceparent, "-")
	if len(parts) != 4 || len(parts[1]) != 32 {
		return ""
	}
	return parts[1]
}

// loginGate decides whether a verified session's principal was deprovisioned (identity.go).
type loginGate interface {
	// Deprovisioned reports whether SCIM deactivated the session's principal and which column
	// matched ("external_id" or "user_name"); an error never admits.
	Deprovisioned(ctx context.Context, session identity.Session) (bool, string, error)
	// RecordRefusal appends the identity.session.refused audit row.
	RecordRefusal(ctx context.Context, session identity.Session, match string) error
}

// loginStateReader is scim.PostgresStore's read used by the gate (a fake in unit tests).
type loginStateReader interface {
	LoginState(ctx context.Context, tenantID, subject, userName string) (scim.LoginMatch, error)
}

type gateEntry struct {
	match   scim.LoginMatch
	expires time.Time
}

// scimLoginGate resolves sessions through the principal store, caching each resolution per
// session id for loginGateTTL. Errors are never cached.
type scimLoginGate struct {
	store loginStateReader
	db    *sql.DB
	now   func() time.Time

	mu    sync.Mutex
	cache map[string]gateEntry
}

func newSCIMLoginGate(store loginStateReader, db *sql.DB, now func() time.Time) *scimLoginGate {
	return &scimLoginGate{store: store, db: db, now: now, cache: map[string]gateEntry{}}
}

func (g *scimLoginGate) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *scimLoginGate) Deprovisioned(ctx context.Context, session identity.Session) (bool, string, error) {
	match, err := g.resolve(ctx, session)
	if err != nil {
		return false, "", err
	}
	return match.Status == scim.LoginInactive, match.By, nil
}

func (g *scimLoginGate) resolve(ctx context.Context, session identity.Session) (scim.LoginMatch, error) {
	if g.store == nil {
		return scim.LoginMatch{}, scim.ErrUnavailable
	}
	now := g.clock()
	g.mu.Lock()
	entry, ok := g.cache[session.ID]
	g.mu.Unlock()
	if ok && now.Before(entry.expires) {
		return entry.match, nil
	}
	match, err := g.store.LoginState(ctx, session.TenantID, session.Subject, session.UserName)
	if err != nil {
		return scim.LoginMatch{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.cache) >= loginGateMaxEntries {
		for id, e := range g.cache {
			if !now.Before(e.expires) {
				delete(g.cache, id)
			}
		}
		if len(g.cache) >= loginGateMaxEntries {
			clear(g.cache)
		}
	}
	g.cache[session.ID] = gateEntry{match: match, expires: now.Add(loginGateTTL)}
	return match, nil
}

// RecordRefusal appends one identity.session.refused audit row (no outbox event). The actor is
// a digest of the login principal id: an audit actor never carries a raw UUID.
func (g *scimLoginGate) RecordRefusal(ctx context.Context, session identity.Session, match string) error {
	if g.db == nil {
		return errors.New("audit database unavailable")
	}
	ctx, err := tenancy.WithTenant(ctx, session.TenantID)
	if err != nil {
		return err
	}
	tx, err := g.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]string{"match": match})
	if err != nil {
		return err
	}
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		TenantID: session.TenantID, OccurredAt: time.Now().UTC(), Actor: "principal:" + scimDigest(session.PrincipalID),
		Action: sessionRefusedAction, Resource: "session", Outcome: "deprovisioned", RequestID: randomUUIDv7(),
		PolicyBundle: scimPolicyBundle, Payload: payload,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

// scimKinds and scimResults are the closed label sets of control_api_scim_operations_total.
var (
	scimKinds   = map[string]bool{"sync": true, "deprovision": true}
	scimResults = map[string]bool{"ok": true, "invalid": true, "conflict": true, "replay": true, "unavailable": true}
)

// scimMetrics is scim.Metrics over the composition registry.
type scimMetrics struct{ m *compositionMetrics }

func (s scimMetrics) Observe(kind, result string, revoked int) {
	if s.m == nil || !scimKinds[kind] || !scimResults[result] {
		return
	}
	s.m.scimOperations.WithLabelValues(kind, result).Inc()
	if revoked > 0 {
		s.m.scimRevoked.Add(float64(revoked))
	}
}

// scimLog is scim.Log: kind, result and count only.
type scimLog struct{}

func (scimLog) Sync(kind, result string, revoked int) {
	if !scimKinds[kind] || !scimResults[result] {
		return
	}
	log.Printf("scim kind=%s result=%s revoked=%d", kind, result, revoked)
}

// loginRefusals is the gate's counter (nil-safe).
func countRefusal(c *prometheus.CounterVec, result string) {
	if c != nil {
		c.WithLabelValues(result).Inc()
	}
}

// loginGate is the human chain's gate: nil unless SCIM is enabled. One gate (one cache) serves
// every route.
func (d *deps) loginGate() loginGate {
	if !d.cfg.scimEnabled {
		return nil
	}
	if d.scimGate == nil {
		d.scimGate = newSCIMLoginGate(scim.NewPostgresStore(d.db), d.db, d.scimClock)
	}
	return d.scimGate
}

// sessionAdmit is identity.Config.Admit: GET /auth/session passes the same SCIM login gate as
// every gated route, so a deprovisioned principal's session is refused there (deleted,
// the refusal audited and counted) instead of being reported until its first gated request.
// nil unless SCIM is enabled.
func (d *deps) sessionAdmit() func(context.Context, identity.Session) error {
	gate := d.loginGate()
	if gate == nil {
		return nil
	}
	auth := authenticator{sessions: sessionAuth{store: d.sessions, roles: d.cfg.roleMap}, gate: gate}
	if d.metrics != nil {
		auth.refusals = d.metrics.scimLoginRefusals
	}
	return func(ctx context.Context, session identity.Session) error {
		switch err := auth.checkGate(ctx, session); {
		case err == nil:
			return nil
		case errors.Is(err, errGateUnavailable):
			return identity.ErrUnavailable
		default:
			return identity.ErrUnauthenticated
		}
	}
}

// scimHandlerDeps builds the SCIM handler's dependencies (test overrides first).
func (d *deps) scimHandlerDeps() (scim.Deps, error) {
	var store scim.PrincipalStore = scim.NewPostgresStore(d.db)
	if d.scimStore != nil {
		store = d.scimStore
	}
	var revoker scim.SessionRevoker
	if d.scimRevoker != nil {
		revoker = d.scimRevoker
	} else {
		client, err := d.cfg.valkeyClient()
		if err != nil {
			return scim.Deps{}, err
		}
		v, err := scim.NewValkeyRevokerWithClient(client, "session:")
		if err != nil {
			return scim.Deps{}, err
		}
		revoker = v
	}
	deps := scim.Deps{Secrets: scimTokenDir(d.cfg.scimTokensDir), Store: store, Sessions: revoker,
		Audit: scimAuditSink{db: d.db}, Metrics: scimMetrics{m: d.metrics}, Log: scimLog{}}
	// the login resolver is nil only when no OIDC issuer is configured (no logins
	// exist); its issuer is the one the OIDC adapter puts in the claims (trailing "/" trimmed).
	if d.cfg.oidcIssuer != "" {
		deps.Logins = loginResolver{store: d.sessions, issuer: strings.TrimRight(d.cfg.oidcIssuer, "/")}
	}
	deps.Cascade = d.deprovisionCascade()
	return deps, nil
}

// loginResolver is scim.LoginResolver over the session store: a SCIM user's login principal is
// the id the login path minted for the claims issuer and the user's external id as subject
// (identity.LookupLoginPrincipal). None recorded is ""; a store failure is ErrUnavailable (503).
type loginResolver struct {
	store  identity.SessionStore
	issuer string
}

var _ scim.LoginResolver = loginResolver{}

func (l loginResolver) LoginPrincipal(ctx context.Context, _, externalID string) (string, error) {
	id, found, err := identity.LookupLoginPrincipal(ctx, l.store, l.issuer, externalID)
	if err != nil {
		return "", scim.ErrUnavailable
	}
	if !found {
		return "", nil
	}
	return id, nil
}
