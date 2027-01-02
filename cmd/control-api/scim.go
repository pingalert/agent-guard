package main

// SCIM composition (3-4). With CONTROL_API_SCIM=enabled mountShared
// assigns scim.NewHandler over these adapters:
//
//   - scimBearerLookup: the bearer lookup. scim.BearerSecretName(token) is
//     "scim/token/<sha256 hex>". The scim_tokens table (tokens minted through the API) decides first:
//     a live row admits, a revoked row refuses. Only a digest no row holds goes on to scimTokenDir,
//     the optional token Secret directory, whose file <dir>/<hex> holds the tenant UUIDv7 (only that
//     exact name grammar is read, so no request input becomes a path). While the table or the file
//     cannot be read nobody can tell whether the bearer is good: scim.ErrUnavailable, which the handler
//     answers with 503. The lookup runs before any authentication, so at most scimResolveSlots run at
//     once per replica, each for at most scimResolveTimeout.
//   - scimAuditSink: one tenant-bound transaction with a replay pre-check, the audit row and the
//     outbox event (the outbox requires the audit row in the same transaction, 0004_outbox). The
//     key is derived from the principal id and its recorded deactivation instant, so a retry of
//     one deprovision is a replay and a deprovision after reactivation is audited again. For a
//     user it also records the pending deprovision cascade row (governance 0033); a
//     failed insert fails the transaction. A replay that brings logins no cascade covers yet records
//     a further row for them (governance 0056).
//   - loginResolver: the user's login principals, minted from the OIDC issuer (as the
//     adapter puts it in the claims) and the external id as subject, so the deprovision revokes
//     their sessions too and the cascade (deprovision_cascade.go) revokes their grants
//     and approvals. Logins that signed in as the entry under another subject are only reported:
//     the entry may have been another person's then. The revoker also ends every session whose
//     subject or user name leads to the entry, whatever id it is kept under.
//   - scimLoginGate: the per-request check that refuses a session whose principal SCIM has
//     deactivated. Login sessions are keyed by a principal id minted from issuer and subject,
//     never the SCIM id; the gate matches the session's subject
//     against external_id, else its user name, else asks whether a cascade of an inactive user
//     covers the login, and caches each resolution per session id for loginGateTTL (a deprovision
//     takes effect within 60 seconds; at most two queries per session per minute).
//     GET /auth/session applies the same gate (sessionAdmit).
//   - scimMetrics and scimLog: bounded labels only; no tenant, principal or name.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"path/filepath"
	"regexp"
	"slices"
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
	// scimSessionsEndedAction: a change of names ended sessions (a deactivation has its own row).
	scimSessionsEndedAction = "identity.principal.sessions_ended"
	// scimLoginsAddedAction: logins that were proven after the deactivation got a cascade of their own.
	scimLoginsAddedAction = "identity.principal.logins_deprovisioned"

	// scimResolveTimeout bounds one table lookup of a SCIM bearer (the kill.DefaultReadTimeout precedent).
	scimResolveTimeout = 2 * time.Second
	// scimResolveSlots bounds the table lookups in flight per replica: a bearer is looked up before any
	// authentication, on the shared tenancy_app pool.
	scimResolveSlots = 8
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
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, tokenStoreDown()
	}
	if v == "" {
		return nil, errors.New("scim token unknown")
	}
	return []byte(v), nil
}

// tokenStoreDown logs, without digest, tenant or label, and returns that a bearer could not be looked up.
func tokenStoreDown() error {
	log.Print("scim token store unavailable")
	return fmt.Errorf("scim token store: %w", scim.ErrUnavailable)
}

// scimTokenResolver is scim.TokenStore's Resolve (a fake in unit tests).
type scimTokenResolver interface {
	Resolve(ctx context.Context, digest string) (string, error)
}

// scimBearerLookup is the SCIM bearer lookup: the scim_tokens table first, then the token directory. Only a
// digest no table row holds reaches the directory. A bearer that is unknown or revoked is refused, with nothing that
// tells the two apart; a table that cannot answer in time is scim.ErrUnavailable. slots bounds the lookups in flight and
// wait each lookup (scimHandlerDeps sets both).
type scimBearerLookup struct {
	table scimTokenResolver
	dir   scimTokenDir
	slots chan struct{}
	wait  time.Duration
}

var _ secrets.SecretProvider = scimBearerLookup{}

func (l scimBearerLookup) Get(ctx context.Context, name string) ([]byte, error) {
	if !scimTokenName.MatchString(name) {
		return nil, errors.New("scim token unknown")
	}
	if l.table == nil || l.slots == nil {
		return nil, tokenStoreDown()
	}
	ctx, cancel := context.WithTimeout(ctx, l.wait)
	defer cancel()
	select {
	case l.slots <- struct{}{}:
		defer func() { <-l.slots }()
	case <-ctx.Done():
		return nil, tokenStoreDown()
	}
	tenant, err := l.table.Resolve(ctx, strings.TrimPrefix(name, scimTokenPrefix))
	switch {
	case err == nil:
		return []byte(tenant), nil
	case errors.Is(err, scim.ErrTokenUnknown):
		return l.dir.Get(ctx, name)
	case errors.Is(err, scim.ErrTokenRevoked):
		return nil, errors.New("scim token refused")
	}
	return nil, tokenStoreDown()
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

// scimAuditSink is scim.AuditSink over audit.AuditWriter and events.OutboxWriter. metrics, when set, counts the logins
// of each committed deprovision.
type scimAuditSink struct {
	db      *sql.DB
	metrics *compositionMetrics
}

var _ scim.AuditSink = scimAuditSink{}

// Results of control_api_scim_deprovision_logins_total: logins a cascade covers, logins left to an operator, and
// deactivations of a person without either.
const (
	loginsCovered = "covered"
	loginsUnclear = "unclear"
	loginsNone    = "none"
)

// deprovisionLoginResults is the counter's closed label set.
var deprovisionLoginResults = []string{loginsCovered, loginsUnclear, loginsNone}

// count tells the operator, without an id or a name, how many logins a committed deprovision covers and how many it left.
func (s scimAuditSink) count(covered, unclear int) {
	add := func(result string, n int) {
		if s.metrics != nil && n > 0 {
			s.metrics.scimDeprovisionLogins.WithLabelValues(result).Add(float64(n))
		}
	}
	add(loginsCovered, covered)
	add(loginsUnclear, unclear)
	if unclear > 0 {
		slog.Warn("identity.deprovision_logins_unclear", "covered", covered, "unclear", unclear)
	} else if covered == 0 {
		add(loginsNone, 1)
	}
}

// Record writes the deprovision audit row and outbox event in one tenant-bound transaction. A
// second Record for the same deactivation of the same principal (a replay, or a retry after
// MarkAudited failed) finds the committed event and writes nothing, unless it brings a login no
// cascade of the deactivation covers: that login gets an audit row and a cascade row, without a
// second event. A principal that is active,
// absent or has no recorded deactivation instant is an error. Any failure is
// scim.ErrUnavailable, so the deprovision answers 503 and the principal is not marked audited.
func (s scimAuditSink) Record(ctx context.Context, rec scim.AuditRecord) error {
	if err := s.record(ctx, rec); err != nil {
		deprovisionUnrecorded(ctx, "record", err)
		return scim.ErrUnavailable
	}
	return nil
}

// deprovisionUnrecorded says why a deprovision is answered 503 here: the step and the kind of cause, without an id.
func deprovisionUnrecorded(ctx context.Context, op string, err error) {
	slog.Warn("identity.deprovision_unrecorded", "op", op, "cause", identity.DatabaseCause(ctx, err))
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
	// The lock makes two requests for one person one after the other, so that no login gets two cascades.
	var (
		deactivatedAt sql.NullTime
		audited       bool // an earlier attempt came past its count
	)
	if err = tx.QueryRowContext(ctx, `SELECT deactivated_at, audited FROM principals WHERE id = $1 AND tenant_id = $2 AND NOT active FOR NO KEY UPDATE`,
		rec.PrincipalID, rec.TenantID).Scan(&deactivatedAt, &audited); err != nil {
		return err
	}
	if !deactivatedAt.Valid {
		return errors.New("principal has no recorded deactivation")
	}
	key := scimOutboxKey(rec.TenantID, rec.PrincipalID, deactivatedAt.Time)
	var replay bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM outbox_events WHERE idempotency_key = $1) OR EXISTS (
		SELECT 1 FROM principal_deprovision_cascades WHERE tenant_id = $2 AND scim_principal_id = $3 AND deactivated_at = $4)`,
		key, rec.TenantID, rec.PrincipalID, deactivatedAt.Time).Scan(&replay); err != nil {
		return err
	}
	untold := 0
	if replay { // the first commit holds the event, the audit row and the first cascade
		if !rec.User {
			return nil
		}
		// A login that an earlier part settled is neither covered again nor named as left.
		for _, logins := range []*[]string{&rec.Logins.Theirs, &rec.Logins.Unclear} {
			if *logins, err = deprovision.UncoveredTx(ctx, tx, rec.PrincipalID, *logins); err != nil {
				return err
			}
		}
		if !audited { // the attempt that committed may have ended before it told anybody
			untold = len(rec.Logins.Unclear)
		}
		if len(rec.Logins.Theirs) == 0 {
			if untold > 0 {
				s.count(0, untold)
			}
			return nil
		}
		rec.Action = scimLoginsAddedAction
	}
	fields := map[string]string{
		// Strings only: audit_crypto.payload_safe refuses JSON numbers (P0 quirk).
		"revoked_sessions": strconv.Itoa(rec.Revoked),
		"principal_sha256": scimDigest(rec.PrincipalID),
		"envelope_sha256":  scimDigest(string(rec.Envelope)),
	}
	if rec.User {
		fields["logins"], fields["logins_unclear"] = strconv.Itoa(len(rec.Logins.Theirs)), strconv.Itoa(len(rec.Logins.Unclear))
	}
	payload, err := json.Marshal(fields)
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
	if !replay {
		event.Idempotencykey = key
		if err = (events.OutboxWriter{}).AddTx(ctx, tx, event); err != nil {
			return err
		}
	}
	if rec.User {
		// the cascade row, in the deprovision's own transaction (one per committed
		// deprovision of a user); a failed insert fails the whole transaction (503, IdP retries).
		cascadeID, err := types.NewUUIDv7()
		if err != nil {
			return fmt.Errorf("deprovision cascade id: %w", err)
		}
		cascade := deprovision.Request{ID: cascadeID, TenantID: rec.TenantID, SCIMPrincipalID: rec.PrincipalID,
			DeactivatedAt: deactivatedAt.Time, Logins: rec.Logins.Theirs, UnclearLogins: rec.Logins.Unclear, SessionsRevoked: rec.Revoked, Further: replay,
			CreatedAt: time.Now().UTC()}
		if err = deprovision.InsertTx(ctx, tx, cascade); err != nil {
			return fmt.Errorf("deprovision cascade row: %w", err)
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	committed = true
	switch {
	case replay:
		s.count(len(rec.Logins.Theirs), untold)
	case rec.User:
		s.count(len(rec.Logins.Theirs), len(rec.Logins.Unclear))
	}
	return nil
}

// Uncovered reads, in one tenant-bound transaction, which logins no cascade of the principal's latest deactivation covers.
func (s scimAuditSink) Uncovered(ctx context.Context, tenantID, principalID string, logins []string) ([]string, error) {
	left, err := deprovision.Uncovered(ctx, s.db, tenantID, principalID, logins)
	if err != nil {
		deprovisionUnrecorded(ctx, "covered", err)
		return nil, scim.ErrUnavailable
	}
	return left, nil
}

// RecordSessionsEnded appends one audit row, without an outbox event: a change of the principal's external id or user
// name ends the sessions that only the old names lead to. The row holds a digest and a count, never a name or an id.
func (s scimAuditSink) RecordSessionsEnded(ctx context.Context, tenantID, principalID string, sessions int) error {
	if s.db == nil {
		return scim.ErrUnavailable
	}
	payload, err := json.Marshal(map[string]string{"revoked_sessions": strconv.Itoa(sessions), "principal_sha256": scimDigest(principalID)})
	if err != nil {
		return scim.ErrUnavailable
	}
	if err = appendSCIMAudit(ctx, s.db, audit.Event{TenantID: tenantID, Actor: scimAuditActor, Action: scimSessionsEndedAction,
		Resource: scimAuditResource, Outcome: "names_changed", Payload: payload}); err != nil {
		return scim.ErrUnavailable
	}
	return nil
}

// appendSCIMAudit commits one audit row in a transaction of its own, bound to the event's tenant.
func appendSCIMAudit(ctx context.Context, db *sql.DB, event audit.Event) error {
	ctx, err := tenancy.WithTenant(ctx, event.TenantID)
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return err
	}
	event.OccurredAt, event.RequestID, event.PolicyBundle = time.Now().UTC(), randomUUIDv7(), scimPolicyBundle
	if _, err = (audit.AuditWriter{}).AppendTx(ctx, tx, event); err != nil {
		return err
	}
	return tx.Commit()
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
	// Deprovisioned reports whether SCIM deactivated the session's principal and what matched
	// ("external_id", "user_name" or "login"); an error never admits.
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
// session id for loginGateTTL. Errors are never cached. A session that leads to no entry is
// refused too while its login is settled: its person is deactivated, and only an active entry
// that the session leads to says that they are back.
type scimLoginGate struct {
	store   loginStateReader
	settled func(ctx context.Context, tenantID, login string) (bool, error)
	db      *sql.DB
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]gateEntry
}

func newSCIMLoginGate(store loginStateReader, db *sql.DB, now func() time.Time) *scimLoginGate {
	settled := func(ctx context.Context, tenantID, login string) (bool, error) {
		return deprovision.Settled(ctx, db, tenantID, login)
	}
	return &scimLoginGate{store: store, settled: settled, db: db, now: now, cache: map[string]gateEntry{}}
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
	if match.Status == scim.LoginNoMatch {
		settled, err := g.settled(ctx, session.TenantID, session.PrincipalID)
		if err != nil {
			return scim.LoginMatch{}, scim.ErrUnavailable
		}
		if settled {
			match = scim.LoginMatch{Status: scim.LoginInactive, By: "login"}
		}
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
	payload, err := json.Marshal(map[string]string{"match": match})
	if err != nil {
		return err
	}
	return appendSCIMAudit(ctx, g.db, audit.Event{TenantID: session.TenantID, Actor: "principal:" + scimDigest(session.PrincipalID),
		Action: sessionRefusedAction, Resource: "session", Outcome: "deprovisioned", Payload: payload})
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
	auth := authenticator{sessions: d.sessionResolver(), gate: gate}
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
	lookup := scimBearerLookup{table: d.scimTokenResolver(), dir: scimTokenDir(d.cfg.scimTokensDir),
		slots: make(chan struct{}, scimResolveSlots), wait: scimResolveTimeout}
	deps := scim.Deps{Secrets: lookup, Store: store, Sessions: revoker,
		Audit: scimAuditSink{db: d.db, metrics: d.metrics}, Metrics: scimMetrics{m: d.metrics}, Log: scimLog{}}
	// the login resolver is nil only when no OIDC issuer is configured (no logins
	// exist); its issuer is the one the OIDC adapter puts in the claims (trailing "/" trimmed).
	if d.cfg.oidcIssuer != "" {
		deps.Logins = d.loginResolver()
	}
	deps.Cascade = d.deprovisionCascade()
	deps.Synced = d.scimHealth() // P0-7: the last successful SCIM request
	return deps, nil
}

// loginResolver is scim.LoginResolver: a SCIM user's login principal is the id recorded in the tenant for the claims
// issuer and the user's external id as subject (identity.PostgresLogins), so losing the session store does not lose
// it; else, for a person who has not signed in since the records began, the id the session store holds
// (identity.LookupLoginPrincipal). None is ""; a failure of either is ErrUnavailable (503).
type loginResolver struct {
	records identity.LoginRecords // nil without a database
	store   identity.SessionStore
	issuer  string
}

// loginResolver is the resolver of the configured OIDC issuer.
func (d *deps) loginResolver() loginResolver {
	return loginResolver{records: d.identityDeps().Logins, store: d.sessions, issuer: strings.TrimRight(d.cfg.oidcIssuer, "/")}
}

var _ scim.LoginResolver = loginResolver{}

func (l loginResolver) LoginPrincipal(ctx context.Context, tenantID, externalID string) (string, error) {
	if l.records != nil {
		id, found, err := l.records.Recorded(ctx, tenantID, l.issuer, externalID)
		if err != nil {
			return "", scim.ErrUnavailable
		}
		if found {
			return id, nil
		}
	}
	id, found, err := identity.LookupLoginPrincipal(ctx, l.store, l.issuer, externalID)
	if err != nil {
		return "", scim.ErrUnavailable
	}
	if !found {
		return "", nil
	}
	return id, nil
}

// EntryLogins adds to LoginPrincipal's answer for each external id, in their order, the sign-ins recorded for the entry
// with that subject at an earlier issuer address, and lists those that nothing proves to be the person's.
func (l loginResolver) EntryLogins(ctx context.Context, tenantID, entryID string, externalIDs []string) (scim.EntryLogins, error) {
	var logins scim.EntryLogins
	add := func(id string) {
		if id != "" && len(logins.Theirs) < deprovision.MaxLogins && !slices.Contains(logins.Theirs, id) {
			logins.Theirs = append(logins.Theirs, id)
		}
	}
	for _, externalID := range externalIDs {
		id, err := l.LoginPrincipal(ctx, tenantID, externalID)
		if err != nil {
			return scim.EntryLogins{}, err
		}
		add(id)
	}
	if l.records == nil {
		return logins, nil
	}
	recorded, err := l.records.OfEntry(ctx, tenantID, entryID, l.issuer, externalIDs)
	if err != nil {
		return scim.EntryLogins{}, scim.ErrUnavailable
	}
	for _, id := range recorded.Theirs {
		add(id)
	}
	for _, id := range recorded.Unclear {
		if !slices.Contains(logins.Theirs, id) {
			logins.Unclear = append(logins.Unclear, id)
		}
	}
	return logins, nil
}
