package setup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Store keeps the tenants' setup state.
type Store interface {
	// Get returns the tenant's state; a tenant without a row is Initial (open, every step pending).
	Get(ctx context.Context, tenantID string) (State, error)
	// Write runs fn as one write of the tenant's setup: in one transaction bound to the tenant, holding the tenant's
	// setup row lock (the row is created open, every step pending, when absent). Everything fn wrote commits when it
	// returns nil and nothing does when it returns an error, which Write returns.
	Write(ctx context.Context, tenantID string, fn func(tx Tx) error) error
}

// Tx is one setup write (Store.Write).
type Tx interface {
	// State is the tenant's state as locked when the write began (a copy fn may change).
	State() State
	// Put stores the state.
	Put(ctx context.Context, s State) error
	// SCIMUserExists reports whether SCIM has provisioned a user of the tenant (principals, kind user).
	SCIMUserExists(ctx context.Context) (bool, error)
	// AppendRoleMapping writes doc as revision baseRevision+1, source setup, by actor (rolemap ErrConflict when
	// baseRevision is not the latest); the tenant's role-mapping cache entry is cleared after the commit.
	AppendRoleMapping(ctx context.Context, doc rolemap.Document, baseRevision int64, actor string, now time.Time) (rolemap.Revision, error)
	// LatestRoleMapping is the tenant's latest role-mapping revision, read in the write's transaction.
	LatestRoleMapping(ctx context.Context) (rolemap.Revision, bool, error)
	// Audit appends the write's audit row (resource setup).
	Audit(ctx context.Context, actor Actor, action string, payload map[string]string) error
}

// OpenFunc is the setup-open hook of identity health (cmd/control-api deps.setupOpen): whether the tenant's setup is
// open; an error is the store's.
func OpenFunc(s Store) func(ctx context.Context, tenantID string) (bool, error) {
	return func(ctx context.Context, tenantID string) (bool, error) {
		st, err := s.Get(ctx, tenantID)
		if err != nil {
			return false, err
		}
		return st.Open(), nil
	}
}

// RoleMappings is the role-mapping store the setup save writes through (*rolemap.Cache: AppendTx applies the
// lockout guard with the install's bootstrap group inside the setup write's transaction; Invalidate clears the
// tenant's entry after the commit). Append, which commits on its own, is never used by the setup write.
type RoleMappings interface {
	AppendTx(ctx context.Context, tx *sql.Tx, tenantID string, doc rolemap.Document, source string, changeID, actor *string,
		expectRevision int64, now time.Time) (rolemap.Revision, error)
	Append(ctx context.Context, tenantID string, doc rolemap.Document, source string, changeID, actor *string,
		expectRevision int64) (rolemap.Revision, error)
	Invalidate(tenantID string)
}

// PostgresStore is the Store over setup_state (shared 0033) on the tenancy_app pool: every statement runs in a
// transaction bound to the tenant (FORCE RLS) and names the tenant.
type PostgresStore struct {
	db    *sql.DB
	roles RoleMappings
	// failAudit is a test seam: when set, Audit fails after the role mapping was appended (rollback proof).
	failAudit error
}

func NewPostgresStore(db *sql.DB, roles RoleMappings) *PostgresStore {
	return &PostgresStore{db: db, roles: roles}
}

const (
	stateQuery  = `SELECT steps, finished_at, finished_by::text FROM setup_state WHERE tenant_id = $1::uuid`
	ensureQuery = `INSERT INTO setup_state (tenant_id, steps) VALUES ($1::uuid, $2::jsonb) ON CONFLICT (tenant_id) DO NOTHING`
	lockQuery   = stateQuery + ` FOR UPDATE`
	putQuery    = `UPDATE setup_state SET steps = $2::jsonb, finished_at = $3, finished_by = $4::uuid, updated_at = now() WHERE tenant_id = $1::uuid`
	scimQuery   = `SELECT EXISTS (SELECT 1 FROM principals WHERE tenant_id = $1::uuid AND kind = 'user')`
	// supersededQuery: maker-checker has changed the tenant's mapping.
	supersededQuery = `SELECT EXISTS (SELECT 1 FROM role_mappings WHERE tenant_id = $1::uuid AND source = 'change_request')`
	latestQuery     = `SELECT revision, document FROM role_mappings WHERE tenant_id = $1::uuid ORDER BY revision DESC LIMIT 1`
)

// superseded fills st.Superseded in tx.
func superseded(ctx context.Context, tx *sql.Tx, tenantID string, st *State) error {
	if err := tx.QueryRowContext(ctx, supersededQuery, tenantID).Scan(&st.Superseded); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (p *PostgresStore) begin(ctx context.Context, tenantID string, write bool) (context.Context, *sql.Tx, error) {
	if p == nil || p.db == nil {
		return nil, nil, ErrUnavailable
	}
	tctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	tx, err := p.db.BeginTx(tctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if err = tenancy.BindTx(tctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, nil, ErrUnavailable
	}
	return tctx, tx, nil
}

func scanState(row interface{ Scan(...any) error }) (State, error) {
	var raw []byte
	var finishedAt sql.NullTime
	var finishedBy sql.NullString
	if err := row.Scan(&raw, &finishedAt, &finishedBy); err != nil {
		return State{}, err
	}
	st := State{}
	if err := json.Unmarshal(raw, &st.Steps); err != nil {
		return State{}, ErrUnavailable
	}
	if finishedAt.Valid {
		t := finishedAt.Time.UTC()
		st.FinishedAt = &t
	}
	if finishedBy.Valid {
		st.FinishedBy = &finishedBy.String
	}
	return st.clone(), nil
}

func (p *PostgresStore) Get(ctx context.Context, tenantID string) (State, error) {
	tctx, tx, err := p.begin(ctx, tenantID, false)
	if err != nil {
		return State{}, err
	}
	defer func() { _ = tx.Rollback() }()
	st, err := scanState(tx.QueryRowContext(tctx, stateQuery, tenantID))
	if errors.Is(err, sql.ErrNoRows) {
		st, err = Initial(), nil
	}
	if err != nil {
		return State{}, ErrUnavailable
	}
	if err := superseded(tctx, tx, tenantID, &st); err != nil {
		return State{}, err
	}
	return st, nil
}

func (p *PostgresStore) Write(ctx context.Context, tenantID string, fn func(tx Tx) error) error {
	tctx, tx, err := p.begin(ctx, tenantID, true)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	initial, err := json.Marshal(Initial().Steps)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(tctx, ensureQuery, tenantID, string(initial)); err != nil {
		return ErrUnavailable
	}
	st, err := scanState(tx.QueryRowContext(tctx, lockQuery, tenantID))
	if err != nil {
		return ErrUnavailable
	}
	if err := superseded(tctx, tx, tenantID, &st); err != nil {
		return err
	}
	t := &pgTx{store: p, tx: tx, ctx: tctx, tenantID: tenantID, state: st}
	if err = fn(t); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	if t.appended && p.roles != nil {
		p.roles.Invalidate(tenantID)
	}
	return nil
}

type pgTx struct {
	store    *PostgresStore
	tx       *sql.Tx
	ctx      context.Context // bound to the tenant (tenancy.WithTenant); every statement runs on it
	tenantID string
	state    State
	appended bool
}

func (t *pgTx) State() State { return t.state.clone() }

func (t *pgTx) Put(_ context.Context, s State) error {
	steps, err := json.Marshal(s.clone().Steps)
	if err != nil {
		return ErrUnavailable
	}
	result, err := t.tx.ExecContext(t.ctx, putQuery, t.tenantID, string(steps), s.FinishedAt, s.FinishedBy)
	if err != nil {
		return ErrUnavailable
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrUnavailable
	}
	return nil
}

func (t *pgTx) SCIMUserExists(context.Context) (bool, error) {
	var exists bool
	if err := t.tx.QueryRowContext(t.ctx, scimQuery, t.tenantID).Scan(&exists); err != nil {
		return false, ErrUnavailable
	}
	return exists, nil
}

func (t *pgTx) AppendRoleMapping(_ context.Context, doc rolemap.Document, baseRevision int64, actor string, now time.Time) (rolemap.Revision, error) {
	if t.store.roles == nil {
		return rolemap.Revision{}, rolemap.ErrUnavailable
	}
	rev, err := t.store.roles.AppendTx(t.ctx, t.tx, t.tenantID, doc, rolemap.SourceSetup, nil, &actor, baseRevision, now)
	if err == nil {
		t.appended = true
	}
	return rev, err
}

func (t *pgTx) LatestRoleMapping(context.Context) (rolemap.Revision, bool, error) {
	var rev rolemap.Revision
	var raw []byte
	err := t.tx.QueryRowContext(t.ctx, latestQuery, t.tenantID).Scan(&rev.Revision, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return rolemap.Revision{}, false, nil
	}
	if err != nil || json.Unmarshal(raw, &rev.Document) != nil {
		return rolemap.Revision{}, false, ErrUnavailable
	}
	return rev, true, nil
}

func (t *pgTx) Audit(_ context.Context, actor Actor, action string, payload map[string]string) error {
	if t.store.failAudit != nil {
		return ErrUnavailable
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ErrUnavailable
	}
	if _, err = (audit.AuditWriter{}).AppendTx(t.ctx, t.tx, audit.Event{TenantID: t.tenantID, OccurredAt: time.Now().UTC(),
		Actor: auditActor(t.tenantID, actor.PrincipalID), Action: action, Resource: "setup", Outcome: "success",
		RequestID: actor.RequestID, PolicyBundle: rbac.BundleID(), Payload: raw}); err != nil {
		return ErrUnavailable
	}
	return nil
}

// auditActor is a digest of the principal, as the other identity writes record it (never the principal id).
func auditActor(tenantID, principalID string) string {
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + tenantID + ":" + principalID))
	return "principal:" + hex.EncodeToString(sum[:])
}

// MemoryAudit is one audit row a MemoryStore committed.
type MemoryAudit struct {
	TenantID, Actor, Action string
	Payload                 map[string]string
}

// MemoryRoleMappings is what a MemoryStore writes role mappings through (*rolemap.Cache over rolemap.MemoryStore).
type MemoryRoleMappings interface {
	Latest(ctx context.Context, tenantID string) (rolemap.Revision, bool, error)
	Append(ctx context.Context, tenantID string, doc rolemap.Document, source string, changeID, actor *string, expectRevision int64) (rolemap.Revision, error)
}

// MemoryStore is an in-process Store with the write rules of PostgresStore and shared 0033, for tests: one write at a
// time; a finished state never changes; a setup role mapping after finish is refused; a failed write commits nothing.
type MemoryStore struct {
	mu     sync.Mutex
	roles  MemoryRoleMappings
	states map[string]State
	audits []MemoryAudit
	// SCIMUsers lists the tenants SCIM provisioned a user for.
	SCIMUsers map[string]bool
	// Fail, when set, is returned by every call; FailAudit only by Audit (the audit sink is down).
	Fail, FailAudit error
}

func NewMemoryStore(roles MemoryRoleMappings) *MemoryStore {
	return &MemoryStore{roles: roles, states: map[string]State{}, SCIMUsers: map[string]bool{}}
}

// Audits returns the committed audit rows.
func (m *MemoryStore) Audits() []MemoryAudit {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]MemoryAudit(nil), m.audits...)
}

func (m *MemoryStore) Get(ctx context.Context, tenantID string) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return State{}, m.Fail
	}
	st, ok := m.states[tenantID]
	if !ok {
		st = Initial()
	}
	st = st.clone()
	var err error
	st.Superseded, err = m.superseded(ctx, tenantID)
	return st, err
}

// superseded mirrors the Postgres read: a change_request revision exists. After one, no setup revision is ever
// appended (the service and shared 0033 refuse it), so the latest revision's source tells.
func (m *MemoryStore) superseded(ctx context.Context, tenantID string) (bool, error) {
	if m.roles == nil {
		return false, nil
	}
	latest, found, err := m.roles.Latest(ctx, tenantID)
	if err != nil {
		return false, ErrUnavailable
	}
	return found && latest.Source == rolemap.SourceChangeRequest, nil
}

func (m *MemoryStore) Write(ctx context.Context, tenantID string, fn func(tx Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return m.Fail
	}
	st, ok := m.states[tenantID]
	if !ok {
		st = Initial()
	}
	sup, err := m.superseded(ctx, tenantID)
	if err != nil {
		return err
	}
	st.Superseded = sup
	t := &memTx{store: m, tenantID: tenantID, state: st.clone(), next: st.clone()}
	if err := fn(t); err != nil {
		return err
	}
	if t.mapping != nil {
		if _, err := m.roles.Append(ctx, tenantID, t.mapping.doc, rolemap.SourceSetup, nil, &t.mapping.actor, t.mapping.base); err != nil {
			return err
		}
	}
	m.states[tenantID] = t.next
	m.audits = append(m.audits, t.audits...)
	return nil
}

type memMapping struct {
	doc   rolemap.Document
	base  int64
	actor string
}

type memTx struct {
	store    *MemoryStore
	tenantID string
	state    State
	next     State
	mapping  *memMapping
	audits   []MemoryAudit
}

func (t *memTx) State() State { return t.state.clone() }

func (t *memTx) Put(_ context.Context, s State) error {
	if !t.state.Open() {
		return ErrUnavailable // shared 0033: a finished row never changes
	}
	t.next = s.clone()
	return nil
}

func (t *memTx) SCIMUserExists(context.Context) (bool, error) {
	return t.store.SCIMUsers[t.tenantID], nil
}

func (t *memTx) AppendRoleMapping(ctx context.Context, doc rolemap.Document, baseRevision int64, actor string, now time.Time) (rolemap.Revision, error) {
	if !t.state.Open() || t.state.Superseded {
		return rolemap.Revision{}, rolemap.ErrUnavailable // shared 0033: no setup revision once finished or superseded
	}
	if t.store.roles == nil {
		return rolemap.Revision{}, rolemap.ErrUnavailable
	}
	latest, found, err := t.store.roles.Latest(ctx, t.tenantID)
	if err != nil {
		return rolemap.Revision{}, rolemap.ErrUnavailable
	}
	if (found && latest.Revision != baseRevision) || (!found && baseRevision != 0) {
		return rolemap.Revision{}, rolemap.ErrConflict
	}
	digest, err := doc.Digest()
	if err != nil {
		return rolemap.Revision{}, rolemap.ErrInvalid
	}
	t.mapping = &memMapping{doc: doc, base: baseRevision, actor: actor}
	return rolemap.Revision{Revision: baseRevision + 1, Document: doc, Digest: digest, Source: rolemap.SourceSetup, CreatedBy: &actor, CreatedAt: now}, nil
}

func (t *memTx) LatestRoleMapping(ctx context.Context) (rolemap.Revision, bool, error) {
	if t.store.roles == nil {
		return rolemap.Revision{}, false, ErrUnavailable
	}
	rev, found, err := t.store.roles.Latest(ctx, t.tenantID)
	if err != nil {
		return rolemap.Revision{}, false, ErrUnavailable
	}
	return rev, found, nil
}

func (t *memTx) Audit(_ context.Context, actor Actor, action string, payload map[string]string) error {
	if t.store.FailAudit != nil {
		return t.store.FailAudit
	}
	t.audits = append(t.audits, MemoryAudit{TenantID: t.tenantID, Actor: auditActor(t.tenantID, actor.PrincipalID), Action: action, Payload: payload})
	return nil
}
