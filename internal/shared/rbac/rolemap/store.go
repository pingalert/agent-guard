package rolemap

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// The sources of a revision (role_mappings.source).
const (
	SourceSeed          = "seed"
	SourceSetup         = "setup"
	SourceChangeRequest = "change_request"
)

// MaxHistory bounds one History page.
const MaxHistory = 100

// Revision is one stored revision of a tenant's mapping.
type Revision struct {
	Revision  int64
	Document  Document
	Digest    string
	Source    string
	ChangeID  *string
	CreatedBy *string
	CreatedAt time.Time
}

// Store keeps a tenant's mapping revisions. Append and SeedIfEmpty apply Validate with the store's bootstrap
// group, so no writer can store a document that locks the tenant out.
type Store interface {
	Latest(ctx context.Context, tenantID string) (Revision, bool, error)
	History(ctx context.Context, tenantID string, limit int, beforeRevision int64) ([]Revision, error)
	Append(ctx context.Context, tenantID string, doc Document, source string, changeID, actor *string, expectRevision int64) (Revision, error)
	SeedIfEmpty(ctx context.Context, tenantID string, doc Document) (bool, error)
}

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// prepare checks a write and returns the stored JSON and its digest. A seed names no change and no actor; a
// setup save names an actor and no change; a change request names both. The lockout guard applies to every write
// but a seed, which may lack an admin (the CONTROL_API_ROLE_MAP_FILE an install already boots with; the boot
// warns role_mapping.seed_no_admin); every later revision must keep one.
func prepare(doc Document, bootstrapGroup, source string, changeID, actor *string, expectRevision int64) ([]byte, string, error) {
	if err := doc.Validate(bootstrapGroup); err != nil && !(source == SourceSeed && errors.Is(err, ErrNoAdmin)) {
		return nil, "", err
	}
	if expectRevision < 0 || !slices.Contains([]string{SourceSeed, SourceSetup, SourceChangeRequest}, source) ||
		(changeID != nil) != (source == SourceChangeRequest) || (actor != nil) == (source == SourceSeed) ||
		(changeID != nil && !uuidV7.MatchString(*changeID)) || (actor != nil && !uuidV7.MatchString(*actor)) {
		return nil, "", fmt.Errorf("%w: write fields", ErrInvalid)
	}
	raw, err := doc.canonical()
	if err != nil {
		return nil, "", ErrInvalid
	}
	digest, err := doc.Digest()
	if err != nil {
		return nil, "", err
	}
	return raw, digest, nil
}

// PostgresStore is the Store over role_mappings (shared 0031) on the tenancy_app pool. Every statement runs in
// a tenant-bound transaction (tenancy.BindTx, FORCE RLS) and also names the tenant explicitly.
type PostgresStore struct {
	db        *sql.DB
	bootstrap string
	now       func() time.Time
}

// NewPostgresStore builds the store; bootstrapGroup is CONTROL_API_BOOTSTRAP_ADMIN_GROUP ("" when unset).
func NewPostgresStore(db *sql.DB, bootstrapGroup string) *PostgresStore {
	return &PostgresStore{db: db, bootstrap: bootstrapGroup, now: time.Now}
}

const revisionColumns = `SELECT revision, document, digest, source, change_id::text, created_by::text, created_at FROM role_mappings`

const latestQuery = revisionColumns + ` WHERE tenant_id = $1::uuid ORDER BY revision DESC LIMIT 1`

const historyQuery = revisionColumns + ` WHERE tenant_id = $1::uuid AND ($2::bigint = 0 OR revision < $2::bigint)
	ORDER BY revision DESC LIMIT $3`

// appendQuery inserts revision expect+1 only while expect is the latest (0: no row yet); a concurrent writer that
// took the revision first leaves no row inserted.
const appendQuery = `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, change_id, created_by, created_at)
	SELECT $1::uuid, $2::bigint + 1, $3::jsonb, $4, $5, $6::uuid, $7::uuid, $8
	WHERE coalesce((SELECT max(revision) FROM role_mappings WHERE tenant_id = $1::uuid), 0) = $2::bigint
	ON CONFLICT (tenant_id, revision) DO NOTHING`

// seedQuery inserts revision 1 only for a tenant without a row.
const seedQuery = `INSERT INTO role_mappings (tenant_id, revision, document, digest, source, created_at)
	SELECT $1::uuid, 1, $2::jsonb, $3, 'seed', $4
	WHERE NOT EXISTS (SELECT 1 FROM role_mappings WHERE tenant_id = $1::uuid)
	ON CONFLICT (tenant_id, revision) DO NOTHING`

type rowScanner interface{ Scan(...any) error }

func scanRevision(row rowScanner) (Revision, error) {
	var (
		r                   Revision
		raw                 []byte
		changeID, createdBy sql.NullString
	)
	if err := row.Scan(&r.Revision, &raw, &r.Digest, &r.Source, &changeID, &createdBy, &r.CreatedAt); err != nil {
		return Revision{}, err
	}
	if err := json.Unmarshal(raw, &r.Document); err != nil {
		return Revision{}, ErrUnavailable
	}
	if changeID.Valid {
		r.ChangeID = &changeID.String
	}
	if createdBy.Valid {
		r.CreatedBy = &createdBy.String
	}
	r.CreatedAt = r.CreatedAt.UTC()
	return r, nil
}

func (s *PostgresStore) begin(ctx context.Context, tenantID string, write bool) (context.Context, *sql.Tx, error) {
	if s == nil || s.db == nil {
		return nil, nil, ErrUnavailable
	}
	tctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return nil, nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(tctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if err = tenancy.BindTx(tctx, tx); err != nil {
		_ = tx.Rollback()
		return nil, nil, ErrUnavailable
	}
	return tctx, tx, nil
}

func (s *PostgresStore) Latest(ctx context.Context, tenantID string) (Revision, bool, error) {
	tctx, tx, err := s.begin(ctx, tenantID, false)
	if err != nil {
		return Revision{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	r, err := scanRevision(tx.QueryRowContext(tctx, latestQuery, tenantID))
	if errors.Is(err, sql.ErrNoRows) {
		return Revision{}, false, nil
	}
	if err != nil {
		return Revision{}, false, ErrUnavailable
	}
	return r, true, nil
}

func (s *PostgresStore) History(ctx context.Context, tenantID string, limit int, beforeRevision int64) ([]Revision, error) {
	if limit < 1 || limit > MaxHistory || beforeRevision < 0 {
		return nil, ErrInvalid
	}
	tctx, tx, err := s.begin(ctx, tenantID, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(tctx, historyQuery, tenantID, beforeRevision, limit)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := []Revision{}
	for rows.Next() {
		r, err := scanRevision(rows)
		if err != nil {
			return nil, ErrUnavailable
		}
		out = append(out, r)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

func (s *PostgresStore) Append(ctx context.Context, tenantID string, doc Document, source string, changeID, actor *string, expectRevision int64) (Revision, error) {
	tctx, tx, err := s.begin(ctx, tenantID, true)
	if err != nil {
		return Revision{}, err
	}
	defer func() { _ = tx.Rollback() }()
	r, err := appendTx(tctx, tx, tenantID, doc, s.bootstrap, source, changeID, actor, expectRevision, s.now())
	if err != nil {
		return Revision{}, err
	}
	if err = tx.Commit(); err != nil {
		return Revision{}, ErrUnavailable
	}
	return r, nil
}

// AppendTx is Append inside the caller's transaction, already bound to tenantID (tenancy.BindTx): the change
// request's approve transaction (Task 4) or the setup save (Task 5), which write their audit row in the same
// transaction. It applies the store's bootstrap group; callers cannot pass one. The caller clears the Cache entry
// after its commit (or calls (*Cache).AppendTx, the same write with the cache's group).
func (s *PostgresStore) AppendTx(ctx context.Context, tx *sql.Tx, tenantID string, doc Document, source string, changeID, actor *string, expectRevision int64, now time.Time) (Revision, error) {
	return appendTx(ctx, tx, tenantID, doc, s.bootstrap, source, changeID, actor, expectRevision, now)
}

// appendTx writes revision expectRevision+1 in tx. A seed is written only by SeedIfEmpty; the context must carry
// tenantID's scope (as audit.AuditWriter.AppendTx); both are ErrInvalid before any SQL. A lost race is ErrConflict:
// usually 0 rows through ON CONFLICT DO NOTHING (tx still usable); a change id already applied (23505) or a
// serialization failure (40001) aborts tx, which the caller rolls back.
func appendTx(ctx context.Context, tx *sql.Tx, tenantID string, doc Document, bootstrapGroup, source string, changeID, actor *string, expectRevision int64, now time.Time) (Revision, error) {
	if source == SourceSeed {
		return Revision{}, fmt.Errorf("%w: a seed is written only by SeedIfEmpty", ErrInvalid)
	}
	if scope, ok := tenancy.FromContext(ctx); !ok || scope.TenantID != tenantID || tx == nil {
		return Revision{}, fmt.Errorf("%w: the transaction is not bound to the tenant", ErrInvalid)
	}
	raw, digest, err := prepare(doc, bootstrapGroup, source, changeID, actor, expectRevision)
	if err != nil {
		return Revision{}, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	result, err := tx.ExecContext(ctx, appendQuery, tenantID, expectRevision, string(raw), digest, source, changeID, actor, now)
	if raceLost(err) {
		return Revision{}, ErrConflict // a concurrent writer took the revision or the change id
	}
	if err != nil {
		return Revision{}, ErrUnavailable
	}
	n, err := result.RowsAffected()
	if err != nil {
		return Revision{}, ErrUnavailable
	}
	if n != 1 {
		return Revision{}, ErrConflict // expectRevision is not the latest, or a concurrent write took expectRevision+1
	}
	return Revision{Revision: expectRevision + 1, Document: doc, Digest: digest, Source: source, ChangeID: changeID, CreatedBy: actor, CreatedAt: now}, nil
}

// raceLost reports a concurrent writer's win: 40001 or 23505 (the precedent of sod/tenant_matrix.go:333-347).
func raceLost(err error) bool {
	var pe *pq.Error
	return errors.As(err, &pe) && (pe.Code == "40001" || pe.Code == "23505")
}

// seedActor is the audit actor of a boot seed.
const seedActor = "system:control-api"

func (s *PostgresStore) SeedIfEmpty(ctx context.Context, tenantID string, doc Document) (bool, error) {
	raw, digest, err := prepare(doc, s.bootstrap, SourceSeed, nil, nil, 0)
	if err != nil {
		return false, err
	}
	tctx, tx, err := s.begin(ctx, tenantID, true)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	now := s.now().UTC().Truncate(time.Microsecond)
	result, err := tx.ExecContext(tctx, seedQuery, tenantID, string(raw), digest, now)
	if raceLost(err) {
		return false, nil // a concurrent seed or first write took revision 1 (the deferred rollback ends tx)
	}
	if err != nil {
		return false, ErrUnavailable
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, ErrUnavailable
	}
	if n != 1 {
		return false, nil // the tenant already has a row: nothing written, nothing audited
	}
	payload, err := json.Marshal(map[string]string{"revision": "1", "source": SourceSeed, "digest": digest})
	if err != nil {
		return false, ErrUnavailable
	}
	if _, err = (audit.AuditWriter{}).AppendTx(tctx, tx, audit.Event{TenantID: tenantID, OccurredAt: now, Actor: seedActor,
		Action: "role_mapping.seeded", Resource: "role_mapping", Outcome: "success", PolicyBundle: rbac.BundleID(), Payload: payload}); err != nil {
		return false, ErrUnavailable
	}
	if err = tx.Commit(); err != nil {
		return false, ErrUnavailable
	}
	return true, nil
}

// MemoryStore is an in-process Store with the same rules as PostgresStore, for tests (as kill.MemoryRecords).
type MemoryStore struct {
	bootstrap string
	now       func() time.Time
	mu        sync.Mutex
	revisions map[string][]Revision
	// Fail, when set, is returned by every call (a store that is down).
	Fail error
}

// NewMemoryStore builds an empty MemoryStore.
func NewMemoryStore(bootstrapGroup string) *MemoryStore {
	return &MemoryStore{bootstrap: bootstrapGroup, now: time.Now, revisions: map[string][]Revision{}}
}

func (m *MemoryStore) Latest(_ context.Context, tenantID string) (Revision, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return Revision{}, false, m.Fail
	}
	revs := m.revisions[tenantID]
	if len(revs) == 0 {
		return Revision{}, false, nil
	}
	return revs[len(revs)-1], true, nil
}

func (m *MemoryStore) History(_ context.Context, tenantID string, limit int, beforeRevision int64) ([]Revision, error) {
	if limit < 1 || limit > MaxHistory || beforeRevision < 0 {
		return nil, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return nil, m.Fail
	}
	out := []Revision{}
	revs := m.revisions[tenantID]
	for i := len(revs) - 1; i >= 0 && len(out) < limit; i-- {
		if beforeRevision == 0 || revs[i].Revision < beforeRevision {
			out = append(out, revs[i])
		}
	}
	return out, nil
}

func (m *MemoryStore) Append(_ context.Context, tenantID string, doc Document, source string, changeID, actor *string, expectRevision int64) (Revision, error) {
	if source == SourceSeed {
		return Revision{}, fmt.Errorf("%w: a seed is written only by SeedIfEmpty", ErrInvalid)
	}
	_, digest, err := prepare(doc, m.bootstrap, source, changeID, actor, expectRevision)
	if err != nil {
		return Revision{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return Revision{}, m.Fail
	}
	if int64(len(m.revisions[tenantID])) != expectRevision {
		return Revision{}, ErrConflict
	}
	r := Revision{Revision: expectRevision + 1, Document: doc, Digest: digest, Source: source, ChangeID: changeID, CreatedBy: actor,
		CreatedAt: m.now().UTC()}
	m.revisions[tenantID] = append(m.revisions[tenantID], r)
	return r, nil
}

func (m *MemoryStore) SeedIfEmpty(_ context.Context, tenantID string, doc Document) (bool, error) {
	_, digest, err := prepare(doc, m.bootstrap, SourceSeed, nil, nil, 0)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return false, m.Fail
	}
	if len(m.revisions[tenantID]) > 0 {
		return false, nil
	}
	m.revisions[tenantID] = []Revision{{Revision: 1, Document: doc, Digest: digest, Source: SourceSeed, CreatedAt: m.now().UTC()}}
	return true, nil
}
