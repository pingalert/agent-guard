// Package kill is the fabric-resident kill switch: a signed, per-tenant
// deny list over agent version, agent, tool, purpose and tenant scopes. Operators engage a
// kill through POST /v1/kill (http.go); the publisher re-signs the tenant's snapshot and
// writes it to Valkey key kill:{tenant_id} and to the file fallback {dir}/{tenant_id}.json
// (store.go). Gateways verify and poll that snapshot with a TTL of at most 30s
// (snapshot.go, store.go) and deny before any side effect (precedence.go).
//
// Enforcement needs only the fabric (Valkey + the signed fallback file) and the gateway
// process: no control-API worker, AGP worker or Postgres is on the deny path. The package
// is types/API only and never imports internal/exec or internal/modules.
package kill

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Scope is the dimension a kill applies to.
type Scope string

const (
	ScopeAgentVersion Scope = "agent_version"
	ScopeAgent        Scope = "agent"
	ScopeTool         Scope = "tool"
	ScopePurpose      Scope = "purpose"
	ScopeTenant       Scope = "tenant"
)

// precedence is most-specific first (spec): agent_version > agent > tool > purpose > tenant.
var precedence = [...]Scope{ScopeAgentVersion, ScopeAgent, ScopeTool, ScopePurpose, ScopeTenant}

// Precedence returns a copy of the scope order, most specific first.
func Precedence() []Scope { return append([]Scope(nil), precedence[:]...) }

// MaxTTL is the ceiling on every gateway poll TTL and snapshot ttl_seconds.
const MaxTTL = 30 * time.Second

// KillRecord is one engaged kill. ID is additive to the spec field list so a later
// re-enable can address a single entry.
//
// AckAt/AckPrincipalID/ReenabledAt/ReenablePrincipalID/RecoveryAuditEventID are additive
// fields for recovery (migration 10, internal/shared/kill/recovery.go): the
// original kill facts above stay immutable (append-only, SELECT/INSERT-only grant); these
// six are the only columns recovery ever UPDATEs. ack_at/reenabled_at/ReenableDigest are
// each written exactly once under a CAS on "... IS NULL"; RecoveryAuditEventID is
// overwritten once more on re-enable (ack, then re-enable), always in the same CAS-guarded
// UPDATE as the transition it records, so it always names the real audit_events row for
// the most recent recovery action. A zero value (nil) means "not yet acknowledged/
// re-enabled" and reproduces every pre-existing row and code path -- omitempty keeps an
// un-recovered record's JSON (and therefore its signed snapshot digest) identical to the
// pre-recovery wire shape. ReenableDigest never appears on the wire (json:"-"): it is
// recovery.go's internal idempotency-conflict check, not part of the public
// KillRecord/KillSnapshotV1 contract.
type KillRecord struct {
	ID               string     `json:"id"`
	TenantID         string     `json:"tenant_id"`
	Scope            Scope      `json:"scope"`
	ScopeID          string     `json:"scope_id"`
	Reason           string     `json:"reason"`
	ExpiresAt        *time.Time `json:"expires_at"`
	ActorPrincipalID string     `json:"actor_principal_id"`
	CreatedAt        time.Time  `json:"created_at"`
	// AgentID (additive, shared migration 21) is the agent whose version an
	// agent_version kill names, resolved in the tenant at engage (agentOfVersion). It is empty
	// for every other scope, and for an agent_version kill engaged before shared 0021 whose
	// version the migration could not resolve; such a kill is evaluated as before.
	// omitempty keeps every entry without it byte-identical to the pre-AR-047a wire shape, and a
	// snapshot entry carries it only while the kill is active (normalize, snapshot.go).
	AgentID string `json:"agent_id,omitempty"`

	AckAt                *time.Time `json:"ack_at,omitempty"`
	AckPrincipalID       *string    `json:"ack_principal_id,omitempty"`
	ReenabledAt          *time.Time `json:"reenabled_at,omitempty"`
	ReenablePrincipalID  *string    `json:"reenable_principal_id,omitempty"`
	ReenableDigest       string     `json:"-"`
	RecoveryAuditEventID *string    `json:"recovery_audit_event_id,omitempty"`
}

var (
	uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	// dottedName covers tool capability names (dataset.read, github.pr.merge) and purposes
	// (support.triage): lowercase segments only, so no path, whitespace or markup.
	dottedName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)*$`)
)

const maxReason = 512

// Sentinel errors. Storage and verification problems never reveal detail to callers.
var (
	ErrInvalid         = errors.New("kill: invalid request")
	ErrUnauthenticated = errors.New("kill: unauthenticated")
	ErrForbidden       = errors.New("kill: permission denied")
	ErrNotFound        = errors.New("kill: not found")
	ErrConflict        = errors.New("kill: idempotency conflict")
	ErrPrecondition    = errors.New("kill: failed precondition")
	ErrUnavailable     = errors.New("kill: unavailable")
)

// NewID returns a lowercase canonical UUIDv7 (P0 ID contract).
func NewID() (string, error) { return types.NewUUIDv7() }

// KillID derives the kill id from (tenant, idempotency key): a retried engage
// always names the same kill and can never add a duplicate. The value is UUIDv7-shaped
// (version and variant bits set) so it satisfies the P0 ID pattern; it is not time-ordered.
func KillID(tenantID, idempotencyKey string) string {
	sum := sha256.Sum256([]byte("ent-harness/kill/id/v1:" + tenantID + ":" + idempotencyKey))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func validScope(scope Scope) bool {
	for _, s := range precedence {
		if s == scope {
			return true
		}
	}
	return false
}

// ValidScopeID reports whether id is well formed for scope.
func ValidScopeID(scope Scope, id string) bool {
	switch scope {
	case ScopeAgentVersion, ScopeAgent, ScopeTenant:
		return uuidV7.MatchString(id)
	case ScopeTool, ScopePurpose:
		return len(id) <= 128 && dottedName.MatchString(id)
	}
	return false
}

func validReason(reason string) bool {
	if strings.TrimSpace(reason) == "" || !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > maxReason {
		return false
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Validate checks a record as it must appear in a snapshot of tenantID.
func (r KillRecord) Validate(tenantID string) error {
	if !uuidV7.MatchString(r.ID) || r.TenantID != tenantID || !uuidV7.MatchString(r.TenantID) ||
		!validScope(r.Scope) || !ValidScopeID(r.Scope, r.ScopeID) || !validReason(r.Reason) ||
		!uuidV7.MatchString(r.ActorPrincipalID) || r.CreatedAt.IsZero() {
		return ErrInvalid
	}
	if r.Scope == ScopeTenant && r.ScopeID != tenantID {
		return ErrInvalid
	}
	if r.AgentID != "" {
		if r.Scope != ScopeAgentVersion {
			return ErrInvalid // only an agent_version kill names an agent
		}
		if !uuidV7.MatchString(r.AgentID) {
			return ErrInvalid
		}
	}
	if r.ExpiresAt != nil && !r.ExpiresAt.After(r.CreatedAt) {
		return ErrInvalid
	}
	return nil
}

// ActiveAt reports whether the kill applies at now: not re-enabled, and
// either no expiry or expiry still ahead. A re-enabled entry is inactive regardless of
// expires_at -- this is the sole point where recovery's re-enable stops a published
// snapshot (Evaluate, precedence.go) from denying the recovered scope again.
func (r KillRecord) ActiveAt(now time.Time) bool {
	if r.ReenabledAt != nil {
		return false
	}
	return r.ExpiresAt == nil || now.Before(*r.ExpiresAt)
}

// RecordStore is the durable source of truth for kills (: Postgres
// kill_records). WithSnapshot hands publish the tenant's records and a new, globally
// monotonic snapshot version while holding the tenant's publish lock, so concurrent or
// restarted publishers never interleave or reuse versions.
type RecordStore interface {
	WithSnapshot(ctx context.Context, tenantID string, publish func(records []KillRecord, version int64) error) error
	TenantIDs(ctx context.Context) ([]string, error)
}

// PostgresRecords reads kill_records (shared migration 0008) through the RLS-bound
// application role.
type PostgresRecords struct {
	DB *sql.DB
}

// WithSnapshot implements RecordStore under tenant RLS and a per-tenant advisory lock.
func (p PostgresRecords) WithSnapshot(ctx context.Context, tenantID string, publish func([]KillRecord, int64) error) error {
	if p.DB == nil || !uuidV7.MatchString(tenantID) {
		return ErrUnavailable
	}
	ctx, err := tenancy.WithTenant(ctx, tenantID)
	if err != nil {
		return ErrUnavailable
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", tenantID+":kill:publish"); err != nil {
		return ErrUnavailable
	}
	records, err := loadRecords(ctx, tx)
	if err != nil {
		return err
	}
	// the tenant's lifecycle entry, read in the same transaction under the publish lock.
	lifecycle, err := lifecycleEntries(ctx, tx, tenantID, false)
	if err != nil {
		return err
	}
	records = append(records, lifecycle...)
	var version int64
	if err = tx.QueryRowContext(ctx, "SELECT nextval('kill_snapshot_version_seq')").Scan(&version); err != nil {
		return ErrUnavailable
	}
	if err = publish(records, version); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return ErrUnavailable
	}
	return nil
}

// TenantIDs lists every tenant (tenants plus any tenant holding kills) through the narrow
// SECURITY DEFINER kill.tenant_ids() function.
func (p PostgresRecords) TenantIDs(ctx context.Context) ([]string, error) {
	if p.DB == nil {
		return nil, ErrUnavailable
	}
	rows, err := p.DB.QueryContext(ctx, "SELECT id::text FROM kill.tenant_ids() AS id")
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, ErrUnavailable
		}
		ids = append(ids, id)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return ids, nil
}

// recordColumns includes the recovery columns (migration 10) so every
// snapshot rebuilt from Postgres (loadRecords, below) carries ack/re-enable state -- this
// is what lets Evaluate/ActiveAt stop denying a re-enabled scope. agent_id (shared migration 21,
//) is last.
const recordColumns = "id::text, tenant_id::text, scope, scope_id, reason, expires_at, actor_principal_id::text, created_at, " +
	"ack_at, ack_principal_id::text, reenabled_at, reenable_principal_id::text, reenable_request_sha256, recovery_audit_event_id::text, " +
	"agent_id::text"

func scanRecord(scan func(...any) error) (KillRecord, error) {
	var r KillRecord
	var scope string
	var expires, ackAt, reenabledAt sql.NullTime
	var ackPrincipal, reenablePrincipal, reenableDigest, recoveryAuditEventID, agentID sql.NullString
	if err := scan(&r.ID, &r.TenantID, &scope, &r.ScopeID, &r.Reason, &expires, &r.ActorPrincipalID, &r.CreatedAt,
		&ackAt, &ackPrincipal, &reenabledAt, &reenablePrincipal, &reenableDigest, &recoveryAuditEventID, &agentID); err != nil {
		return KillRecord{}, err
	}
	r.Scope, r.CreatedAt = Scope(scope), r.CreatedAt.UTC()
	if expires.Valid {
		at := expires.Time.UTC()
		r.ExpiresAt = &at
	}
	if ackAt.Valid {
		at := ackAt.Time.UTC()
		r.AckAt = &at
	}
	if ackPrincipal.Valid {
		v := ackPrincipal.String
		r.AckPrincipalID = &v
	}
	if reenabledAt.Valid {
		at := reenabledAt.Time.UTC()
		r.ReenabledAt = &at
	}
	if reenablePrincipal.Valid {
		v := reenablePrincipal.String
		r.ReenablePrincipalID = &v
	}
	if reenableDigest.Valid {
		r.ReenableDigest = reenableDigest.String
	}
	if recoveryAuditEventID.Valid {
		v := recoveryAuditEventID.String
		r.RecoveryAuditEventID = &v
	}
	if agentID.Valid {
		r.AgentID = agentID.String
	}
	return r, nil
}

func loadRecords(ctx context.Context, tx *sql.Tx) ([]KillRecord, error) {
	rows, err := tx.QueryContext(ctx, "SELECT "+recordColumns+" FROM kill_records ORDER BY id")
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	records := []KillRecord{}
	for rows.Next() {
		r, err := scanRecord(rows.Scan)
		if err != nil {
			return nil, ErrUnavailable
		}
		records = append(records, r)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return records, nil
}

// recordByKey returns the kill engaged under an idempotency key and its request digest.
func recordByKey(ctx context.Context, tx *sql.Tx, key string) (KillRecord, string, bool, error) {
	row := tx.QueryRowContext(ctx, "SELECT "+recordColumns+", request_sha256 FROM kill_records WHERE idempotency_key = $1", key)
	var digest string
	r, err := scanRecord(func(dest ...any) error { return row.Scan(append(dest, &digest)...) })
	if errors.Is(err, sql.ErrNoRows) {
		return KillRecord{}, "", false, nil
	}
	if err != nil {
		return KillRecord{}, "", false, ErrUnavailable
	}
	return r, digest, true, nil
}

func insertRecord(ctx context.Context, tx *sql.Tx, r KillRecord, key, digest string) error {
	var expires, agent any
	if r.ExpiresAt != nil {
		expires = *r.ExpiresAt
	}
	if r.AgentID != "" {
		agent = r.AgentID
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO kill_records (id, tenant_id, scope, scope_id, reason, expires_at,
		actor_principal_id, created_at, idempotency_key, request_sha256, agent_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		r.ID, r.TenantID, string(r.Scope), r.ScopeID, r.Reason, expires, r.ActorPrincipalID, r.CreatedAt, key, digest, agent)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// agentOfVersion returns the agent a version belongs to in tenantID. tx is bound to
// the engaging tenant and agent_versions (governance 0001) is RLS-bound to app.tenant_id; the
// query also names the tenant, as recovery.go's lookups do. Another tenant's version is as
// unknown as a missing one: ErrNotFound.
func agentOfVersion(ctx context.Context, tx *sql.Tx, tenantID, versionID string) (string, error) {
	var agentID string
	err := tx.QueryRowContext(ctx, "SELECT agent_id::text FROM agent_versions WHERE id = $1::uuid AND tenant_id = $2::uuid",
		versionID, tenantID).Scan(&agentID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return agentID, nil
}

// MemoryRecords is an in-process RecordStore for unit tests and local fixtures. Its
// version counter plays the role of the Postgres sequence and survives Publisher restarts
// as long as the MemoryRecords value does.
type MemoryRecords struct {
	mu        sync.Mutex
	tenants   map[string][]KillRecord
	lifecycle map[string]time.Time // tenants not active, and since when
	version   int64
	down      bool
}

// NewMemoryRecords registers the given tenants with no kills.
func NewMemoryRecords(tenants ...string) *MemoryRecords {
	m := &MemoryRecords{tenants: map[string][]KillRecord{}, lifecycle: map[string]time.Time{}}
	for _, t := range tenants {
		m.tenants[t] = nil
	}
	return m
}

// Add appends a kill (the Postgres INSERT of POST /v1/kill).
func (m *MemoryRecords) Add(r KillRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tenants[r.TenantID] = append(m.tenants[r.TenantID], r)
}

// SetLifecycle records tenantID's lifecycle state, changed at since: while it is not active, the
// tenant's snapshots carry its lifecycle entry, as PostgresRecords' do from tenants.state.
func (m *MemoryRecords) SetLifecycle(tenantID string, state tenancy.TenantLifecycleState, since time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if state == tenancy.LifecycleActive {
		delete(m.lifecycle, tenantID)
		return
	}
	m.lifecycle[tenantID] = since
}

// SetDown makes every call fail (a Postgres outage).
func (m *MemoryRecords) SetDown(down bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.down = down
}

// WithSnapshot implements RecordStore; the whole call is serialized.
func (m *MemoryRecords) WithSnapshot(_ context.Context, tenantID string, publish func([]KillRecord, int64) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return ErrUnavailable
	}
	records := append([]KillRecord{}, m.tenants[tenantID]...)
	if since, ok := m.lifecycle[tenantID]; ok {
		records = append(records, LifecycleEntry(tenantID, since))
	}
	m.version++
	return publish(records, m.version)
}

// TenantIDs implements RecordStore.
func (m *MemoryRecords) TenantIDs(context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return nil, ErrUnavailable
	}
	ids := make([]string, 0, len(m.tenants))
	for id := range m.tenants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}
