package sod

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// Per-tenant maker-checker matrix above the platform floor. The platform floor is the
// matrix of matrix.go and maker_checker.rego, enforced on every decision whatever a tenant configures. A
// tenant's matrix may only make it stricter, per kind:
//
//	{"<kind>": {"makers": [...], "required_checkers": n}, ...}
//
// makers is a non-empty, non-repeating subset of the floor's makers of the kind, and required_checkers, the
// number of distinct checkers who must approve, is a whole number from 1 (the floor) to MaxRequiredCheckers.
// The checkers stay the floor's (change-approver; security-lead beyond the break-glass cap): the floor has one
// checker role per kind, so a narrower checker list would be empty. A kind the document does not name keeps
// its floor row; a kind the platform does not know has no floor makers, so no row for it is valid. The
// tenant's matrix is the latest row of sod_tenant_matrices (governance 0045), written only by the execute
// step of an approved sod_matrix change request; a tenant without one is at the floor. A stored document is
// read row by row (storedMatrix): a row that no longer parses strictly, because a later release dropped its
// kind, narrowed the floor's makers or lowered MaxRequiredCheckers under it, keeps every tightening it still
// can and marks the matrix tenant_degraded; it never reads looser than the floor or than what the row says.
// Every decision binds the digest, source and version of the matrix it used in its audit row (bindMatrix).

const (
	// FloorRequiredCheckers is the platform floor: one independent checker approves.
	FloorRequiredCheckers = 1
	// MaxRequiredCheckers bounds how many distinct checkers a tenant may require for one kind.
	MaxRequiredCheckers = 3

	// MatrixSourceFloor: the tenant has no matrix. MatrixSourceTenant: its latest matrix applies, every row
	// parsed strictly. MatrixSourceDegraded: at least one row of its latest matrix did not parse strictly and
	// was read row by row (storedMatrix).
	MatrixSourceFloor    = "floor"
	MatrixSourceTenant   = "tenant"
	MatrixSourceDegraded = "tenant_degraded"

	// SoDMatrixSubject is the subject of every sod_matrix change request (one matrix per tenant).
	SoDMatrixSubject = "sod-matrix:tenant"

	// ActionCoApprove audits one checker's approval that is recorded toward the tenant's required checkers
	// while the change request stays pending.
	ActionCoApprove = "agp.change.co_approve"

	matrixDigestDomain = "ent-harness/sod/matrix/v1\n"

	// The tables of governance 0045, as the sod.tenant_matrix_unreadable log line names them.
	matricesTable  = "sod_tenant_matrices"
	approvalsTable = "sod_change_request_approvals"
)

// sodMatrixSpec is the closed sod_matrix payload: the proposed document and the version it replaces (0: none).
var sodMatrixSpec = fieldSpec{"matrix": "sod_matrix", "base_version": "count"}

// errSoDMatrixApply is a refused sod_matrix write at execution: retried, then recorded failed.
var errSoDMatrixApply = errors.New("sod: sod_matrix apply refused")

// TenantRule is one kind's row of an effective matrix: its makers and checkers (the floor's checkers), and
// how many distinct checkers must approve.
type TenantRule struct {
	Makers            []string `json:"makers"`
	Checkers          []string `json:"checkers"`
	BeyondCapCheckers []string `json:"beyond_cap_checkers"`
	RequiredCheckers  int      `json:"required_checkers"`
}

// Matrix is the effective maker-checker matrix of one tenant: the floor, tightened by the tenant's latest
// matrix. Source and Version say where it came from (Version is the stored version, 0 for none).
type Matrix struct {
	Source  string
	Version int
	rules   map[Kind]TenantRule
}

func sortedCopy(roles []string) []string {
	out := append([]string{}, roles...)
	slices.Sort(out)
	return out
}

func floorRule(kind Kind) TenantRule {
	rule := matrix[kind]
	return TenantRule{Makers: sortedCopy(rule.Makers), Checkers: sortedCopy(rule.Checkers),
		BeyondCapCheckers: sortedCopy(rule.BeyondCapCheckers), RequiredCheckers: FloorRequiredCheckers}
}

// FloorMatrix is the platform floor alone.
func FloorMatrix() Matrix {
	rules := map[Kind]TenantRule{}
	for _, kind := range Kinds {
		rules[kind] = floorRule(kind)
	}
	return Matrix{Source: MatrixSourceFloor, rules: rules}
}

// Rule returns kind's row of the effective matrix.
func (m Matrix) Rule(kind Kind) (TenantRule, bool) {
	rule, ok := m.rules[kind]
	return rule, ok
}

// Required is the number of distinct checkers kind needs, never below the floor's one.
func (m Matrix) Required(kind Kind) int {
	return max(m.rules[kind].RequiredCheckers, FloorRequiredCheckers)
}

// Digest is the SHA-256 of the canonical effective matrix: every kind in Kinds order with its sorted lists
// and its required count.
func (m Matrix) Digest() string {
	type row struct {
		Kind Kind `json:"kind"`
		TenantRule
	}
	rows := make([]row, 0, len(Kinds))
	for _, kind := range Kinds {
		rows = append(rows, row{Kind: kind, TenantRule: m.rules[kind]})
	}
	raw, _ := json.Marshal(rows)
	sum := sha256.Sum256(append([]byte(matrixDigestDomain), raw...))
	return hex.EncodeToString(sum[:])
}

// AllowMaker refuses a maker whose role the tenant's row for kind does not list (CheckMaker applies the
// floor).
func (m Matrix) AllowMaker(kind Kind, role string) error {
	rule, ok := m.rules[kind]
	if !ok || !slices.Contains(rule.Makers, role) {
		return ErrConflictingRoles
	}
	return nil
}

// parseTenantRule reads one kind's closed row {makers, required_checkers} against the floor.
func parseTenantRule(kind Kind, raw any) (TenantRule, bool) {
	row, ok := raw.(map[string]any)
	if !ok || len(row) != 2 {
		return TenantRule{}, false
	}
	items, ok := row["makers"].([]any)
	required, okR := wholeNumber(row["required_checkers"])
	if !ok || !okR || len(items) == 0 || required < FloorRequiredCheckers || required > MaxRequiredCheckers {
		return TenantRule{}, false
	}
	rule := floorRule(kind)
	makers := []string{}
	for _, item := range items {
		role, isString := item.(string)
		if !isString || !slices.Contains(rule.Makers, role) || slices.Contains(makers, role) {
			return TenantRule{}, false
		}
		makers = append(makers, role)
	}
	slices.Sort(makers)
	rule.Makers, rule.RequiredCheckers = makers, required
	return rule, true
}

// parseTenantDocument reads a tenant matrix document: the rows of the kinds it names.
func parseTenantDocument(doc map[string]any) (map[Kind]TenantRule, error) {
	rows := map[Kind]TenantRule{}
	for name, raw := range doc {
		rule, ok := parseTenantRule(Kind(name), raw)
		if !ok {
			return nil, ErrInvalid
		}
		rows[Kind(name)] = rule
	}
	return rows, nil
}

// ParseTenantMatrix validates a tenant matrix document against the floor and returns the effective matrix:
// the floor, with each kind the document names replaced by its stricter row. Anything a tenant may not set is
// ErrInvalid.
func ParseTenantMatrix(doc map[string]any) (Matrix, error) {
	rows, err := parseTenantDocument(doc)
	if err != nil {
		return Matrix{}, err
	}
	m := FloorMatrix()
	m.Source = MatrixSourceTenant
	for kind, rule := range rows {
		m.rules[kind] = rule
	}
	return m, nil
}

// storedMatrix reads a stored tenant matrix document row by row and returns the effective matrix and the
// names of the rows that did not parse strictly, sorted. A strict row applies as written. Any other row
// marks the matrix tenant_degraded and is read as strictly as it still can be: a kind the platform no longer
// knows is ignored; otherwise degradedRule reads it.
func storedMatrix(doc map[string]any) (Matrix, []string) {
	m, degraded := Matrix{Source: MatrixSourceTenant, rules: FloorMatrix().rules}, []string{}
	for name, raw := range doc {
		kind := Kind(name)
		if strict, ok := parseTenantRule(kind, raw); ok {
			m.rules[kind] = strict
			continue
		}
		degraded = append(degraded, name)
		if slices.Contains(Kinds, kind) {
			m.rules[kind] = degradedRule(kind, raw)
		}
	}
	if len(degraded) > 0 {
		m.Source = MatrixSourceDegraded
	}
	slices.Sort(degraded)
	return m, degraded
}

// degradedRule reads a stored row of a known kind that failed the strict parse: its makers are the stored
// makers the floor still lists, sorted and unique (none left: no one may make the kind until a sod_matrix
// change replaces the row); its count is the stored whole number clamped to 1..MaxRequiredCheckers (1 when
// it is not a whole number); other keys are ignored; a row that is not an object is the floor row. The
// checkers stay the floor's.
func degradedRule(kind Kind, raw any) TenantRule {
	rule := floorRule(kind)
	row, ok := raw.(map[string]any)
	if !ok {
		return rule
	}
	stored, _ := row["makers"].([]any)
	makers := []string{}
	for _, item := range stored {
		role, _ := item.(string)
		if slices.Contains(rule.Makers, role) && !slices.Contains(makers, role) {
			makers = append(makers, role)
		}
	}
	slices.Sort(makers)
	required, _ := wholeNumber(row["required_checkers"])
	rule.Makers, rule.RequiredCheckers = makers, min(max(required, FloorRequiredCheckers), MaxRequiredCheckers)
	return rule
}

// tenantMatrixValue is the "sod_matrix" payload field: a valid tenant matrix document, returned in its
// canonical form (the kinds it names, each with its sorted makers and its required count).
func tenantMatrixValue(raw any) (map[string]any, bool) {
	doc, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	rows, err := parseTenantDocument(doc)
	if err != nil {
		return nil, false
	}
	out := map[string]any{}
	for kind, rule := range rows {
		out[string(kind)] = map[string]any{"makers": rule.Makers, "required_checkers": rule.RequiredCheckers}
	}
	return out, true
}

// unreadable logs a refused read of a governance 0045 table (its name only, never an id) and returns
// ErrUnavailable: filing, deciding and expiring refuse rather than go on without the tenant's matrix or its
// recorded approvals.
func (s *Service) unreadable(ctx context.Context, table string) error {
	s.logger.WarnContext(ctx, "sod.tenant_matrix_unreadable", "table", table)
	return ErrUnavailable
}

// tenantMatrix reads the tenant's latest matrix in the caller's tenant-bound transaction and returns the
// effective matrix: the floor when the tenant has none, else its stored document read row by row
// (storedMatrix), with one sod.tenant_matrix_invalid line per row that did not parse strictly. A read error
// is logged and refuses (ErrUnavailable).
func (s *Service) tenantMatrix(ctx context.Context, tx *sql.Tx, tenantID string) (Matrix, error) {
	var (
		version int
		raw     string
		doc     map[string]any
	)
	err := tx.QueryRowContext(ctx, `SELECT version, document::text FROM sod_tenant_matrices WHERE tenant_id = $1::uuid
		ORDER BY version DESC LIMIT 1`, tenantID).Scan(&version, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return FloorMatrix(), nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(raw), &doc)
	}
	if err != nil {
		return Matrix{}, s.unreadable(ctx, matricesTable)
	}
	m, degraded := storedMatrix(doc)
	for _, name := range degraded {
		s.logger.WarnContext(ctx, "sod.tenant_matrix_invalid", "version", version, "kind", name)
	}
	m.Version = version
	return m, nil
}

// bindMatrix adds the effective matrix a decision used to its audit and event data.
func bindMatrix(data map[string]string, m Matrix, kind Kind) map[string]string {
	data["sod_matrix_digest"] = m.Digest()
	data["sod_matrix_source"] = m.Source
	data["sod_matrix_version"] = strconv.Itoa(m.Version)
	data["required_checkers"] = strconv.Itoa(m.Required(kind))
	return data
}

// sodMatrixOpen refuses a sod_matrix change whose base_version is not the tenant's current version (412
// sod_matrix_not_applicable): it was filed against a matrix that has since changed.
func sodMatrixOpen(m Matrix, payload map[string]any) error {
	base, ok := wholeNumber(payload["base_version"])
	if !ok || base != m.Version {
		return ErrSoDMatrixNotApplicable
	}
	return nil
}

// applySoDMatrix writes the approved document as the tenant's next version, copied in SQL from the stored
// payload; governance 0045's guard re-checks the change request, its checker, the document and that the
// version is the one after the tenant's latest.
func applySoDMatrix(ctx context.Context, tx *sql.Tx, r ChangeRequest, now time.Time) error {
	return exactlyOne(tx.ExecContext(ctx, `INSERT INTO sod_tenant_matrices (tenant_id, version, document, change_request_id, approved_by, created_at)
		SELECT cr.tenant_id, (cr.payload->>'base_version')::int + 1, cr.payload->'matrix', cr.id, cr.checker_principal_id, $2
		FROM sod_change_requests cr WHERE cr.id = $1::uuid AND cr.tenant_id = $3::uuid AND cr.kind = 'sod_matrix'`,
		r.ID, now, r.TenantID))
}

// sodMatrixApplyCause names the class of a refused sod_matrix write for the sod.tenant_matrix_apply_refused
// log line, never an id or the document: guard (42501: governance 0045's guard), version (40001 or 23505: the
// tenant's version moved past base_version; file again on the current version), check (23514: the document
// CHECK), other.
func sodMatrixApplyCause(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "42501":
			return "guard"
		case "40001", "23505":
			return "version"
		case "23514":
			return "check"
		}
	}
	return "other"
}

// approval is one recorded checker approval of a change request that needs more than one checker.
type approval struct {
	PrincipalID, Role, ChangeID, RequestSHA256 string
}

// recordedApprovals are the approvals the tenant recorded so far for one change request. A read error is
// logged and refuses (ErrUnavailable).
func (s *Service) recordedApprovals(ctx context.Context, tx *sql.Tx, tenantID, changeID string) ([]approval, error) {
	out, err := func() ([]approval, error) {
		rows, err := tx.QueryContext(ctx, `SELECT checker_principal_id::text, checker_role FROM sod_change_request_approvals
			WHERE tenant_id = $1::uuid AND change_request_id = $2::uuid ORDER BY decided_at, checker_principal_id`, tenantID, changeID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []approval
		for rows.Next() {
			var a approval
			if err = rows.Scan(&a.PrincipalID, &a.Role); err != nil {
				return nil, err
			}
			out = append(out, a)
		}
		return out, rows.Err()
	}()
	if err != nil {
		return nil, s.unreadable(ctx, approvalsTable)
	}
	return out, nil
}

// approversOf are the checkers the tenant recorded approvals for, per change request of ids, oldest first, in
// one read for the whole page. A read error is logged and refuses (ErrUnavailable), unless the caller's context
// ended first (a cancelled read is not a store outage).
func (s *Service) approversOf(ctx context.Context, tx *sql.Tx, tenantID string, ids []string) (map[string][]string, error) {
	out, err := func() (map[string][]string, error) {
		rows, err := tx.QueryContext(ctx, `SELECT change_request_id::text, checker_principal_id::text FROM sod_change_request_approvals
			WHERE tenant_id = $1::uuid AND change_request_id = ANY($2::uuid[]) ORDER BY decided_at, checker_principal_id`, tenantID, pq.Array(ids))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string][]string{}
		for rows.Next() {
			var changeID, checker string
			if err = rows.Scan(&changeID, &checker); err != nil {
				return nil, err
			}
			out[changeID] = append(out[changeID], checker)
		}
		return out, rows.Err()
	}()
	if err != nil && ctx.Err() != nil {
		return nil, ErrUnavailable // the caller went away: not a store outage, not logged
	}
	if err != nil {
		return nil, s.unreadable(ctx, approvalsTable)
	}
	return out, nil
}

// approvalByKey is the approval the tenant recorded under an idempotency key, if any. A read error is logged
// and refuses (ErrUnavailable).
func (s *Service) approvalByKey(ctx context.Context, tx *sql.Tx, tenantID, key string) (approval, bool, error) {
	var a approval
	err := tx.QueryRowContext(ctx, `SELECT change_request_id::text, request_sha256 FROM sod_change_request_approvals
		WHERE tenant_id = $1::uuid AND idempotency_key = $2`, tenantID, key).Scan(&a.ChangeID, &a.RequestSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return approval{}, false, nil
	}
	if err != nil {
		return approval{}, false, s.unreadable(ctx, approvalsTable)
	}
	return a, true, nil
}

// qualifyingApprovals keeps the recorded approvals that still qualify now, each with its recorded role: a
// distinct principal (compared case-insensitively) who is neither the maker nor the deciding checker, with a
// recorded role the floor accepts as checker for this decision (CheckChecker: the kind's checker list and
// change_request.decide; beyond the break-glass cap, security-lead only). Only these count toward the
// required checkers, under the matrix in force at this decision.
func qualifyingApprovals(kind Kind, maker, checker Party, beyondCap bool, recorded []approval) []CoChecker {
	out := []CoChecker{}
	for _, a := range recorded {
		id := strings.ToLower(a.PrincipalID)
		if id == "" || id == strings.ToLower(maker.PrincipalID) || id == strings.ToLower(checker.PrincipalID) || slices.ContainsFunc(out, func(c CoChecker) bool { return c.PrincipalID == id }) {
			continue
		}
		if CheckChecker(kind, Party{PrincipalID: a.PrincipalID, Role: a.Role}, beyondCap) != nil {
			continue
		}
		out = append(out, CoChecker{PrincipalID: id, Role: a.Role})
	}
	return out
}

// recordApproval records one checker's approval of a change request that needs more checkers than have
// approved: an append-only sod_change_request_approvals row (governance 0045's guard: pending, unexpired,
// never the maker; one per checker, so a second approval by the same checker is 409) and its audit row,
// with the request left pending and no event or workflow signal.
func (s *Service) recordApproval(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, m Matrix, r ChangeRequest,
	hash string, approvals int) (ChangeRequest, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO sod_change_request_approvals (tenant_id, change_request_id, checker_principal_id, checker_role,
		sod_matrix_digest, decided_at, idempotency_key, request_sha256) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		scope.TenantID, r.ID, actor.PrincipalID, actor.Role, m.Digest(), now, actor.IdempotencyKey, hash); err != nil {
		return ChangeRequest{}, storeErr(err)
	}
	out := bindMatrix(changeData(r), m, r.Kind)
	out["request_sha256"], out["checker"], out["checker_role"] = hash, principalDigest(scope.TenantID, actor.PrincipalID), actor.Role
	out["approvals"] = strconv.Itoa(approvals)
	if err := s.auditOnly(ctx, tx, scope, actor, now, ActionCoApprove, "success", out); err != nil {
		return ChangeRequest{}, err
	}
	return s.viewAndCommit(ctx, tx, scope.TenantID, &m, r)
}
