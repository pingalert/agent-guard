package sod

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// The role_mapping change kind: a two-person change to the tenant's IdP group -> role mapping
// (internal/shared/rbac/rolemap, shared 0031). The payload is the proposed document and the revision it replaces:
//
//	{"document": {"groups": {"<group>": "<role>", ...}, "precedence": ["<role>", ...]}, "base_revision": n}
//
// It is made by an admin (entitlement.manage) and checked by a change-approver. Filing and approving it apply the
// lockout guard with the install's bootstrap admin group (rolemap.Document.Validate), need a group mapped to
// change-approver and need base_revision to be the tenant's latest revision (0: none); the approval then writes the document as revision base_revision + 1 in
// the approve transaction itself, through RoleMappings.AppendTx (the control API's rolemap.Cache), and records the
// change executed in that same transaction. A write a concurrent writer beat (rolemap.ErrConflict) is rolled back
// to a savepoint and the change is recorded failed. The workflow's execute step never writes a role mapping: the
// worker has no bootstrap admin group. Governance 0054's guard refuses any change_request revision that is not
// exactly the document of an approved, still waiting role_mapping change request, by its checker.

// RoleMappingSubject is the subject of every role_mapping change request (one mapping per tenant).
const RoleMappingSubject = "role_mapping"

// roleMappingSpec is the closed role_mapping payload.
var roleMappingSpec = fieldSpec{"document": "role_mapping", "base_revision": "count"}

// RoleMappings is the tenant role-mapping store the role_mapping kind writes through (*rolemap.Cache in the control
// API: AppendTx applies the lockout guard with the cache's own bootstrap group; Invalidate clears the tenant's
// entry on this replica after the commit).
type RoleMappings interface {
	AppendTx(ctx context.Context, tx *sql.Tx, tenantID string, doc rolemap.Document, source string, changeID, actor *string,
		expectRevision int64, now time.Time) (rolemap.Revision, error)
	Invalidate(tenantID string)
}

// WithRoleMappings supplies the role-mapping store and the install's bootstrap admin group
// (CONTROL_API_BOOTSTRAP_ADMIN_GROUP, "" when unset). Without it filing or approving a role_mapping change is 503.
func WithRoleMappings(rm RoleMappings, bootstrapGroup string) Option {
	return func(s *Service) { s.roleMappings, s.bootstrapGroup = rm, bootstrapGroup }
}

// RoleMappingsConfigured reports the install's bootstrap admin group and whether the role_mapping kind has a store
// (WithRoleMappings). A composition that serves the decision routes checks it is wired.
func (s *Service) RoleMappingsConfigured() (bootstrapGroup string, ok bool) {
	return s.bootstrapGroup, s.roleMappings != nil
}

// roleMappingDocumentValue is the "role_mapping" payload field: an object with "groups" (an object of group ->
// role) and an optional "precedence" (a list of roles), structurally valid (rolemap ErrInvalid: an unknown role, a
// bad or repeated precedence entry, more than 200 groups, a bad group name). It is returned in its canonical form,
// precedence always present, so that it equals the stored role_mappings.document.
func roleMappingDocumentValue(raw any) (map[string]any, bool) {
	doc, ok := roleMappingDocument(raw)
	if !ok {
		return nil, false
	}
	if errors.Is(doc.Validate(""), rolemap.ErrInvalid) {
		return nil, false
	}
	groups := make(map[string]any, len(doc.Groups))
	for group, role := range doc.Groups {
		groups[group] = role
	}
	precedence := make([]any, 0, len(doc.Precedence))
	for _, role := range doc.Precedence {
		precedence = append(precedence, role)
	}
	return map[string]any{"groups": groups, "precedence": precedence}, true
}

// roleMappingDocument reads a document object (a request body's or a stored payload's).
func roleMappingDocument(raw any) (rolemap.Document, bool) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return rolemap.Document{}, false
	}
	for key := range obj {
		if key != "groups" && key != "precedence" {
			return rolemap.Document{}, false
		}
	}
	rawGroups, ok := obj["groups"].(map[string]any)
	if !ok {
		return rolemap.Document{}, false
	}
	doc := rolemap.Document{Groups: make(map[string]string, len(rawGroups)), Precedence: []string{}}
	for group, rawRole := range rawGroups {
		role, isString := rawRole.(string)
		if !isString {
			return rolemap.Document{}, false
		}
		doc.Groups[group] = role
	}
	if rawPrecedence, present := obj["precedence"]; present {
		list, isList := rawPrecedence.([]any)
		if !isList {
			return rolemap.Document{}, false
		}
		for _, item := range list {
			role, isString := item.(string)
			if !isString {
				return rolemap.Document{}, false
			}
			doc.Precedence = append(doc.Precedence, role)
		}
	}
	return doc, true
}

// roleMappingPayload reads a validated or stored role_mapping payload.
func roleMappingPayload(payload map[string]any) (rolemap.Document, int64, bool) {
	doc, ok := roleMappingDocument(payload["document"])
	base, okBase := wholeNumber(payload["base_revision"])
	if !ok || !okBase || base < 0 {
		return rolemap.Document{}, 0, false
	}
	return doc, int64(base), true
}

// roleMappingLockout is the lockout guard of a filed or approved document with the install's bootstrap group:
// mapping the bootstrap group is 412 role_mapping_bootstrap_group; with no bootstrap group, a document that maps
// no group to admin is 412 role_mapping_no_admin.
func roleMappingLockout(doc rolemap.Document, bootstrapGroup string) error {
	switch err := doc.Validate(bootstrapGroup); {
	case err == nil:
		return nil
	case errors.Is(err, rolemap.ErrBootstrapGroupMapped):
		return ErrRoleMappingBootstrapGroup
	case errors.Is(err, rolemap.ErrNoAdmin):
		return ErrRoleMappingNoAdmin
	default:
		return ErrInvalid
	}
}

// roleMappingHasChecker reports whether the document maps a group to change-approver, the only checker of
// role_mapping (the floor matrix; a tenant matrix cannot add checkers).
func roleMappingHasChecker(doc rolemap.Document) bool {
	for _, role := range doc.Groups {
		if role == "change-approver" {
			return true
		}
	}
	return false
}

// roleMappingOpen refuses a role_mapping change that could not apply now: the lockout guard first, then a document
// that maps no group to change-approver (412 role_mapping_no_checkerno later change could be approved,
// whether or not a bootstrap group is set), then a base_revision that is not the tenant's latest revision (412
// role_mapping_not_applicable).
func roleMappingOpen(payload map[string]any, latest int64, bootstrapGroup string) error {
	doc, base, ok := roleMappingPayload(payload)
	if !ok {
		return ErrInvalid
	}
	if err := roleMappingLockout(doc, bootstrapGroup); err != nil {
		return err
	}
	if !roleMappingHasChecker(doc) {
		return ErrRoleMappingNoChecker
	}
	if base != latest {
		return ErrRoleMappingNotApplicable
	}
	return nil
}

// roleMappingUnavailable logs why a role_mapping file or approval answers 503 (a cause class, never an id or the
// document) and returns ErrUnavailable.
func (s *Service) roleMappingUnavailable(ctx context.Context, cause string) error {
	s.logger.WarnContext(ctx, "sod.role_mapping_unavailable", "cause", cause)
	return ErrUnavailable
}

// latestRoleMapping reads the tenant's latest role-mapping revision (0: none) in the caller's tenant-bound
// transaction.
func (s *Service) latestRoleMapping(ctx context.Context, tx *sql.Tx, tenantID string) (int64, error) {
	var latest int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(revision), 0) FROM role_mappings WHERE tenant_id = $1::uuid`,
		tenantID).Scan(&latest); err != nil {
		return 0, s.roleMappingUnavailable(ctx, "read")
	}
	return latest, nil
}

// roleMappingBase is the base_revision a role_mapping change was filed against (false for another kind or a
// payload that does not read back).
func roleMappingBase(r ChangeRequest) (int64, bool) {
	if r.Kind != KindRoleMapping {
		return 0, false
	}
	_, base, ok := roleMappingPayload(r.Payload)
	return base, ok
}

// baseDocuments are the tenant's stored mappings at revisions (jsonb, so always JSON), by revision, in one read in
// the caller's tenant-bound transaction; a revision the tenant does not have is not in the answer. A read error is
// logged and refuses (ErrUnavailable), unless the caller's context ended first.
func (s *Service) baseDocuments(ctx context.Context, tx *sql.Tx, tenantID string, revisions []int64) (map[int64]json.RawMessage, error) {
	out := map[int64]json.RawMessage{}
	if len(revisions) == 0 {
		return out, nil
	}
	err := func() error {
		rows, err := tx.QueryContext(ctx, `SELECT revision, document::text FROM role_mappings
			WHERE tenant_id = $1::uuid AND revision = ANY($2::bigint[])`, tenantID, pq.Array(revisions))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				revision int64
				raw      string
			)
			if err = rows.Scan(&revision, &raw); err != nil {
				return err
			}
			out[revision] = json.RawMessage(raw)
		}
		return rows.Err()
	}()
	if err != nil && ctx.Err() != nil {
		return nil, ErrUnavailable // the caller went away: not a store outage, not logged
	}
	if err != nil {
		return nil, s.roleMappingUnavailable(ctx, "read")
	}
	return out, nil
}

// checkRoleMapping is roleMappingOpen against the tenant's latest revision, in the caller's transaction. A stored
// payload that does not read back (only a hand-written row: filing validates it) is 503 cause payload, not a client
// error.
func (s *Service) checkRoleMapping(ctx context.Context, tx *sql.Tx, tenantID string, payload map[string]any) error {
	if s.roleMappings == nil {
		return s.roleMappingUnavailable(ctx, "unconfigured")
	}
	if _, _, ok := roleMappingPayload(payload); !ok {
		return s.roleMappingUnavailable(ctx, "payload")
	}
	latest, err := s.latestRoleMapping(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	return roleMappingOpen(payload, latest, s.bootstrapGroup)
}

// applyRoleMapping writes an approved role_mapping change as the tenant's next revision in the approve
// transaction, by the approving checker, and records the change executed; a write a concurrent writer beat
// (rolemap.ErrConflict) is rolled back to its savepoint and the change is recorded failed. Any other error
// refuses the whole approval (503): the change stays pending. The execute row and event carry the workflow's
// service actor and a fresh key, as every other kind's execute step does (one outbox event per key).
func (s *Service) applyRoleMapping(ctx context.Context, tx *sql.Tx, scope tenancy.Scope, actor Actor, now time.Time, r ChangeRequest) (ChangeRequest, error) {
	doc, base, ok := roleMappingPayload(r.Payload)
	if !ok {
		return ChangeRequest{}, s.roleMappingUnavailable(ctx, "payload")
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT role_mapping_apply`); err != nil {
		return ChangeRequest{}, ErrUnavailable
	}
	outcome := ExecExecuted
	changeID, checker := r.ID, actor.PrincipalID
	rev, err := s.roleMappings.AppendTx(ctx, tx, scope.TenantID, doc, rolemap.SourceChangeRequest, &changeID, &checker, base, now)
	switch {
	case err == nil:
	case errors.Is(err, rolemap.ErrConflict):
		s.logger.WarnContext(ctx, "sod.role_mapping_apply_refused", "cause", "version", "revision", base+1)
		if _, err = tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT role_mapping_apply`); err != nil {
			return ChangeRequest{}, ErrUnavailable
		}
		outcome = ExecFailed
	default:
		return ChangeRequest{}, s.roleMappingUnavailable(ctx, "apply")
	}
	// Release on both paths, so the execute audit row below is written by the top-level transaction.
	if _, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT role_mapping_apply`); err != nil {
		return ChangeRequest{}, ErrUnavailable
	}
	if err = exactlyOne(tx.ExecContext(ctx, `UPDATE sod_change_requests SET execution_state = $1, executed_at = $2
		WHERE id = $3::uuid AND tenant_id = $4::uuid AND state = 'approved' AND execution_state = 'waiting'`, outcome, now, r.ID,
		scope.TenantID)); err != nil {
		return ChangeRequest{}, storeErr(err)
	}
	r.ExecutionState, r.ExecutedAt = outcome, &now
	r.CheckerPrincipalID = &checker // the answer names the approving checker
	executed, auditOutcome := changeData(r), "failed"
	if outcome == ExecExecuted {
		executed["role_mapping_revision"], executed["role_mapping_digest"], auditOutcome = strconv.FormatInt(rev.Revision, 10), rev.Digest, "success"
	}
	_, _, system, err := systemScope(ctx, scope.TenantID, "execute")
	if err != nil {
		return ChangeRequest{}, err
	}
	if err = s.emitOutcome(ctx, tx, scope, system, now, "agp.change.execute", auditOutcome, r.ID, r.ID, EventExecuted, executed); err != nil {
		return ChangeRequest{}, err
	}
	return r, nil
}
