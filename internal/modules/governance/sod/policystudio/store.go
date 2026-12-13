package policystudio

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policytemplates"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/lib/pq"
)

// Every query runs in a tenant-bound transaction (tenancy.BindTx); forced RLS on
// app.tenant_id is the isolation boundary, so no query takes a tenant predicate from the
// caller. A row of another tenant is invisible: it reads exactly like a missing row.

// keepError commits the transaction and then returns err (a refusal that is recorded).
type keepError struct{ err error }

func (k *keepError) Error() string { return k.err.Error() }

// inTx runs fn in one tenant-bound transaction. fn's nil error commits; a keepError commits
// and returns its wrapped error; any other error rolls back.
func inTx(ctx context.Context, db *sql.DB, write bool, fn func(*sql.Tx) error) error {
	if db == nil {
		return ErrUnavailable
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrUnavailable
	}
	err = fn(tx)
	var keep *keepError
	if err != nil && !errors.As(err, &keep) {
		return storeErr(err)
	}
	if cerr := tx.Commit(); cerr != nil {
		return ErrUnavailable
	}
	if keep != nil {
		return keep.err
	}
	return nil
}

func lock(ctx context.Context, tx *sql.Tx, name string) error {
	_, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", name)
	return err
}

// versionLock is the lock the policy_versions insert trigger takes (governance 0019).
func versionLock(tenantID string) string { return tenantID + ":policy-version" }

// storeErr keeps domain sentinels and hides every database detail behind ErrUnavailable.
func storeErr(err error) error {
	for _, known := range []error{ErrNotFound, ErrConflict, ErrPrecondition, ErrInvalid, ErrForbidden, ErrUnauthenticated, ErrUnavailable} {
		if errors.Is(err, known) {
			return err
		}
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return ErrConflict
	}
	return ErrUnavailable
}

// committedEvent is the outbox record of an idempotency key.
type committedEvent struct {
	Type, Subject, Hash string
}

func eventForKey(ctx context.Context, tx *sql.Tx, key string) (committedEvent, bool, error) {
	var ev committedEvent
	var hash sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT event_type, aggregate_id, payload->'data'->>'request_sha256' FROM outbox_events WHERE idempotency_key = $1`, key).
		Scan(&ev.Type, &ev.Subject, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return committedEvent{}, false, nil
	}
	if err != nil {
		return committedEvent{}, false, err
	}
	ev.Hash = hash.String
	return ev, true, nil
}

// ---- drafts --------------------------------------------------------------------------------

type draftRow struct {
	ID, TemplateID, TemplateDigest string
	Overlay                        []byte
	OverlayDigest, ContentDigest   string
	Cases                          []byte
	CasesDigest                    string
	Run                            []byte
	RunContent, RunCases           sql.NullString
	RunPassed                      sql.NullBool
	RunAt                          sql.NullTime
	BaseVersion, SourceVersion     int
	State                          string
	ChangeRequestID                sql.NullString
	PublishedVersion               sql.NullInt64
	PublishFailure                 sql.NullString
	Revision                       int
	CreatedBy, UpdatedBy           string
	CreatedAt, UpdatedAt           time.Time
	// Document is the record of a draft from a document (document.go), or nil. It is written
	// only with the insert and never changed (governance 0021).
	Document []byte
}

const draftColumnsBase = `id::text, template_id, template_digest, overlay::text, overlay_digest, content_digest, test_cases::text, cases_digest,
	test_run::text, test_run_content_digest, test_run_cases_digest, test_run_passed, test_run_at, base_version, source_version, state,
	change_request_id::text, published_version, publish_failure, revision, created_by::text, updated_by::text, created_at, updated_at`

// draftColumns reads a whole draft; draftListColumns leaves the long texts of a document record
// (the prompt, the answer and the drafted Rego) out of a list, which reads them per draft.
const (
	draftColumns     = draftColumnsBase + `, document::text`
	draftListColumns = draftColumnsBase + `, (document - 'prompt' - 'answer' - 'rego')::text`
)

type scanner interface{ Scan(...any) error }

func scanDraft(sc scanner) (draftRow, error) {
	var d draftRow
	var run, document sql.NullString
	var overlay, cases string
	err := sc.Scan(&d.ID, &d.TemplateID, &d.TemplateDigest, &overlay, &d.OverlayDigest, &d.ContentDigest, &cases, &d.CasesDigest,
		&run, &d.RunContent, &d.RunCases, &d.RunPassed, &d.RunAt, &d.BaseVersion, &d.SourceVersion, &d.State,
		&d.ChangeRequestID, &d.PublishedVersion, &d.PublishFailure, &d.Revision, &d.CreatedBy, &d.UpdatedBy, &d.CreatedAt, &d.UpdatedAt, &document)
	if errors.Is(err, sql.ErrNoRows) {
		return draftRow{}, ErrNotFound
	}
	if err != nil {
		return draftRow{}, err
	}
	d.Overlay, d.Cases = []byte(overlay), []byte(cases)
	if run.Valid {
		d.Run = []byte(run.String)
	}
	if document.Valid {
		d.Document = []byte(document.String)
	}
	d.CreatedAt, d.UpdatedAt = d.CreatedAt.UTC(), d.UpdatedAt.UTC()
	return d, nil
}

func draftByID(ctx context.Context, tx *sql.Tx, id string, forUpdate bool) (draftRow, error) {
	if !validUUID(id) {
		return draftRow{}, ErrNotFound
	}
	query := `SELECT ` + draftColumns + ` FROM policy_drafts WHERE id = $1::uuid`
	if forUpdate {
		query += ` FOR UPDATE`
	}
	return scanDraft(tx.QueryRowContext(ctx, query, id))
}

func listDrafts(ctx context.Context, tx *sql.Tx, state string) ([]draftRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+draftListColumns+` FROM policy_drafts WHERE ($1 = '' OR state = $1) ORDER BY updated_at DESC, id LIMIT $2`,
		state, ListLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []draftRow
	for rows.Next() {
		d, err := scanDraft(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func openDrafts(ctx context.Context, tx *sql.Tx) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM policy_drafts WHERE state <> 'published'`).Scan(&n)
	return n, err
}

func insertDraft(ctx context.Context, tx *sql.Tx, tenantID string, d draftRow) error {
	var run, runContent, runCases, runPassed, runAt, document any
	if d.Run != nil {
		run, runContent, runCases, runPassed, runAt = string(d.Run), d.RunContent.String, d.RunCases.String, d.RunPassed.Bool, d.RunAt.Time
	}
	if d.Document != nil {
		document = string(d.Document)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO policy_drafts (id, tenant_id, template_id, template_digest, overlay, overlay_digest, content_digest,
		test_cases, cases_digest, test_run, test_run_content_digest, test_run_cases_digest, test_run_passed, test_run_at, base_version,
		source_version, state, revision, created_by, updated_by, created_at, updated_at, document)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8::jsonb, $9, $10::jsonb, $11, $12, $13, $14, $15, $16, 'draft', 1, $17, $17, $18, $18, $19::jsonb)`,
		d.ID, tenantID, d.TemplateID, d.TemplateDigest, string(d.Overlay), d.OverlayDigest, d.ContentDigest, string(d.Cases), d.CasesDigest,
		run, runContent, runCases, runPassed, runAt, d.BaseVersion, d.SourceVersion, d.CreatedBy, d.CreatedAt, document)
	return err
}

// one requires exactly one affected row: a row that changed under the caller is a conflict.
func one(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return reasonErr(ErrConflict, ReasonRevisionConflict)
	}
	return nil
}

func updateContent(ctx context.Context, tx *sql.Tx, d draftRow, by string, at time.Time) error {
	return one(tx.ExecContext(ctx, `UPDATE policy_drafts SET template_digest = $1, overlay = $2::jsonb, overlay_digest = $3, content_digest = $4,
		test_cases = $5::jsonb, cases_digest = $6, source_version = $7, revision = revision + 1, updated_by = $8, updated_at = $9
		WHERE id = $10::uuid AND state = 'draft' AND revision = $11`,
		d.TemplateDigest, string(d.Overlay), d.OverlayDigest, d.ContentDigest, string(d.Cases), d.CasesDigest, d.SourceVersion, by, at, d.ID, d.Revision))
}

func updateTestRun(ctx context.Context, tx *sql.Tx, d draftRow, run []byte, passed bool, by string, at time.Time) error {
	return one(tx.ExecContext(ctx, `UPDATE policy_drafts SET template_digest = $1, content_digest = $2, test_run = $3::jsonb,
		test_run_content_digest = $2, test_run_cases_digest = $4, test_run_passed = $5, test_run_at = $6, revision = revision + 1,
		updated_by = $7, updated_at = $6 WHERE id = $8::uuid AND state = 'draft' AND revision = $9`,
		d.TemplateDigest, d.ContentDigest, string(run), d.CasesDigest, passed, at, by, d.ID, d.Revision))
}

func markProposed(ctx context.Context, tx *sql.Tx, id, changeID, by string, revision int, at time.Time) error {
	return one(tx.ExecContext(ctx, `UPDATE policy_drafts SET state = 'proposed', change_request_id = $1::uuid, publish_failure = NULL,
		revision = revision + 1, updated_by = $2, updated_at = $3 WHERE id = $4::uuid AND state = 'draft' AND revision = $5`,
		changeID, by, at, id, revision))
}

// reopenDraft returns a proposed draft to editing; reason says why it was not published.
// updated_by is left as it was when by is empty (the publisher is not a person).
func reopenDraft(ctx context.Context, tx *sql.Tx, id, reason, by string, at time.Time) error {
	return one(tx.ExecContext(ctx, `UPDATE policy_drafts SET state = 'draft', change_request_id = NULL, publish_failure = $1,
		revision = revision + 1, updated_by = coalesce(nullif($2, '')::uuid, updated_by), updated_at = greatest($3, updated_at)
		WHERE id = $4::uuid AND state = 'proposed'`, reason, by, at, id))
}

func markPublished(ctx context.Context, tx *sql.Tx, id string, version int, at time.Time) error {
	return one(tx.ExecContext(ctx, `UPDATE policy_drafts SET state = 'published', published_version = $1, publish_failure = NULL,
		revision = revision + 1, updated_at = greatest($2, updated_at) WHERE id = $3::uuid AND state = 'proposed'`, version, at, id))
}

func deleteDraft(ctx context.Context, tx *sql.Tx, id string, revision int) error {
	return one(tx.ExecContext(ctx, `DELETE FROM policy_drafts WHERE id = $1::uuid AND state = 'draft' AND revision = $2`, id, revision))
}

// ---- versions ------------------------------------------------------------------------------

type versionRow struct {
	Version                      int
	TemplateID, TemplateDigest   string
	Overlay                      []byte
	OverlayDigest, ContentDigest string
	SigningKeyID, Signature      string
	ChangeRequestID, DraftID     string
	SourceVersion                sql.NullInt64
	PublishedAt                  time.Time
	PublishedBy, ApprovedBy      string
	TenantID                     string
}

const versionColumns = `tenant_id::text, version, template_id, template_digest, overlay::text, overlay_digest, content_digest, signing_key_id,
	signature, change_request_id::text, draft_id::text, source_version, published_at, published_by::text, approved_by::text`

func scanVersion(sc scanner) (versionRow, error) {
	var v versionRow
	var overlay string
	err := sc.Scan(&v.TenantID, &v.Version, &v.TemplateID, &v.TemplateDigest, &overlay, &v.OverlayDigest, &v.ContentDigest, &v.SigningKeyID,
		&v.Signature, &v.ChangeRequestID, &v.DraftID, &v.SourceVersion, &v.PublishedAt, &v.PublishedBy, &v.ApprovedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return versionRow{}, ErrNotFound
	}
	if err != nil {
		return versionRow{}, err
	}
	v.Overlay, v.PublishedAt = []byte(overlay), v.PublishedAt.UTC()
	return v, nil
}

func versionByNumber(ctx context.Context, tx *sql.Tx, n int) (versionRow, error) {
	if n < 1 || n > policyversion.MaxVersion {
		return versionRow{}, ErrNotFound
	}
	return scanVersion(tx.QueryRowContext(ctx, `SELECT `+versionColumns+` FROM policy_versions WHERE version = $1`, n))
}

// latestVersion is the tenant's current version; ok false when it has none.
func latestVersion(ctx context.Context, tx *sql.Tx) (versionRow, bool, error) {
	v, err := scanVersion(tx.QueryRowContext(ctx, `SELECT `+versionColumns+` FROM policy_versions ORDER BY version DESC LIMIT 1`))
	if errors.Is(err, ErrNotFound) {
		return versionRow{}, false, nil
	}
	return v, err == nil, err
}

func listVersions(ctx context.Context, tx *sql.Tx) ([]versionRow, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+versionColumns+` FROM policy_versions ORDER BY version DESC LIMIT $1`, ListLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []versionRow
	for rows.Next() {
		v, err := scanVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func insertVersion(ctx context.Context, tx *sql.Tx, v versionRow) error {
	var source any
	if v.SourceVersion.Valid {
		source = v.SourceVersion.Int64
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO policy_versions (tenant_id, version, template_id, template_digest, overlay, overlay_digest,
		content_digest, signing_key_id, signature, change_request_id, draft_id, source_version, published_at, published_by, approved_by)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		v.TenantID, v.Version, v.TemplateID, v.TemplateDigest, string(v.Overlay), v.OverlayDigest, v.ContentDigest, v.SigningKeyID, v.Signature,
		v.ChangeRequestID, v.DraftID, source, v.PublishedAt, v.PublishedBy, v.ApprovedBy)
	return err
}

// ---- views ---------------------------------------------------------------------------------

// content is a draft's or a version's overlay re-derived from its stored row.
type content struct {
	Template      policytemplates.Template
	Overlay       []byte // canonical
	OverlayDigest string
	ContentDigest string
}

// derive validates a stored overlay against the catalogue's current template and recomputes
// its digests. It never trusts a stored digest column.
func derive(templateID string, overlay []byte) (content, error) {
	tpl, err := policytemplates.Get(templateID)
	if err != nil {
		return content{}, err
	}
	canonical, _, err := tpl.Validate(overlay)
	if err != nil {
		return content{}, err
	}
	overlayDigest := policyversion.SourceDigest(canonical)
	contentDigest, err := policyversion.ContentDigest(tpl.ID, tpl.Digest, overlayDigest)
	if err != nil {
		return content{}, err
	}
	return content{Template: tpl, Overlay: canonical, OverlayDigest: overlayDigest, ContentDigest: contentDigest}, nil
}

func (d draftRow) view() (Draft, error) {
	overlay, err := policyversion.CanonicalJSON(d.Overlay)
	if err != nil {
		return Draft{}, ErrUnavailable
	}
	out := Draft{ID: d.ID, TemplateID: d.TemplateID, TemplateDigest: d.TemplateDigest, Overlay: overlay, OverlayDigest: d.OverlayDigest,
		ContentDigest: d.ContentDigest, TestCases: []Case{}, CasesDigest: d.CasesDigest, BaseVersion: d.BaseVersion, SourceVersion: d.SourceVersion,
		State: d.State, Revision: d.Revision, CreatedBy: d.CreatedBy, UpdatedBy: d.UpdatedBy, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}
	if err = json.Unmarshal(d.Cases, &out.TestCases); err != nil {
		return Draft{}, ErrUnavailable
	}
	if d.Run != nil {
		var run TestRun
		if err = json.Unmarshal(d.Run, &run); err != nil {
			return Draft{}, ErrUnavailable
		}
		run.Passed, run.RanAt = d.RunPassed.Bool, d.RunAt.Time.UTC()
		run.ContentDigest, run.CasesDigest = d.RunContent.String, d.RunCases.String
		run.Current = run.ContentDigest == d.ContentDigest && run.CasesDigest == d.CasesDigest
		if run.Source == "" {
			// A run stored before evaluated the cases.
			run.Source = SourceCases
		}
		out.TestRun = &run
		out.CanPropose = d.State == StateDraft && run.Current && run.Passed
	}
	if d.ChangeRequestID.Valid {
		out.ChangeRequestID = &d.ChangeRequestID.String
	}
	if d.PublishedVersion.Valid {
		n := int(d.PublishedVersion.Int64)
		out.PublishedVersion = &n
	}
	if d.PublishFailure.Valid {
		out.PublishFailure = &d.PublishFailure.String
	}
	if d.Document != nil {
		var doc Document
		if err = json.Unmarshal(d.Document, &doc); err != nil {
			return Draft{}, ErrUnavailable
		}
		out.Document = &doc
	}
	return out, nil
}

// signed are the fields of a version row that its signature covers.
func (v versionRow) signed() policyversion.Signed {
	return policyversion.Signed{TenantID: v.TenantID, Version: v.Version, TemplateID: v.TemplateID, TemplateDigest: v.TemplateDigest,
		OverlayDigest: v.OverlayDigest, PublishedAt: v.PublishedAt}
}

func (v versionRow) view(withOverlay bool, current int) (Version, error) {
	out := Version{Version: v.Version, TemplateID: v.TemplateID, TemplateDigest: v.TemplateDigest, OverlayDigest: v.OverlayDigest,
		ContentDigest: v.ContentDigest, SigningKeyID: v.SigningKeyID, Signature: v.Signature, ChangeRequestID: v.ChangeRequestID, DraftID: v.DraftID,
		PublishedAt: formatTime(v.PublishedAt), PublishedBy: v.PublishedBy, ApprovedBy: v.ApprovedBy, Current: v.Version == current}
	if v.SourceVersion.Valid {
		n := int(v.SourceVersion.Int64)
		out.SourceVersion = &n
	}
	if withOverlay {
		// a stored overlay with no canonical form was altered after it was signed (the
		// publisher only ever stores canonical overlays). The read still answers: the version
		// without its overlay, marked unreadable; its signature status reads invalid.
		overlay, err := policyversion.CanonicalJSON(v.Overlay)
		if err != nil {
			out.OverlayUnreadable = true
		} else {
			out.Overlay = overlay
		}
	}
	return out, nil
}

// signatureStatus is the control plane's own check of a version row: the overlay still has
// the signed digest, the content digest is the function of its three inputs, and the
// signature verifies with a trusted key.
func signatureStatus(verifier *policyversion.Verifier, v versionRow) string {
	if verifier == nil {
		return SignatureNotConfigured
	}
	overlayDigest, err := policyversion.OverlayDigest(v.Overlay)
	if err != nil || overlayDigest != v.OverlayDigest {
		return SignatureInvalid
	}
	if contentDigest, err := policyversion.ContentDigest(v.TemplateID, v.TemplateDigest, v.OverlayDigest); err != nil || contentDigest != v.ContentDigest {
		return SignatureInvalid
	}
	switch err := verifier.Verify(v.signed(), v.SigningKeyID, v.Signature); {
	case err == nil:
		return SignatureVerified
	case errors.Is(err, policyversion.ErrUnknownKey):
		return SignatureUnknownKey
	default:
		return SignatureInvalid
	}
}

// usable is the one definition of "this version row may be used as a base or copied from": the
// control plane's own check of it reads verified. A row whose overlay or digests do not fit,
// whose signature does not verify, that names a key this process does not hold, or that cannot
// be checked because no public key is configured, is not usable: the studio copies nothing from
// it and never calls a change "no change" against it.
func usable(verifier *policyversion.Verifier, v versionRow) bool {
	return signatureStatus(verifier, v) == SignatureVerified
}
