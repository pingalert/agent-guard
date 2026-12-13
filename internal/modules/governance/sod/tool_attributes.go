package sod

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/lib/pq"
)

// tool_attributes: a maker (admin or operator, holding tool.classify) proposes the output and
// egress attributes of one tool version and a change-approver who is not the version's author approves
// them. The payload is closed:
//
//	{tool_name, tool_version, output_classification, reads_private_data, ingests_untrusted_content,
//	 external_egress, output_schema (a JSON schema object or null), base_revision}
//
// base_revision is the attributes revision the change was filed against (0: the version has none). Filing
// and approving are refused (412 tool_attributes_not_applicable) unless the tool is live, the version
// exists and its current revision is base_revision. Those checks are advisory: execution writes
// tool_version_attributes (governance 0043), whose guard decides, and a refused write is retried and then
// recorded failed. Until a version has approved attributes it reads as tool.WorstCaseAttributes.

// toolAttributesSpec is the closed tool_attributes payload.
var toolAttributesSpec = fieldSpec{"tool_name": "tool", "tool_version": "version",
	"output_classification": "enum:public|internal|confidential|secret", "reads_private_data": "bool",
	"ingests_untrusted_content": "bool", "external_egress": "bool", "output_schema": "output_schema", "base_revision": "count"}

// errToolAttributesApply is a refused tool_attributes write at execution: retried, then recorded failed.
var errToolAttributesApply = errors.New("sod: tool_attributes apply refused")

// outputSchemaValue accepts null or a self-contained draft 2020-12 JSON schema object of at most
// tool.MaxOutputSchemaBytes bytes as json.Marshal encodes it (compact, HTML characters escaped), under the
// registry's own schema rules (tool.ValidateSchema), that Postgres jsonb stores (jsonbStorable).
func outputSchemaValue(raw any) (any, bool) {
	if raw == nil {
		return nil, true
	}
	object, isObject := raw.(map[string]any)
	if !isObject || !jsonbStorable(object) {
		return nil, false
	}
	encoded, err := json.Marshal(object)
	if err != nil || len(encoded) > tool.MaxOutputSchemaBytes || tool.ValidateSchema(encoded) != nil {
		return nil, false
	}
	return object, true
}

// jsonbStorable reports whether Postgres jsonb accepts a decoded JSON value: jsonb refuses a NUL character
// in a string or key (22P05) and a number beyond its range (22003), which the store would answer 503. A
// number must parse as a float64 (strconv.ParseFloat reports no range error), and a non-zero number must not
// underflow to 0 (ParseFloat reports no error on underflow; jsonb refuses 1e-20000 with 22003).
func jsonbStorable(v any) bool {
	switch t := v.(type) {
	case string:
		return !strings.ContainsRune(t, 0)
	case map[string]any:
		for key, value := range t {
			if strings.ContainsRune(key, 0) || !jsonbStorable(value) {
				return false
			}
		}
	case []any:
		for _, value := range t {
			if !jsonbStorable(value) {
				return false
			}
		}
	case json.Number:
		f, err := strconv.ParseFloat(t.String(), 64)
		mantissa, _, _ := strings.Cut(strings.ToLower(t.String()), "e")
		return err == nil && (f != 0 || strings.Trim(mantissa, "+-0.") == "")
	}
	return true
}

// toolAttributesOpen returns the author (classified_by; "" for a legacy version) of the version a
// tool_attributes change names when the tool is live, the version exists and its current attributes
// revision is the payload's base_revision; else ErrToolAttributesNotApplicable. It runs in the caller's
// tenant-bound transaction and names the tenant besides RLS; governance 0043's guard re-checks at execution.
func toolAttributesOpen(ctx context.Context, tx *sql.Tx, tenantID string, payload map[string]any) (string, error) {
	version, _ := wholeNumber(payload["tool_version"])
	base, ok := wholeNumber(payload["base_revision"])
	if !ok {
		return "", ErrToolAttributesNotApplicable
	}
	var author sql.NullString
	var current int
	err := tx.QueryRowContext(ctx, `SELECT v.classified_by::text, coalesce(a.revision, 0) FROM tools t
		JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
		LEFT JOIN tool_version_attributes a ON a.tenant_id = v.tenant_id AND a.tool_id = v.tool_id AND a.ordinal = v.ordinal
		WHERE t.name = $1 AND v.ordinal = $2 AND t.deleted_at IS NULL AND t.tenant_id = $3::uuid`,
		payload["tool_name"], version, tenantID).Scan(&author, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrToolAttributesNotApplicable
	}
	if err != nil {
		return "", ErrUnavailable
	}
	if current != base {
		return "", ErrToolAttributesNotApplicable
	}
	return author.String, nil
}

// applyToolAttributes writes an approved tool_attributes change. The values are copied from the
// change request's stored payload in SQL, never re-encoded in Go. base_revision 0 inserts revision 1; any
// other base advances the row at that revision by one. A missing or deleted tool, or a version without the
// row or at another revision, affects no row (ErrPrecondition); governance 0043's guard re-checks the
// request. Both statements name the request's tenant besides RLS.
func applyToolAttributes(ctx context.Context, tx *sql.Tx, r ChangeRequest, now time.Time) error {
	if r.CheckerPrincipalID == nil {
		return ErrPrecondition
	}
	if base, _ := wholeNumber(r.Payload["base_revision"]); base == 0 {
		return exactlyOne(tx.ExecContext(ctx, `INSERT INTO tool_version_attributes (tenant_id, tool_id, ordinal, output_classification,
			reads_private_data, ingests_untrusted_content, external_egress, output_schema, revision, change_request_id, approved_by, approved_at)
			SELECT v.tenant_id, v.tool_id, v.ordinal, cr.payload->>'output_classification', (cr.payload->>'reads_private_data')::boolean,
				(cr.payload->>'ingests_untrusted_content')::boolean, (cr.payload->>'external_egress')::boolean,
				nullif(cr.payload->'output_schema', 'null'::jsonb), 1, cr.id, cr.checker_principal_id, $2
			FROM sod_change_requests cr
			JOIN tools t ON t.tenant_id = cr.tenant_id AND t.name = cr.payload->>'tool_name' AND t.deleted_at IS NULL
			JOIN tool_versions v ON v.tenant_id = t.tenant_id AND v.tool_id = t.id AND v.ordinal = (cr.payload->>'tool_version')::int
			WHERE cr.id = $1::uuid AND cr.tenant_id = $3::uuid`, r.ID, now, r.TenantID))
	}
	return exactlyOne(tx.ExecContext(ctx, `UPDATE tool_version_attributes a SET output_classification = cr.payload->>'output_classification',
		reads_private_data = (cr.payload->>'reads_private_data')::boolean,
		ingests_untrusted_content = (cr.payload->>'ingests_untrusted_content')::boolean,
		external_egress = (cr.payload->>'external_egress')::boolean, output_schema = nullif(cr.payload->'output_schema', 'null'::jsonb),
		revision = a.revision + 1, change_request_id = cr.id, approved_by = cr.checker_principal_id, approved_at = $2
		FROM sod_change_requests cr, tools t
		WHERE cr.id = $1::uuid AND cr.tenant_id = $3::uuid AND t.tenant_id = cr.tenant_id AND t.name = cr.payload->>'tool_name'
		AND t.deleted_at IS NULL AND a.tenant_id = t.tenant_id AND a.tool_id = t.id AND a.ordinal = (cr.payload->>'tool_version')::int
		AND a.revision = (cr.payload->>'base_revision')::int`, r.ID, now, r.TenantID))
}

// toolAttributesApplyCause names the class of a refused tool_attributes write for the
// sod.tool_attributes_apply_refused log line; the line carries no id or payload.
// not_applicable: no row matched (the tool is gone, or the revision moved on: compare the version's
// revision with base_revision and file again).
func toolAttributesApplyCause(err error) string {
	if errors.Is(err, ErrPrecondition) {
		return "not_applicable"
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		switch pqErr.Code {
		case "23505":
			return "duplicate"
		case "42501":
			return "guard"
		case "40001":
			return "revision"
		case "23514", "23503":
			return "constraint"
		}
	}
	return "unavailable"
}
