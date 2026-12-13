package tool

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/mcpdef"
	"github.com/lib/pq"
)

// Every query runs in a tenant-bound transaction; RLS on app.tenant_id is the isolation
// boundary, so no query takes a tenant predicate from the caller.

type scanner interface{ Scan(...any) error }

func noRows(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

const toolSelect = `SELECT id, tenant_id, name, description, mcp_server_ref, version, created_at, updated_at, deleted_at FROM tools`

func scanTool(row scanner) (Tool, error) {
	var tool Tool
	var ref sql.NullString
	var deleted sql.NullTime
	if err := row.Scan(&tool.id, &tool.TenantID, &tool.Name, &tool.Description, &ref, &tool.Version, &tool.CreatedAt, &tool.UpdatedAt, &deleted); err != nil {
		return Tool{}, noRows(err)
	}
	if ref.Valid {
		tool.MCPServerRef = &ref.String
	}
	tool.CreatedAt, tool.UpdatedAt = tool.CreatedAt.UTC(), tool.UpdatedAt.UTC()
	if deleted.Valid {
		at := deleted.Time.UTC()
		tool.deletedAt = &at
	}
	return tool, nil
}

func insertTool(ctx context.Context, tx *sql.Tx, tool Tool, key string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO tools (id, tenant_id, name, description, mcp_server_ref, version, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		tool.id, tool.TenantID, tool.Name, tool.Description, tool.MCPServerRef, tool.Version, tool.CreatedAt, tool.UpdatedAt, key)
	return err
}

func toolByKey(ctx context.Context, tx *sql.Tx, key string) (Tool, error) {
	return scanTool(tx.QueryRowContext(ctx, toolSelect+` WHERE idempotency_key = $1`, key))
}

func toolByName(ctx context.Context, tx *sql.Tx, name string) (Tool, error) {
	return scanTool(tx.QueryRowContext(ctx, toolSelect+` WHERE name = $1`, name))
}

func listTools(ctx context.Context, tx *sql.Tx) ([]Tool, error) {
	rows, err := tx.QueryContext(ctx, toolSelect+` WHERE deleted_at IS NULL ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Tool{}
	for rows.Next() {
		tool, err := scanTool(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, tool)
	}
	return items, rows.Err()
}

func updateTool(ctx context.Context, tx *sql.Tx, tool Tool, expected int) error {
	result, err := tx.ExecContext(ctx, `UPDATE tools SET mcp_server_ref = $1, version = version + 1, updated_at = $2
		WHERE id = $3 AND version = $4 AND deleted_at IS NULL`, tool.MCPServerRef, tool.UpdatedAt, tool.id, expected)
	return exactlyOne(result, err)
}

func softDeleteTool(ctx context.Context, tx *sql.Tx, id string, expected int, at time.Time) error {
	result, err := tx.ExecContext(ctx, `UPDATE tools SET deleted_at = $1, updated_at = $1, version = version + 1
		WHERE id = $2 AND version = $3 AND deleted_at IS NULL`, at, id, expected)
	return exactlyOne(result, err)
}

func exactlyOne(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

// versionSelect joins the tool so a version is always reported under its capability name, its approval when one
// is recorded, its output attributes when approved, and a pinned definition's kept scores.
const versionSelect = `SELECT v.id, v.tenant_id, t.name, v.ordinal, v.description, v.json_schema, v.base_risk::text, v.reversibility::text,
	v.environments, v.classification, v.classified_by::text, c.approved_by::text, c.change_request_id::text, v.created_at,
	a.output_classification, a.reads_private_data, a.ingests_untrusted_content, a.external_egress, a.output_schema, a.revision,
	a.change_request_id::text, a.approved_by::text, a.approved_at,
	m.server_name, m.upstream_name, m.definition, m.definition_sha256, q.observed_sha256, q.quarantined_at,
	s.injection_score, s.injection_signals, s.injection_flagged, s.model_status, s.model_classifier, s.model_score, s.scored_at
	FROM tool_versions v JOIN tools t ON t.id = v.tool_id AND t.tenant_id = v.tenant_id
	LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
	LEFT JOIN tool_version_attributes a ON a.tenant_id = v.tenant_id AND a.tool_id = v.tool_id AND a.ordinal = v.ordinal
	LEFT JOIN tool_version_mcp_definitions m ON m.tenant_id = v.tenant_id AND m.tool_id = v.tool_id AND m.ordinal = v.ordinal
	LEFT JOIN mcp_tool_quarantines q ON q.tenant_id = v.tenant_id AND q.tool_id = v.tool_id AND q.ordinal = v.ordinal
	LEFT JOIN tool_version_mcp_scores s ON s.tenant_id = v.tenant_id AND s.tool_id = v.tool_id AND s.ordinal = v.ordinal`

func scanVersion(row scanner) (ToolVersion, error) {
	var version ToolVersion
	var schema, outputSchema, definition []byte
	var description, classifiedBy, approvedBy, changeRequest, outputClass, attrsChange, attrsBy sql.NullString
	var server, upstream, pinned, observed sql.NullString
	var reads, ingests, egress sql.NullBool
	var revision sql.NullInt64
	var attrsAt, quarantinedAt sql.NullTime
	var stored string
	var scores storedScores
	if err := row.Scan(&version.id, &version.TenantID, &version.Name, &version.Ordinal, &description, &schema, &version.BaseRisk, &version.Reversibility,
		pq.Array(&version.Environments), &stored, &classifiedBy, &approvedBy, &changeRequest, &version.CreatedAt,
		&outputClass, &reads, &ingests, &egress, &outputSchema, &revision, &attrsChange, &attrsBy, &attrsAt,
		&server, &upstream, &definition, &pinned, &observed, &quarantinedAt,
		&scores.score, pq.Array(&scores.signals), &scores.flagged, &scores.status, &scores.classifier, &scores.model, &scores.at); err != nil {
		return ToolVersion{}, noRows(err)
	}
	if server.Valid {
		version.MCPDefinition = &MCPDefinition{Server: server.String, Name: upstream.String, Definition: definition, Digest: pinned.String}
		if quarantinedAt.Valid {
			version.MCPDefinition.Quarantine = &MCPQuarantine{ObservedDigest: nullable(observed), QuarantinedAt: quarantinedAt.Time.UTC()}
		}
		version.MCPDefinition.Injection = mcpInjection(definition, scores)
	}
	version.JSONSchema = schema
	version.CreatedAt = version.CreatedAt.UTC()
	version.Description = nullable(description)
	version.ClassifiedBy = nullable(classifiedBy)
	version.ApprovedBy = nullable(approvedBy)
	version.ClassificationChangeRequestID = nullable(changeRequest)
	version.Classification = classificationState(stored, approvedBy.Valid)
	version.OutputAttributes = outputAttributes(outputClass, reads, ingests, egress, outputSchema, revision, attrsChange, attrsBy, attrsAt)
	return version, nil
}

// outputAttributes is a version's effective output attributes: its approved row, or WorstCaseAttributes when it
// has none or any of the row's values is missing (fail closed).
func outputAttributes(class sql.NullString, reads, ingests, egress sql.NullBool, schema []byte, revision sql.NullInt64,
	change, by sql.NullString, at sql.NullTime) OutputAttributes {
	if !revision.Valid || !class.Valid || !reads.Valid || !ingests.Valid || !egress.Valid || !change.Valid || !by.Valid || !at.Valid {
		return WorstCaseAttributes()
	}
	approvedAt := at.Time.UTC()
	attrs := OutputAttributes{State: AttributesApproved, OutputClassification: class.String, ReadsPrivateData: reads.Bool,
		IngestsUntrustedContent: ingests.Bool, ExternalEgress: egress.Bool, Revision: int(revision.Int64),
		ChangeRequestID: &change.String, ApprovedBy: &by.String, ApprovedAt: &approvedAt}
	if len(schema) > 0 {
		attrs.OutputSchema = json.RawMessage(schema)
	}
	return attrs
}

func nullable(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	return &value.String
}

// insertVersion writes the version with its stored classification (declared or held) and the
// principal that declared its class.
func insertVersion(ctx context.Context, tx *sql.Tx, toolID string, version ToolVersion, stored, classifiedBy, key string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO tool_versions (id, tenant_id, tool_id, ordinal, description, json_schema, base_risk, reversibility, environments,
		classification, classified_by, created_at, idempotency_key)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::agp_tool_base_risk,$8::agp_tool_reversibility,$9,$10,$11::uuid,$12,$13)`,
		version.id, version.TenantID, toolID, version.Ordinal, version.Description, string(version.JSONSchema), version.BaseRisk, version.Reversibility,
		pq.Array(version.Environments), stored, classifiedBy, version.CreatedAt, key)
	return err
}

// insertMCPDefinition pins def to version on server (governance 0047): the canonical definition and its
// digest, in the version's own transaction. The governance 0047 guard refuses a server other than the tool's and a
// schema or description other than the version's.
func insertMCPDefinition(ctx context.Context, tx *sql.Tx, toolID string, version ToolVersion, server string, def mcpdef.Definition) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO tool_version_mcp_definitions (tenant_id, tool_id, ordinal, server_name, upstream_name, definition,
		definition_sha256, created_at) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)`,
		version.TenantID, toolID, version.Ordinal, server, def.Name, string(def.Canonical), def.Digest, version.CreatedAt)
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && (pqErr.Code == "23514" || pqErr.Code.Class() == "22") {
		return ErrInvalid // a definition governance 0047 cannot store (its jsonb text size, a number's range) is the maker's 400
	}
	return err
}

// insertMCPScores keeps a pinned definition's scores (governance 0049) in the version's own transaction: the
// detector's, and the model classifier's when one was composed (model nil: no model columns).
func insertMCPScores(ctx context.Context, tx *sql.Tx, toolID string, version ToolVersion, found mcpdef.Injection, model *MCPModelScore) error {
	var status, classifier *string
	var score *int
	if model != nil {
		status, classifier, score = &model.Status, model.Classifier, model.Score
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO tool_version_mcp_scores (tenant_id, tool_id, ordinal, injection_score, injection_signals,
		injection_flagged, model_status, model_classifier, model_score, scored_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		version.TenantID, toolID, version.Ordinal, found.Score, pq.Array(found.Signals), found.Flagged, status, classifier, score, version.CreatedAt)
	return err
}

// storedScores is a version's tool_version_mcp_scores row (governance 0049); every column is NULL when it has none.
type storedScores struct {
	score              sql.NullInt64
	signals            []string
	flagged            sql.NullBool
	status, classifier sql.NullString
	model              sql.NullInt64
	at                 sql.NullTime
}

// mcpInjection is a pinned version's injection score as the API reports it: its kept scores, flagged when
// the detector flagged the definition or the model scored it mcpdef.InjectionThreshold or more; for a pin made before
// governance 0049 (no row) the stored definition scored now by the detector, with no time and no model.
func mcpInjection(definition []byte, row storedScores) MCPInjection {
	if !row.score.Valid || !row.flagged.Valid || !row.at.Valid {
		found := mcpdef.ScoreStored(definition)
		return MCPInjection{Score: found.Score, Signals: found.Signals, Flagged: found.Flagged}
	}
	at := row.at.Time.UTC()
	out := MCPInjection{Score: int(row.score.Int64), Signals: row.signals, Flagged: row.flagged.Bool, ScoredAt: &at}
	if out.Signals == nil {
		out.Signals = []string{}
	}
	if row.status.Valid {
		out.Model = &MCPModelScore{Status: row.status.String, Classifier: nullable(row.classifier)}
		if row.model.Valid {
			score := int(row.model.Int64)
			out.Model.Score = &score
			out.Flagged = out.Flagged || score >= mcpdef.InjectionThreshold
		}
	}
	return out
}

// classificationState is the reported classification of a stored one.
func classificationState(stored string, approved bool) string {
	switch {
	case stored == ClassHeld && approved:
		return StateApproved
	case stored == ClassHeld:
		return StatePending
	case stored == ClassDeclared:
		return StateDeclared
	}
	return StateLegacy
}

// previousClass reads the latest version of the tool (nil before the first) and whether it is held
// without an approval.
func previousClass(ctx context.Context, tx *sql.Tx, toolID string) (*Previous, error) {
	var previous Previous
	err := tx.QueryRowContext(ctx, `SELECT v.base_risk::text, v.reversibility::text, (v.classification = 'held' AND c.ordinal IS NULL)
		FROM tool_versions v LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
		WHERE v.tool_id = $1 ORDER BY v.ordinal DESC LIMIT 1`, toolID).Scan(&previous.BaseRisk, &previous.Reversibility, &previous.Pending)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &previous, nil
}

// openClassification returns the oldest pending, unexpired tool_classification change request naming
// the tool, or "".
func openClassification(ctx context.Context, tx *sql.Tx, name string, now time.Time) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT id::text FROM sod_change_requests WHERE kind = 'tool_classification' AND state = 'pending'
		AND expires_at > $2 AND payload->>'tool_name' = $1 ORDER BY created_at, id LIMIT 1`, name, now).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func nextOrdinal(ctx context.Context, tx *sql.Tx, toolID string) (int, error) {
	var ordinal int
	err := tx.QueryRowContext(ctx, `SELECT coalesce(max(ordinal), 0) + 1 FROM tool_versions WHERE tool_id = $1`, toolID).Scan(&ordinal)
	return ordinal, err
}

func versionByKey(ctx context.Context, tx *sql.Tx, key string) (ToolVersion, error) {
	return scanVersion(tx.QueryRowContext(ctx, versionSelect+` WHERE v.idempotency_key = $1`, key))
}

func versionByOrdinal(ctx context.Context, tx *sql.Tx, toolID string, ordinal int) (ToolVersion, error) {
	return scanVersion(tx.QueryRowContext(ctx, versionSelect+` WHERE v.tool_id = $1 AND v.ordinal = $2`, toolID, ordinal))
}

func listVersions(ctx context.Context, tx *sql.Tx, toolID string) ([]ToolVersion, error) {
	rows, err := tx.QueryContext(ctx, versionSelect+` WHERE v.tool_id = $1 ORDER BY v.ordinal`, toolID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ToolVersion{}
	for rows.Next() {
		version, err := scanVersion(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, version)
	}
	return items, rows.Err()
}

const mcpSelect = `SELECT id, tenant_id, name, endpoint_ref, declared_tools, created_at FROM mcp_servers`

func scanMCP(row scanner) (MCPServer, error) {
	var server MCPServer
	if err := row.Scan(&server.id, &server.TenantID, &server.Name, &server.EndpointRef, pq.Array(&server.DeclaredTools), &server.CreatedAt); err != nil {
		return MCPServer{}, noRows(err)
	}
	if server.DeclaredTools == nil {
		server.DeclaredTools = []string{}
	}
	server.CreatedAt = server.CreatedAt.UTC()
	return server, nil
}

func insertMCP(ctx context.Context, tx *sql.Tx, server MCPServer, key string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO mcp_servers (id, tenant_id, name, endpoint_ref, declared_tools, created_at, idempotency_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, server.id, server.TenantID, server.Name, server.EndpointRef, pq.Array(server.DeclaredTools), server.CreatedAt, key)
	return err
}

func mcpByKey(ctx context.Context, tx *sql.Tx, key string) (MCPServer, error) {
	return scanMCP(tx.QueryRowContext(ctx, mcpSelect+` WHERE idempotency_key = $1`, key))
}

func mcpByName(ctx context.Context, tx *sql.Tx, name string) (MCPServer, error) {
	return scanMCP(tx.QueryRowContext(ctx, mcpSelect+` WHERE name = $1`, name))
}

func listMCP(ctx context.Context, tx *sql.Tx) ([]MCPServer, error) {
	rows, err := tx.QueryContext(ctx, mcpSelect+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []MCPServer{}
	for rows.Next() {
		server, err := scanMCP(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, server)
	}
	return items, rows.Err()
}
