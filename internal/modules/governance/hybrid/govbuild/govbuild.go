// Package govbuild builds one tenant's governance snapshot (the format is package govsnapshot):
// it reads the governance state the data-plane tool-gw reads from its database today (R1 to R8) and returns it as the
// seven kinds of a govsnapshot.Snapshot. It does not sign, publish or serve the snapshot: the publisher sets
// the sequence and signs.
//
// Each kind's query mirrors the gateway read it replaces, column for column and with the same worst cases, so a plane
// that decides on the snapshot decides as the gateway decides on the database. The differences are deliberate and
// named in spec: leaves out delegations that expired by built_at, and hold rows of live tool
// versions only. Every query runs in the caller's read-only, repeatable-read transaction, bound to the tenant under a
// login that RLS applies to (checked before the first read), and names the tenant as well.
package govbuild

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/govsnapshot"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

// Refusals. A database error is ErrUnavailable; a kind over its bound is a *SizeError (errors.Is govsnapshot.ErrSize);
// a repeated key or a row the format cannot carry is govsnapshot.ErrMalformed, from ContentDigest.
var (
	ErrBinding     = errors.New("govbuild: needs a context and a read-only, repeatable-read transaction bound to the tenant under an RLS login, and a build time")
	ErrUnavailable = errors.New("govbuild: governance state unavailable")
)

// SizeError is a kind with more rows than its bound: the tenant gets no snapshot. Kind is the kind's member name.
type SizeError struct {
	Kind string
	Max  int
}

func (e *SizeError) Error() string {
	return fmt.Sprintf("govbuild: %s holds more than %d rows", e.Kind, e.Max)
}

func (e *SizeError) Unwrap() error { return govsnapshot.ErrSize }

// bounds are the library's row bounds: by tool versions, by delegations, S3 and by agents.
var bounds = struct{ toolVersions, delegations, agents int }{govsnapshot.MaxToolVersions, govsnapshot.MaxDelegations, govsnapshot.MaxAgents}

// maxOverlayText is R5's bound on overlay::text (toolgw's maxPolicyOverlayText).
const maxOverlayText = 2 * policyversion.MaxCanonicalBytes

// bindingQuery reads what the transaction is bound to: the tenant, read-only, the isolation level, and whether the
// login bypasses RLS (a superuser or BYPASSRLS role; an unknown role counts as bypassing).
const bindingQuery = `SELECT coalesce(current_setting('app.tenant_id', true), ''), current_setting('transaction_read_only'),
	current_setting('transaction_isolation'), coalesce((SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user), true)`

// R1's capabilityQuery (internal/exec/toolgw/capability.go) for every version of every live tool, with R4's
// description (internal/exec/toolgw/mcp_tools.go).
const toolVersionsQuery = `SELECT t.name, v.ordinal, coalesce(v.description, t.description), v.json_schema,
	CASE WHEN v.classification = 'held' AND c.ordinal IS NULL THEN 'high' ELSE v.base_risk::text END,
	CASE WHEN v.classification = 'held' AND c.ordinal IS NULL THEN 'irreversible' ELSE v.reversibility::text END,
	v.environments, v.classification = 'held' AND c.ordinal IS NULL,
	a.ordinal IS NOT NULL, coalesce(a.output_classification, 'secret'), coalesce(a.reads_private_data, true),
	coalesce(a.ingests_untrusted_content, true), coalesce(a.external_egress, true), a.output_schema,
	coalesce(m.server_name, ''), coalesce(m.upstream_name, ''), coalesce(m.definition_sha256, ''), q.ordinal IS NOT NULL
	FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
	LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
	LEFT JOIN tool_version_attributes a ON a.tenant_id = v.tenant_id AND a.tool_id = v.tool_id AND a.ordinal = v.ordinal
	LEFT JOIN tool_version_mcp_definitions m ON m.tenant_id = v.tenant_id AND m.tool_id = v.tool_id AND m.ordinal = v.ordinal
	LEFT JOIN mcp_tool_quarantines q ON q.tenant_id = v.tenant_id AND q.tool_id = v.tool_id AND q.ordinal = v.ordinal
	WHERE t.tenant_id = $1::uuid AND t.deleted_at IS NULL LIMIT $2`

// R3's delegationQuery (internal/exec/toolgw/delegation_register.go) for every delegation of the tenant whose
// expires_at is after built_at ($2).
const delegationsQuery = `SELECT id::text, grantor_principal_id::text, grantee_principal_id::text, coalesce(parent_id::text, ''),
	capabilities, environments, not_before, expires_at, chain_depth, sponsor_principal_id::text, state, created_at
	FROM delegations WHERE tenant_id = $1::uuid AND expires_at > $2 LIMIT $3`

// S3, R3's sponsorQuery and R8's agentInfoQuery (internal/exec/toolgw/observe/gate.go) for every live agent.
const agentsQuery = `SELECT id::text, sponsor_principal_id::text, attachment_mode::text, control_mode::text, observation_traces::text
	FROM agents WHERE tenant_id = $1::uuid AND deleted_at IS NULL LIMIT $2`

// R6's trust read (internal/modules/governance/riskcontext/store.go pgLookup) for every live agent.
const trustQuery = `SELECT s.agent_id::text, s.trust_score FROM agent_trust_scores s
	JOIN agents a ON a.id = s.agent_id AND a.tenant_id = s.tenant_id
	WHERE s.tenant_id = $1::uuid AND a.deleted_at IS NULL LIMIT $2`

// R6's blast-radius read for every live tool version.
const blastQuery = `SELECT b.tool_name, b.tool_version, b.blast_radius FROM tool_blast_radius b
	JOIN tools t ON t.tenant_id = b.tenant_id AND t.name = b.tool_name
	JOIN tool_versions v ON v.tenant_id = t.tenant_id AND v.tool_id = t.id AND v.ordinal = b.tool_version
	WHERE b.tenant_id = $1::uuid AND t.deleted_at IS NULL LIMIT $2`

// R7's read (internal/modules/governance/sod/service.go ConsequenceSource) for every live tool version.
const consequenceQuery = `SELECT h.tool_name, h.tool_version, h.high_consequence FROM tool_high_consequence h
	JOIN tools t ON t.tenant_id = h.tenant_id AND t.name = h.tool_name
	JOIN tool_versions v ON v.tenant_id = t.tenant_id AND v.tool_id = t.id AND v.ordinal = h.tool_version
	WHERE h.tenant_id = $1::uuid AND t.deleted_at IS NULL LIMIT $2`

// R5's policyVersionQuery (internal/exec/toolgw/policy_version.go), the same columns cut the same way.
const policyVersionQuery = `SELECT tenant_id::text, version, left(template_id, 65), left(template_digest, 72),
	CASE WHEN octet_length(overlay::text) <= $2 THEN overlay::text END,
	left(overlay_digest, 72), left(content_digest, 72), left(signing_key_id, 65), left(signature, 129), published_at
	FROM policy_versions WHERE tenant_id = $1::uuid ORDER BY version DESC LIMIT 1`

// Build reads tenantID's governance state in tx and returns its snapshot and content digest. The snapshot has the
// schema, the tenant, built_at (builtAt in UTC whole seconds, the time expiry is judged at) and the seven kinds,
// as read: the signer sorts each kind and canonicalizes the JSON schemas. Its sequence is 0, which the signer refuses,
// so the publisher must set it; digest, key id and signature are empty. ctx must carry tenantID, and tx must be a
// read-only, repeatable-read transaction bound to it with tenancy.BindTx under a login that RLS applies to. Build
// reads only and leaves tx open for the caller to end.
func Build(ctx context.Context, tx *sql.Tx, tenantID string, builtAt time.Time) (govsnapshot.Snapshot, string, error) {
	builtAt, err := begin(ctx, tx, tenantID, builtAt)
	if err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	if err = checkBinding(ctx, tx, tenantID); err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	var k govsnapshot.Kinds
	if k.ToolVersions, err = read(ctx, tx, "tool_versions", bounds.toolVersions, toolVersionsQuery, scanToolVersion, tenantID); err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	if k.Delegations, err = read(ctx, tx, "delegations", bounds.delegations, delegationsQuery, scanDelegation, tenantID, builtAt); err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	if k.Agents, err = read(ctx, tx, "agents", bounds.agents, agentsQuery, scanAgent, tenantID); err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	if k.TrustScores, err = read(ctx, tx, "trust_scores", bounds.agents, trustQuery, scanTrust, tenantID); err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	if k.BlastRadius, err = read(ctx, tx, "blast_radius", bounds.toolVersions, blastQuery, scanBlast, tenantID); err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	if k.HighConsequence, err = read(ctx, tx, "high_consequence", bounds.toolVersions, consequenceQuery, scanConsequence, tenantID); err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	if k.PolicyVersion, err = readPolicyVersion(ctx, tx, tenantID); err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	return assemble(tenantID, builtAt, k)
}

// begin checks what Build can check without the database and returns built_at in UTC whole seconds.
func begin(ctx context.Context, tx *sql.Tx, tenantID string, builtAt time.Time) (time.Time, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != tenantID || tx == nil || builtAt.IsZero() {
		return time.Time{}, ErrBinding
	}
	return builtAt.UTC().Truncate(time.Second), nil
}

// txState is what bindingQuery reads.
type txState struct {
	tenant, readOnly, isolation string
	bypass                      bool
}

// bound: the transaction is bound to tenantID, read-only, at least repeatable read (one view of every kind), and its
// login does not bypass RLS, so RLS is the boundary of every read and the queries' tenant predicate a second one.
func (s txState) bound(tenantID string) bool {
	return s.tenant == tenantID && s.readOnly == "on" && !s.bypass &&
		(s.isolation == "repeatable read" || s.isolation == "serializable")
}

func checkBinding(ctx context.Context, tx *sql.Tx, tenantID string) error {
	var s txState
	if err := tx.QueryRowContext(ctx, bindingQuery).Scan(&s.tenant, &s.readOnly, &s.isolation, &s.bypass); err != nil {
		return ErrUnavailable
	}
	if !s.bound(tenantID) {
		return ErrBinding
	}
	return nil
}

// within refuses n rows of kind over bound.
func within(kind string, n, bound int) error {
	if n > bound {
		return &SizeError{Kind: kind, Max: bound}
	}
	return nil
}

// read runs query with args and a LIMIT of one row over bound (its last parameter), so a kind over its bound is
// refused without reading it whole.
func read[T any](ctx context.Context, tx *sql.Tx, kind string, bound int, query string, scan func(*sql.Rows) (T, error), args ...any) ([]T, error) {
	rows, err := tx.QueryContext(ctx, query, append(args, bound+1)...)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = rows.Close() }()
	out := []T{}
	for rows.Next() {
		row, scanErr := scan(rows)
		if scanErr != nil {
			return nil, ErrUnavailable
		}
		out = append(out, row)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if err = within(kind, len(out), bound); err != nil {
		return nil, err
	}
	return out, nil
}

func scanToolVersion(rows *sql.Rows) (govsnapshot.ToolVersion, error) {
	var v govsnapshot.ToolVersion
	var schema, outputSchema []byte
	err := rows.Scan(&v.Name, &v.Ordinal, &v.Description, &schema, &v.BaseRisk, &v.Reversibility, pq.Array(&v.Environments), &v.Pending,
		&v.Output.Approved, &v.Output.Classification, &v.Output.ReadsPrivateData, &v.Output.IngestsUntrustedContent, &v.Output.ExternalEgress,
		&outputSchema, &v.Upstream.Server, &v.Upstream.Name, &v.Upstream.DefinitionSHA256, &v.Quarantined)
	v.JSONSchema, v.OutputSchema = schema, outputSchema
	return v, err
}

func scanDelegation(rows *sql.Rows) (govsnapshot.Delegation, error) {
	var d govsnapshot.Delegation
	var notBefore, expiresAt, createdAt time.Time
	err := rows.Scan(&d.ID, &d.Grantor, &d.Grantee, &d.Parent, pq.Array(&d.Capabilities), pq.Array(&d.Environments),
		&notBefore, &expiresAt, &d.ChainDepth, &d.Sponsor, &d.State, &createdAt)
	d.NotBefore, d.ExpiresAt = govsnapshot.FormatRowTime(notBefore), govsnapshot.FormatRowTime(expiresAt)
	d.CreatedAt = govsnapshot.FormatRowTime(createdAt)
	return d, err
}

func scanAgent(rows *sql.Rows) (govsnapshot.Agent, error) {
	var a govsnapshot.Agent
	err := rows.Scan(&a.ID, &a.Sponsor, &a.AttachmentMode, &a.ControlMode, &a.ObservationTraces)
	return a, err
}

func scanTrust(rows *sql.Rows) (govsnapshot.TrustScore, error) {
	var s govsnapshot.TrustScore
	err := rows.Scan(&s.AgentID, &s.TrustScore)
	return s, err
}

func scanBlast(rows *sql.Rows) (govsnapshot.BlastRadius, error) {
	var b govsnapshot.BlastRadius
	err := rows.Scan(&b.ToolName, &b.ToolVersion, &b.BlastRadius)
	return b, err
}

func scanConsequence(rows *sql.Rows) (govsnapshot.HighConsequence, error) {
	var h govsnapshot.HighConsequence
	err := rows.Scan(&h.ToolName, &h.ToolVersion, &h.HighConsequence)
	return h, err
}

// readPolicyVersion is: the tenant's current version as R5 reads it, or nil when it has none.
func readPolicyVersion(ctx context.Context, tx *sql.Tx, tenantID string) (*govsnapshot.PolicyVersion, error) {
	var p govsnapshot.PolicyVersion
	var version int64
	var overlay sql.NullString
	var publishedAt time.Time
	err := tx.QueryRowContext(ctx, policyVersionQuery, tenantID, maxOverlayText).Scan(&p.TenantID, &version, &p.TemplateID,
		&p.TemplateDigest, &overlay, &p.OverlayDigest, &p.ContentDigest, &p.SigningKeyID, &p.Signature, &publishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	// An overlay over R5's bound reads as "" where R5 reads nil: either fails the version's verification.
	p.Version, p.Overlay, p.PublishedAt = versionOf(version), overlay.String, govsnapshot.FormatRowTime(publishedAt)
	return &p, nil
}

// versionOf is R5's rule: a number outside the contract's range reads as 0, which is never a version.
func versionOf(v int64) int {
	if v >= 1 && v <= policyversion.MaxVersion {
		return int(v)
	}
	return 0
}

// assemble is the snapshot of k and its content digest.
func assemble(tenantID string, builtAt time.Time, k govsnapshot.Kinds) (govsnapshot.Snapshot, string, error) {
	snap := govsnapshot.Snapshot{Schema: govsnapshot.SnapshotSchema, TenantID: tenantID, BuiltAt: builtAt, Kinds: k}
	// ContentDigest ignores sequence and built_at but validates them, so it is asked of a copy with
	// sequence 1. It also refuses a repeated key in any kind (ErrMalformed) and a kind over its bound (ErrSize).
	probe := snap
	probe.Sequence = 1
	digest, err := govsnapshot.ContentDigest(probe)
	if err != nil {
		return govsnapshot.Snapshot{}, "", err
	}
	return snap, digest, nil
}
