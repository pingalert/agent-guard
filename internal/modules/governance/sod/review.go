package sod

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/mcpdef"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

// What a change replaces and who it names, for the person deciding it. A change-approver holds only
// change_request.decide, so the single read (Detail) carries review, a closed object per kind, and the single read
// and the list carry names. Both are read in the caller's tenant-bound transaction and name the tenant besides
// RLS. They say what is stored now, not what was stored when the request was filed or decided. The create, approve
// and reject answers and the list items carry no review.
//
// A pinned MCP definition, an output schema, issuer subjects and names are untrusted text. One single read carries at
// most one definition: governance 0047 stores at most 262144 bytes of it and the registry pins at most
// mcpdef.MaxDefinitionBytes; an output schema is at most 16384 bytes stored (governance 0043) and a registration
// at most MaxTrustedIssuerSubjects subjects.

// ClassificationReview is the review of a tool_classification change: the named version's declared class and state,
// the class it is compared with and the MCP definition the version pins (nil when it pins none).
type ClassificationReview struct {
	Version  VersionClass      `json:"version"`
	Previous *PreviousClass    `json:"previous"`
	MCP      *PinnedDefinition `json:"mcp"`
}

// VersionClass is a version's declared class and its classification as the tool registry reports it.
type VersionClass struct {
	BaseRisk       string `json:"base_risk"`
	Reversibility  string `json:"reversibility"`
	Classification string `json:"classification"`
}

// PreviousClass is the class of the version before the named one as the gateway applies it: a version still
// pending classification counts as high and irreversible, the floor the registry holds the next version against.
type PreviousClass struct {
	ToolVersion   int    `json:"tool_version"`
	BaseRisk      string `json:"base_risk"`
	Reversibility string `json:"reversibility"`
}

// PinnedDefinition is the upstream MCP tool definition a version pins: untrusted text of the server.
type PinnedDefinition struct {
	Server        string          `json:"server"`
	Name          string          `json:"name"`
	Digest        string          `json:"digest"`
	Definition    json.RawMessage `json:"definition"`
	Injection     InjectionResult `json:"injection"`
	QuarantinedAt *time.Time      `json:"quarantined_at"`
}

// InjectionResult is a pinned definition's prompt-injection score as the tool registry reports it: the kept score,
// flagged when the detector or the model classifier flagged it; a pin made before scores were kept is scored now.
type InjectionResult struct {
	Score   int      `json:"score"`
	Signals []string `json:"signals"`
	Flagged bool     `json:"flagged"`
}

// AttributesReview is the review of a tool_attributes change: the version's approved attributes, nil while unset.
type AttributesReview struct {
	Current *CurrentAttributes `json:"current"`
}

// CurrentAttributes are a version's approved output attributes and their revision.
type CurrentAttributes struct {
	OutputClassification    string          `json:"output_classification"`
	ReadsPrivateData        bool            `json:"reads_private_data"`
	IngestsUntrustedContent bool            `json:"ingests_untrusted_content"`
	ExternalEgress          bool            `json:"external_egress"`
	OutputSchema            json.RawMessage `json:"output_schema"`
	Revision                int             `json:"revision"`
}

// IssuerReview is the review of a trusted_issuer change: the tenant's registration of that name, nil when none.
type IssuerReview struct {
	Current *CurrentIssuer `json:"current"`
}

// CurrentIssuer is a tenant's registration of a trusted issuer and its revision.
type CurrentIssuer struct {
	Name               string            `json:"name"`
	Issuer             string            `json:"issuer"`
	Audience           string            `json:"audience"`
	JWKSURI            string            `json:"jwks_uri"`
	AgentClaim         string            `json:"agent_claim"`
	MaxLifetimeSeconds int               `json:"max_lifetime_seconds"`
	Subjects           map[string]string `json:"subjects"`
	Revision           int               `json:"revision"`
}

// viewUnreadable logs which table a review or names read failed on (never an id) and refuses; a read that failed
// because the caller's context ended is not a store outage and is not logged.
func (s *Service) viewUnreadable(ctx context.Context, table string) error {
	if ctx.Err() == nil {
		s.logger.WarnContext(ctx, "sod.change_review_unreadable", "table", table)
	}
	return ErrUnavailable
}

// review reads what r would replace: nil for a kind without one, and for a tool or version that is gone.
func (s *Service) review(ctx context.Context, tx *sql.Tx, tenantID string, r ChangeRequest) (any, error) {
	switch r.Kind {
	case KindToolClassification:
		out, err := classificationReview(ctx, tx, tenantID, r.Payload)
		return reviewed(s, ctx, "tool_versions", out, err)
	case KindToolAttributes:
		out, err := attributesReview(ctx, tx, tenantID, r.Payload)
		return reviewed(s, ctx, "tool_version_attributes", out, err)
	case KindTrustedIssuer:
		out, err := issuerReview(ctx, tx, tenantID, r.Payload)
		return reviewed(s, ctx, "trusted_issuers", out, err)
	}
	return nil, nil
}

// reviewed turns one review read into its JSON value: no row is null, any other error refuses.
func reviewed[T any](s *Service, ctx context.Context, table string, out *T, err error) (any, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, s.viewUnreadable(ctx, table)
	}
	return out, nil
}

func classificationReview(ctx context.Context, tx *sql.Tx, tenantID string, payload map[string]any) (*ClassificationReview, error) {
	name, _ := payload["tool_name"].(string)
	version, _ := wholeNumber(payload["tool_version"])
	var (
		out                                  ClassificationReview
		stored                               string
		approved                             bool
		previous, score                      sql.NullInt64
		previousRisk, previousReversibility  sql.NullString
		server, upstream, digest, definition sql.NullString
		signals                              []string
		flagged                              sql.NullBool
		quarantined                          sql.NullTime
	)
	err := tx.QueryRowContext(ctx, `SELECT v.base_risk::text, v.reversibility::text, v.classification, c.ordinal IS NOT NULL,
		p.ordinal, p.base_risk, p.reversibility,
		m.server_name, m.upstream_name, m.definition_sha256, m.definition::text,
		s.injection_score, s.injection_signals, s.injection_flagged OR coalesce(s.model_score, 0) >= $4, q.quarantined_at
		FROM tools t JOIN tool_versions v ON v.tenant_id = t.tenant_id AND v.tool_id = t.id
		LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
		LEFT JOIN LATERAL (SELECT pv.ordinal,
				CASE WHEN pv.classification = 'held' AND pc.ordinal IS NULL THEN 'high' ELSE pv.base_risk::text END AS base_risk,
				CASE WHEN pv.classification = 'held' AND pc.ordinal IS NULL THEN 'irreversible' ELSE pv.reversibility::text END AS reversibility
			FROM tool_versions pv
			LEFT JOIN tool_version_classifications pc ON pc.tenant_id = pv.tenant_id AND pc.tool_id = pv.tool_id AND pc.ordinal = pv.ordinal
			WHERE pv.tenant_id = v.tenant_id AND pv.tool_id = v.tool_id AND pv.ordinal < v.ordinal ORDER BY pv.ordinal DESC LIMIT 1) p ON true
		LEFT JOIN tool_version_mcp_definitions m ON m.tenant_id = v.tenant_id AND m.tool_id = v.tool_id AND m.ordinal = v.ordinal
		LEFT JOIN tool_version_mcp_scores s ON s.tenant_id = v.tenant_id AND s.tool_id = v.tool_id AND s.ordinal = v.ordinal
		LEFT JOIN mcp_tool_quarantines q ON q.tenant_id = v.tenant_id AND q.tool_id = v.tool_id AND q.ordinal = v.ordinal
		WHERE t.tenant_id = $1::uuid AND t.name = $2 AND v.ordinal = $3 AND t.deleted_at IS NULL`,
		tenantID, name, version, mcpdef.InjectionThreshold).Scan(&out.Version.BaseRisk, &out.Version.Reversibility, &stored, &approved,
		&previous, &previousRisk, &previousReversibility, &server, &upstream, &digest, &definition,
		&score, pq.Array(&signals), &flagged, &quarantined)
	if err != nil {
		return nil, err
	}
	out.Version.Classification = classificationState(stored, approved)
	if previous.Valid {
		out.Previous = &PreviousClass{ToolVersion: int(previous.Int64), BaseRisk: previousRisk.String, Reversibility: previousReversibility.String}
	}
	if !server.Valid {
		return &out, nil
	}
	out.MCP = &PinnedDefinition{Server: server.String, Name: upstream.String, Digest: digest.String, Definition: json.RawMessage(definition.String),
		Injection: InjectionResult{Score: int(score.Int64), Signals: append([]string{}, signals...), Flagged: flagged.Bool}}
	if !score.Valid {
		found := mcpdef.ScoreStored(out.MCP.Definition)
		out.MCP.Injection = InjectionResult{Score: found.Score, Signals: append([]string{}, found.Signals...), Flagged: found.Flagged}
	}
	if quarantined.Valid {
		at := quarantined.Time.UTC()
		out.MCP.QuarantinedAt = &at
	}
	return &out, nil
}

// classificationState is a stored classification as the tool registry reports it.
func classificationState(stored string, approved bool) string {
	switch {
	case stored == tool.ClassHeld && approved:
		return tool.StateApproved
	case stored == tool.ClassHeld:
		return tool.StatePending
	case stored == tool.ClassDeclared:
		return tool.StateDeclared
	}
	return tool.StateLegacy
}

func attributesReview(ctx context.Context, tx *sql.Tx, tenantID string, payload map[string]any) (*AttributesReview, error) {
	name, _ := payload["tool_name"].(string)
	version, _ := wholeNumber(payload["tool_version"])
	var (
		class, schema          sql.NullString
		reads, ingests, egress sql.NullBool
		revision               sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx, `SELECT a.output_classification, a.reads_private_data, a.ingests_untrusted_content, a.external_egress,
		a.output_schema::text, a.revision
		FROM tools t JOIN tool_versions v ON v.tenant_id = t.tenant_id AND v.tool_id = t.id
		LEFT JOIN tool_version_attributes a ON a.tenant_id = v.tenant_id AND a.tool_id = v.tool_id AND a.ordinal = v.ordinal
		WHERE t.tenant_id = $1::uuid AND t.name = $2 AND v.ordinal = $3 AND t.deleted_at IS NULL`,
		tenantID, name, version).Scan(&class, &reads, &ingests, &egress, &schema, &revision); err != nil {
		return nil, err
	}
	if !revision.Valid {
		return &AttributesReview{}, nil
	}
	current := CurrentAttributes{OutputClassification: class.String, ReadsPrivateData: reads.Bool, IngestsUntrustedContent: ingests.Bool,
		ExternalEgress: egress.Bool, Revision: int(revision.Int64)}
	if schema.Valid {
		current.OutputSchema = json.RawMessage(schema.String)
	}
	return &AttributesReview{Current: &current}, nil
}

func issuerReview(ctx context.Context, tx *sql.Tx, tenantID string, payload map[string]any) (*IssuerReview, error) {
	name, _ := payload["name"].(string)
	var (
		c        CurrentIssuer
		subjects string
	)
	err := tx.QueryRowContext(ctx, `SELECT name, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects::text, revision
		FROM trusted_issuers WHERE tenant_id = $1::uuid AND name = $2`, tenantID, name).Scan(&c.Name, &c.Issuer, &c.Audience,
		&c.JWKSURI, &c.AgentClaim, &c.MaxLifetimeSeconds, &subjects, &c.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return &IssuerReview{}, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(subjects), &c.Subjects)
	}
	if err != nil {
		return nil, err
	}
	return &IssuerReview{Current: &c}, nil
}

// namedIDs are the people and the agents of rs a reader sees by id: the maker, the checker and the recorded
// approvers; and the agent a break-glass grant or an agent-scoped kill recovery targets, the agents a trusted
// issuer's subjects map to in the payload and, on a single read, in the registration it replaces. Only well-formed
// ids are returned, each once.
func namedIDs(rs []ChangeRequest, review any) (people, agents []string) {
	add := func(ids *[]string, raw any) {
		if id, _ := raw.(string); types.Valid(types.PrincipalID(id)) {
			*ids = append(*ids, id)
		}
	}
	for _, r := range rs {
		add(&people, r.MakerPrincipalID)
		if r.CheckerPrincipalID != nil {
			add(&people, *r.CheckerPrincipalID)
		}
		for _, id := range r.ApproverPrincipalIDs {
			add(&people, id)
		}
		switch r.Kind {
		case KindBreakGlass:
			if r.Payload["target_type"] == "agent" {
				add(&agents, r.Payload["target_id"])
			}
		case KindKillRecovery:
			if r.Payload["scope"] == "agent" {
				add(&agents, r.Payload["scope_id"])
			}
		case KindTrustedIssuer:
			subjects, _ := r.Payload["subjects"].(map[string]any)
			for _, id := range subjects {
				add(&agents, id)
			}
		}
	}
	if issuer, ok := review.(*IssuerReview); ok && issuer.Current != nil {
		for _, id := range issuer.Current.Subjects {
			add(&agents, id)
		}
	}
	for _, ids := range []*[]string{&people, &agents} {
		slices.Sort(*ids)
		*ids = slices.Compact(*ids)
	}
	return people, agents
}

// names maps the ids namedIDs finds to display names, with at most one read of principals and one of agents for any
// number of requests, both of the caller's tenant only. An id with no row or no name there is absent, so nothing is
// said about another tenant's principal. A deactivated person and a deleted agent keep their name. A person is named
// under their directory id and under the id their sign-in acts as (directory.Names); a login is never a name.
func (s *Service) names(ctx context.Context, tx *sql.Tx, tenantID string, rs []ChangeRequest, review any) (map[string]string, error) {
	people, agents := namedIDs(rs, review)
	out, err := directory.Names(ctx, tx, tenantID, people)
	if err != nil {
		return nil, s.viewUnreadable(ctx, "principals,login_principals")
	}
	if len(agents) == 0 {
		return out, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id::text, name FROM agents WHERE tenant_id = $1::uuid AND id = ANY($2::uuid[])`, tenantID, pq.Array(agents))
	if err != nil {
		return nil, s.viewUnreadable(ctx, "agents")
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err = rows.Scan(&id, &name); err != nil {
			return nil, s.viewUnreadable(ctx, "agents")
		}
		if strings.TrimSpace(name) != "" {
			out[id] = name
		}
	}
	if rows.Err() != nil {
		return nil, s.viewUnreadable(ctx, "agents")
	}
	return out, nil
}
