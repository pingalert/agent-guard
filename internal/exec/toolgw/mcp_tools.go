package toolgw

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// MCPTool is one tool as the MCP endpoint lists it: the dotted capability name, the description and
// argument schema of the version a call without a version resolves to, and that version's ordinal.
type MCPTool struct {
	Name        string
	Description string
	ToolVersion int
	InputSchema json.RawMessage
}

// MCPTools is the registry view of the MCP endpoint, read in the tenant bound to ctx. A version held for
// classification without an approval (governance 0034) is never resolved or listed. A tool whose newest such
// version is quarantined (governance 0047) is not listed, but Latest still resolves that version, so
// a call that names no version is refused 409 tool_definition_changed rather than moved to an older version.
//
// List returns the tools the agent is granted in environment: a live tool with a version allowed there, named by an
// active delegation to the agent whose window is open and whose environments include environment; at most
// MaxMCPTools, by name. It checks the direct grant only, so it may name a tool whose parent grant is broken: it is
// advisory metadata of the caller's own tenant.
//
// Latest returns the highest ordinal of a live tool's versions allowed in environment, and false when there is none.
//
// Grants returns the delegation chains of at most two direct grants to the agent that name capability in
// environment, active and with an open window: each chain is the grantor principal ids, root first, the input a
// caller would send as the envelope's delegation_chain. The MCP endpoint proposes the chain only when there is
// exactly one.
//
// None of them authorizes anything: every tools/call is decided by the gateway, and a proposed chain is verified by
// its delegation gate as any other.
type MCPTools interface {
	List(ctx context.Context, agentID, environment string) ([]MCPTool, error)
	Latest(ctx context.Context, name, environment string) (int, bool, error)
	Grants(ctx context.Context, agentID, capability, environment string) ([][]string, error)
}

// MaxMCPTools bounds one tools/list answer.
const MaxMCPTools = 256

// mcpToolsQuery lists the granted tools, each at its newest version allowed in the environment ($1) and not held
// without an approval, for the agent ($2), at most $3 (MaxMCPTools). The version's own description wins over the
// tool's (governance 0034: legacy versions have none). A tool whose newest such version is quarantined is left out
//. Every join names the tool's tenant as well as RLS.
const mcpToolsQuery = `SELECT t.name, coalesce(v.description, t.description), v.ordinal, v.json_schema
	FROM tools t
	JOIN LATERAL (SELECT tv.ordinal, tv.description, tv.json_schema FROM tool_versions tv
		LEFT JOIN tool_version_classifications tc ON tc.tenant_id = tv.tenant_id AND tc.tool_id = tv.tool_id AND tc.ordinal = tv.ordinal
		WHERE tv.tool_id = t.id AND tv.tenant_id = t.tenant_id AND $1 = ANY (tv.environments)
		AND (tv.classification <> 'held' OR tc.ordinal IS NOT NULL)
		ORDER BY tv.ordinal DESC LIMIT 1) v ON true
	WHERE t.deleted_at IS NULL
	AND NOT EXISTS (SELECT 1 FROM mcp_tool_quarantines q WHERE q.tenant_id = t.tenant_id AND q.tool_id = t.id AND q.ordinal = v.ordinal)
	AND EXISTS (SELECT 1 FROM delegations d
		WHERE d.tenant_id = t.tenant_id AND d.grantee_principal_id = $2::uuid AND d.state = 'active' AND d.not_before <= now() AND d.expires_at > now()
		AND t.name = ANY (d.capabilities) AND $1 = ANY (d.environments))
	ORDER BY t.name LIMIT $3`

const mcpLatestQuery = `SELECT v.ordinal FROM tools t JOIN tool_versions v ON v.tool_id = t.id AND v.tenant_id = t.tenant_id
	LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
	WHERE t.name = $1 AND t.deleted_at IS NULL AND $2 = ANY (v.environments) AND (v.classification <> 'held' OR c.ordinal IS NOT NULL)
	ORDER BY v.ordinal DESC LIMIT 1`

// mcpGrantsQuery reads at most two direct grants to the agent ($1) naming the capability ($2) in the environment
// ($3), oldest first, each with the grantors of its parent and grandparent grants (chain_depth is 1 to 3).
const mcpGrantsQuery = `SELECT g.chain_depth, g.grantor_principal_id::text, coalesce(p.grantor_principal_id::text, ''),
	coalesce(r.grantor_principal_id::text, '')
	FROM delegations g
	LEFT JOIN delegations p ON p.id = g.parent_id AND p.tenant_id = g.tenant_id
	LEFT JOIN delegations r ON r.id = p.parent_id AND r.tenant_id = p.tenant_id
	WHERE g.grantee_principal_id = $1::uuid AND g.state = 'active' AND g.not_before <= now() AND g.expires_at > now()
	AND $2 = ANY (g.capabilities) AND $3 = ANY (g.environments)
	ORDER BY g.created_at, g.id LIMIT 2`

// PostgresMCPTools reads the registry and delegation tables like PostgresCapabilities and PostgresDelegations do:
// read-only transactions bound to the tenant of ctx (tenancy.BindTx refuses a context without one), so RLS is the
// boundary; it never writes. An agent id that is not a UUID fails the query's cast: ErrDependency.
type PostgresMCPTools struct {
	DB *sql.DB
}

var _ MCPTools = PostgresMCPTools{}

func (p PostgresMCPTools) read(ctx context.Context, fn func(*sql.Tx) error) error {
	if p.DB == nil {
		return ErrDependency
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErrDependency
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return ErrDependency
	}
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return ErrDependency
	}
	return nil
}

func (p PostgresMCPTools) List(ctx context.Context, agentID, environment string) ([]MCPTool, error) {
	var out []MCPTool
	err := p.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, mcpToolsQuery, environment, agentID, MaxMCPTools)
		if err != nil {
			return ErrDependency
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var tool MCPTool
			var schema []byte
			if err = rows.Scan(&tool.Name, &tool.Description, &tool.ToolVersion, &schema); err != nil {
				return ErrDependency
			}
			tool.InputSchema = schema
			out = append(out, tool)
		}
		if rows.Err() != nil {
			return ErrDependency
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (p PostgresMCPTools) Latest(ctx context.Context, name, environment string) (int, bool, error) {
	ordinal := 0
	err := p.read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, mcpLatestQuery, name, environment).Scan(&ordinal)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return ErrDependency
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return ordinal, ordinal > 0, nil
}

func (p PostgresMCPTools) Grants(ctx context.Context, agentID, capability, environment string) ([][]string, error) {
	var out [][]string
	err := p.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, mcpGrantsQuery, agentID, capability, environment)
		if err != nil {
			return ErrDependency
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var depth int
			var grantor, parent, root string
			if err = rows.Scan(&depth, &grantor, &parent, &root); err != nil || depth < 1 || depth > 3 {
				return ErrDependency
			}
			out = append(out, []string{root, parent, grantor}[3-depth:])
		}
		if rows.Err() != nil {
			return ErrDependency
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
