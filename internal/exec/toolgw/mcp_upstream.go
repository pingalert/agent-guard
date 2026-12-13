package toolgw

import (
	"context"
	"errors"
	"fmt"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Upstream MCP servers as executors. A tool version that pins an upstream MCP server's
// definition of a tool (governance 0047, written by the tool registry) is executed on that server by the
// registered executor (internal/exec/toolgw/webhook, mcp_executor.go), after every stage of the pipeline, exactly
// as any live call. Before each call the executor reads the server's live definition and compares its digest with
// the pinned one (internal/shared/mcpdef); a changed definition fails the call with a *DefinitionChangedError
// before tools/call is sent. The gateway then quarantines the version (mcp_tool_quarantines, through the
// recorder's Quarantiner) and answers 409 tool_definition_changed; from then on the capability stage refuses the
// version the same way, with a decision row, before any later stage runs. A quarantined version stays so: a new
// version pinning the definition again is the re-approval.

// UpstreamTool is a version's pinned upstream definition: the server (an mcp_servers name of the call's tenant),
// the tool's name on it and the digest of the pinned definition. The zero value is a version no server serves.
type UpstreamTool struct {
	Server string
	Name   string
	Digest string
}

// Bound reports whether an upstream MCP server serves the version.
func (u UpstreamTool) Bound() bool { return u.Server != "" }

// ReasonDefinitionChanged is the decision row's reason of a quarantined version's refusal, and of the call that
// found its definition changed.
const ReasonDefinitionChanged = "tool_definition_changed"

// ErrDefinitionChanged is 409 tool_definition_changed (statusFor).
var ErrDefinitionChanged = errors.New("toolgw: tool definition changed")

// DefinitionChangedError is what an executor returns when the upstream's live definition of a pinned tool is not
// the pinned one. Observed is the digest it found, "" when the upstream does not list the tool exactly once or
// lists it unreadably. Nothing was sent to the tool.
type DefinitionChangedError struct{ Observed string }

func (e *DefinitionChangedError) Error() string        { return ErrDefinitionChanged.Error() }
func (e *DefinitionChangedError) Is(target error) bool { return target == ErrDefinitionChanged }

// definitionChanged is the refusal of a quarantined version: its decision row's reason is ReasonDefinitionChanged
// (a *DeniedError) and its status 409 (ErrDefinitionChanged, which statusFor maps before the 403).
func definitionChanged() error {
	return fmt.Errorf("%w: %w", ErrDefinitionChanged, deny(ReasonDefinitionChanged))
}

// ReasonDefinitionPending is the decision row's reason of the refusal of a version that pins an upstream MCP
// definition and is held for classification without an approval: its definition waits for a
// change-approver, so nothing is sent to the upstream until the version's tool_classification change request is
// approved. A held version that pins nothing keeps rule: it is called at the worst class.
const ReasonDefinitionPending = "tool_definition_pending_approval"

// ErrDefinitionPending is 409 tool definition pending approval (statusFor).
var ErrDefinitionPending = errors.New("toolgw: tool definition pending approval")

// definitionPending is the refusal of a pending pinned version: its decision row's reason is ReasonDefinitionPending
// (a *DeniedError) and its status 409 (ErrDefinitionPending, which statusFor maps before the 403).
func definitionPending() error {
	return fmt.Errorf("%w: %w", ErrDefinitionPending, deny(ReasonDefinitionPending))
}

// Quarantiner records that a pinned version's upstream definition changed. PostgresRecorder implements it; a
// recorder that does not leaves the version unquarantined, and every later call finds the change again.
type Quarantiner interface {
	Quarantine(ctx context.Context, call Call, observed string) error
}

var _ Quarantiner = PostgresRecorder{}

// quarantineInsert quarantines the version the call ran, only while its pinned digest is the one the call
// compared: the first finding stands (a quarantine is never changed), and another tenant's rows are out of reach
// (RLS, tenancy.BindTx).
const quarantineInsert = `INSERT INTO mcp_tool_quarantines (tenant_id, tool_id, ordinal, observed_sha256, request_id, quarantined_at)
	SELECT d.tenant_id, d.tool_id, d.ordinal, nullif($3, ''), $4::uuid, now()
	FROM tool_version_mcp_definitions d JOIN tools t ON t.id = d.tool_id AND t.tenant_id = d.tenant_id
	WHERE t.name = $1 AND d.ordinal = $2 AND d.definition_sha256 = $5
	ON CONFLICT (tenant_id, tool_id, ordinal) DO NOTHING`

// Quarantine records the call's version as quarantined in the tenant bound to ctx, which must be the call's.
func (p PostgresRecorder) Quarantine(ctx context.Context, call Call, observed string) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != call.TenantID || !call.Upstream.Bound() {
		return ErrDependency
	}
	tx, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.ExecContext(ctx, quarantineInsert, call.Capability, call.ToolVersion, observed, call.RequestID, call.Upstream.Digest); err != nil {
		return ErrDependency
	}
	if err = tx.Commit(); err != nil {
		return ErrDependency
	}
	return nil
}

// quarantine records a changed definition found by the call. A failure is logged (toolgw.quarantine_failed), never
// fatal: the call is refused 409 either way, and the next call finds the change again.
func (g *Gateway) quarantine(ctx context.Context, call Call, observed string) {
	q, ok := g.recorder.(Quarantiner)
	if !ok {
		return
	}
	if err := q.Quarantine(ctx, call, observed); err != nil {
		g.logger.ErrorContext(ctx, "toolgw.quarantine_failed", "capability", call.Capability, "tool_version", call.ToolVersion)
		return
	}
	g.logger.WarnContext(ctx, "toolgw.tool_quarantined", "capability", call.Capability, "tool_version", call.ToolVersion,
		"server", call.Upstream.Server)
}
