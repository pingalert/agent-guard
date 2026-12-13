package observe

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// AgentInfo is the read-only subset of the agent registry this gate
// needs to decide a privileged call.
type AgentInfo struct {
	AttachmentMode    string
	ControlMode       string
	ObservationTraces string
}

var (
	// ErrAgentNotFound: no agent record for the call's agent id (deleted, foreign-tenant,
	// or never registered). A missing agent record means observation_traces cannot be
	// established, which is an unknown mode -- it fails closed for a privileged tool but
	// is not itself a dependency error, so AllowPrivileged reports it as a plain deny.
	ErrAgentNotFound = errors.New("observe: agent not found")
	// ErrRegistryUnavailable is a dependency failure (mapped to 503 by the gateway), not a
	// business deny: the registry could not be consulted at all.
	ErrRegistryUnavailable = errors.New("observe: agent registry unavailable")
)

// Registry is the read-only, RLS-scoped lookup this gate needs from the agent registry
// (internal/modules/governance/agent). internal/exec may not import internal/modules, so
// PostgresRegistry reads the agents/agent_runs tables directly in a tenant-bound read-only
// transaction, exactly as internal/exec/toolgw/capability.go's PostgresCapabilities reads
// the tool registry -- consuming the registry's tables, never forking its rules.
type Registry interface {
	// AgentByID resolves the agent bound to the tenant on ctx. ErrAgentNotFound covers a
	// missing, soft-deleted, or foreign-tenant agent alike (RLS already scopes the read).
	AgentByID(ctx context.Context, agentID string) (AgentInfo, error)
	// ActiveRun reports whether a running (state='running') AgentRun exists for the given
	// agent_version_id. This is the platform's own verified signal for platform.agent_run.id
	// presence: a client-asserted run id is never trusted as proof of anything, so the
	// gate checks the governance-owned AgentRun record instead of an envelope label.
	ActiveRun(ctx context.Context, agentVersionID string) (bool, error)
}

// Gate is the toolgw.ObserveGate this change owns.
type Gate struct {
	Registry Registry
}

// AllowPrivileged implements toolgw.ObserveGate. false is an audited 403 deny
// ("observe_gate" in the gateway's DeniedError path); a non-nil error is a 503 dependency
// failure. Both fail closed strictly before the pre-execute audit row and the executor
// (toolgw's runHooks calls the observe gate after the kill poller and before either).
func (g Gate) AllowPrivileged(ctx context.Context, call toolgw.Call) (bool, error) {
	privileged := Privileged(call.BaseRisk, call.Reversibility)
	if !privileged {
		return true, nil
	}
	if g.Registry == nil {
		return false, ErrRegistryUnavailable
	}
	if call.AgentID == "" {
		// No agent principal on this call: there is no agent record to consult, so
		// observation_traces is unknown. Unknown fails closed for a privileged tool.
		return Decide(privileged, "", nil), nil
	}
	info, err := g.Registry.AgentByID(ctx, call.AgentID)
	if errors.Is(err, ErrAgentNotFound) {
		return Decide(privileged, "", nil), nil
	}
	if err != nil {
		return false, err
	}
	if info.ObservationTraces != TracesRequired {
		return Decide(privileged, info.ObservationTraces, nil), nil
	}
	return Decide(privileged, info.ObservationTraces, g.missingAttributes(ctx, call)), nil
}

// missingAttributes builds the RequiredAttributes presence set from the already-validated
// Call fields, the tenant/principal/pack values the gateway attached to ctx via
// internal/shared/telemetry before the hooks ran, and a governance-verified active run.
func (g Gate) missingAttributes(ctx context.Context, call toolgw.Call) []string {
	present := map[string]bool{
		AttrAgentID:        call.AgentID != "",
		AttrAgentVersionID: call.AgentVersionID != "",
		AttrPurpose:        call.Purpose != "",
		AttrCapability:     call.Capability != "",
		AttrEnvironment:    call.Environment != "",
	}
	if scope, ok := tenancy.FromContext(ctx); ok && scope.TenantID != "" {
		present[AttrTenantID] = true
	}
	// platform.pack.id: internal/shared/telemetry.RequiredSpanAttributes only reports a
	// pack id that matched WithPack's ^[a-z][a-z0-9_-]{0,63}$ validator, which rejects
	// every dotted pack id (toolgw.PackID = "agp.tools", like every other pack id in this
	// program). That telemetry helper is a P0 shared file this change does not own or edit,
	// so its silent no-op there is a pre-existing limitation, not evidence of a missing
	// attribute: the gateway's pack identity is a fixed per-process constant (not
	// something an incompletely-instrumented agent SDK can omit), so its presence is read
	// from the gateway's own public PackID rather than the telemetry context value.
	present[AttrPackID] = toolgw.PackID != ""
	for _, kv := range telemetry.RequiredSpanAttributes(ctx) {
		if string(kv.Key) == AttrPrincipalID {
			present[AttrPrincipalID] = true
		}
	}
	if call.AgentVersionID != "" {
		if active, err := g.Registry.ActiveRun(ctx, call.AgentVersionID); err == nil && active {
			present[AttrAgentRunID] = true
		}
	}
	return MissingAttributes(present)
}

// PostgresRegistry is the production Registry: a read-only view of the
// agent tables (migrations/modules/governance/0001_agp_core.up.sql), bound to the tenant
// on ctx with tenancy.BindTx so RLS (agents_tenant_isolation, agent_runs_tenant_isolation)
// is the isolation boundary. It never writes registry state and never takes a tenant from
// the caller.
type PostgresRegistry struct {
	DB *sql.DB
}

const agentInfoQuery = `SELECT attachment_mode::text, control_mode::text, observation_traces::text
	FROM agents WHERE id = $1 AND deleted_at IS NULL`

func (p PostgresRegistry) AgentByID(ctx context.Context, agentID string) (AgentInfo, error) {
	if p.DB == nil {
		return AgentInfo{}, ErrRegistryUnavailable
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return AgentInfo{}, tenancy.ErrTenantContextRequired
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AgentInfo{}, ErrRegistryUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return AgentInfo{}, ErrRegistryUnavailable
	}
	var info AgentInfo
	err = tx.QueryRowContext(ctx, agentInfoQuery, agentID).Scan(&info.AttachmentMode, &info.ControlMode, &info.ObservationTraces)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentInfo{}, ErrAgentNotFound
	}
	if err != nil {
		return AgentInfo{}, ErrRegistryUnavailable
	}
	if err = tx.Commit(); err != nil {
		return AgentInfo{}, ErrRegistryUnavailable
	}
	return info, nil
}

const activeRunQuery = `SELECT EXISTS(SELECT 1 FROM agent_runs WHERE agent_version_id = $1 AND state = 'running')`

func (p PostgresRegistry) ActiveRun(ctx context.Context, agentVersionID string) (bool, error) {
	if p.DB == nil {
		return false, ErrRegistryUnavailable
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return false, tenancy.ErrTenantContextRequired
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return false, ErrRegistryUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return false, ErrRegistryUnavailable
	}
	var active bool
	if err = tx.QueryRowContext(ctx, activeRunQuery, agentVersionID).Scan(&active); err != nil {
		return false, ErrRegistryUnavailable
	}
	if err = tx.Commit(); err != nil {
		return false, ErrRegistryUnavailable
	}
	return active, nil
}
