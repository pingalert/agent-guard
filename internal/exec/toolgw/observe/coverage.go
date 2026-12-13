// Package observe implements: a privileged tool invocation fails closed
// when the calling agent's observation.traces is "required" and any required OTel
// attribute is missing. It plugs into the Tool Gateway only through the existing hook
// seam, toolgw.RegisterObserveGate (see register.go); internal/exec/toolgw/gateway.go and
// cmd/tool-gw/main.go are not edited by this change.
//
// internal/exec may not import internal/modules, so this package never imports
// internal/modules/governance/agent. Every registry-owned value (observation_traces,
// attachment_mode, control_mode, base_risk, reversibility) is consumed the same way the
// Tool Gateway already consumes the tool registry in capability.go: a read-only,
// RLS-scoped SQL lookup that reads the enum column cast to text, never a forked copy of
// the registry's rules.
package observe

// Canonical OTel attribute names required when observation_traces=required (
// spec, "Domain Objects, APIs, And Events"). internal/shared/telemetry.RequiredSpanAttributes
// only ever emits AttrTenantID, AttrPrincipalID and AttrPackID today; the
// remaining six are populated here from the already-validated toolgw.Call fields and a
// read-only agent-registry lookup, never renamed and never emitted under a different key.
const (
	AttrTenantID       = "platform.tenant.id"
	AttrPrincipalID    = "platform.principal.id"
	AttrPackID         = "platform.pack.id"
	AttrAgentID        = "platform.agent.id"
	AttrAgentVersionID = "platform.agent_version.id"
	AttrAgentRunID     = "platform.agent_run.id"
	AttrPurpose        = "platform.purpose"
	AttrCapability     = "platform.capability"
	AttrEnvironment    = "platform.environment"
)

// RequiredAttributes is the exact, ordered spec list. Order is significant only for
// deterministic MissingAttributes output (stable audit/log strings and stable test
// fixtures), not for the decision itself.
var RequiredAttributes = []string{
	AttrTenantID, AttrPrincipalID, AttrPackID,
	AttrAgentID, AttrAgentVersionID, AttrAgentRunID,
	AttrPurpose, AttrCapability, AttrEnvironment,
}

// Observation-trace modes mirror internal/modules/governance/agent's agp_observation_traces
// enum values verbatim (migrations/modules/governance/0001_agp_core.up.sql). Any other
// string -- including "", a typo, or a legacy/forked spelling -- is an unknown mode and
// fails closed for a privileged tool, per the spec failure mode.
const (
	TracesOff      = "off"
	TracesOptional = "optional"
	TracesRequired = "required"
)

// Privileged-tool markers mirror the tool registry vocabulary already documented in
// internal/exec/toolgw/capability.go (BaseRisk, Reversibility).
const (
	BaseRiskHigh              = "high"
	ReversibilityIrreversible = "irreversible"
)

// Privileged reports whether a call is a privileged tool per the spec: base_risk high or
// irreversible (this includes payments.refund.execute).
func Privileged(baseRisk, reversibility string) bool {
	return baseRisk == BaseRiskHigh || reversibility == ReversibilityIrreversible
}

// MissingAttributes returns the RequiredAttributes not marked present in present, in
// RequiredAttributes order, so callers get a deterministic list for audit/logging and
// tests get a stable comparison target.
func MissingAttributes(present map[string]bool) []string {
	missing := make([]string, 0, len(RequiredAttributes))
	for _, attr := range RequiredAttributes {
		if !present[attr] {
			missing = append(missing, attr)
		}
	}
	return missing
}

// Decide is the pure fail-closed rule (spec task text and "Failure Modes And Recovery"):
//
//   - a non-privileged tool is always allowed, whatever observation_traces says;
//   - a privileged tool is allowed when observation_traces is off or optional;
//   - a privileged tool with observation_traces=required is allowed only when missing is
//     empty (every RequiredAttributes entry is present);
//   - any other observationTraces value -- empty, malformed, or unrecognized -- is an
//     unknown mode and denies a privileged tool, exactly like a missing attribute.
func Decide(privileged bool, observationTraces string, missing []string) bool {
	if !privileged {
		return true
	}
	switch observationTraces {
	case TracesOff, TracesOptional:
		return true
	case TracesRequired:
		return len(missing) == 0
	default:
		return false
	}
}

// Coverage scenario keys for the single coverage-percent contract this change owns (spec
// "Domain Objects, APIs, And Events"). Inventory and CX badge UI (
//) must copy CoveragePercent verbatim and must never fork
// attached-without-SDK into a different number.
const (
	ScenarioHostedEnforce         = "hosted_enforce"
	ScenarioAttachedTracesPresent = "attached_traces_present"
	ScenarioAttachedMissingSDK    = "attached_missing_sdk"
	ScenarioProtocol              = "protocol"
	ScenarioExternal              = "external"
	ScenarioDiscovered            = "discovered"
)

// CoveragePercent is the single source of truth for the coverage-percent table.
// The observation-coverage guide and testdata/modes-attrs-decisions.json restate it
// verbatim; coverage_test.go asserts the fixture never drifts from this map.
var CoveragePercent = map[string]int{
	ScenarioHostedEnforce:         100,
	ScenarioAttachedTracesPresent: 80,
	ScenarioAttachedMissingSDK:    40,
	ScenarioProtocol:              40,
	ScenarioExternal:              20,
	ScenarioDiscovered:            0,
}
