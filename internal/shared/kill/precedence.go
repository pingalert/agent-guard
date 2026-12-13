package kill

import (
	"slices"
	"time"
)

// Subject is what a gateway knows about one tool call. AgentID is empty when the caller is
// not an agent (a user or service principal): agent and agent_version kills do not apply
// to the caller itself; an agent kill, or an owned agent_version kill, on a Chain
// link still denies.
// For an agent caller, an empty AgentVersionID means the envelope did not carry the
// agent_version_id label; an empty Tool or Purpose means it did not carry them.
type Subject struct {
	TenantID       string
	AgentVersionID string
	AgentID        string
	Tool           string
	Purpose        string
	// Chain is the id of every link of the call's delegation chain, root first, whatever type the
	// envelope gave the link. An agent kill, or an owned agent_version kill, on any
	// link denies the call (Decision.Upstream).
	Chain []string
	// VersionProven is true only when workload identity proved AgentVersionID: the Tool
	// Gateway sets it when the caller's SVID names the version (
	// internal/exec/toolgw/version_claim.go). Otherwise the version label is caller-asserted, and
	// an active agent_version kill naming a version of AgentID denies the call whatever version it
	// claims (Decision.Unproven).
	VersionProven bool
	// NotApplicable names the scopes an enforcement point has no value for by its nature, not
	// because a caller left a field out: the model gateway, run start and the runtime run no tool; a
	// PeerCall has no purpose; a PeerCall, and a completion that names an agent without a run, name no
	// version. A listed scope whose value is empty is skipped, so neither a kill at that scope nor ruling
	// missing-field deny applies; a listed scope whose value is set is matched as usual. For a
	// version that is not applicable an owned agent_version kill of the agent still denies (Unproven,
	//). Empty, as at the Tool Gateway and the context firewall, keeps for every scope.
	NotApplicable []Scope
}

func (s Subject) value(scope Scope) string {
	switch scope {
	case ScopeAgentVersion:
		return s.AgentVersionID
	case ScopeAgent:
		return s.AgentID
	case ScopeTool:
		return s.Tool
	case ScopePurpose:
		return s.Purpose
	case ScopeTenant:
		return s.TenantID
	}
	return ""
}

// notApplicable reports whether the subject lists scope as not applicable. Only the
// agent_version, tool and purpose scopes can take effect: every subject has a tenant, and the agent
// scopes are skipped for a subject without an agent.
func (s Subject) notApplicable(scope Scope) bool { return slices.Contains(s.NotApplicable, scope) }

// Decision is the outcome of Evaluate. Scope and KillID name the deciding entry.
// Unidentified marks a fail-closed deny: the subject lacked the field for Scope while an
// active kill existed at that scope for the tenant — for an agent caller, a
// missing version label with any active agent_version kill.
type Decision struct {
	Denied       bool
	Scope        Scope
	KillID       string
	Unidentified bool
	// Upstream marks a deny by an agent kill on a link of Subject.Chain, not on the caller.
	Upstream bool
	// Unproven marks a deny by an active agent_version kill of the calling agent while the
	// call's version is not proven: the label named another version.
	Unproven bool
	// Suspended marks a deny by the tenant's lifecycle entry: the tenant is not active. A kill of
	// the tenant itself is reported before it.
	Suspended bool
}

// Evaluate applies the snapshot to one call. Every kill is a deny, so any matching active
// kill denies; scopes are consulted most specific first (agent_version > agent > tool >
// purpose > tenant) and the first scope with a match decides and is reported. The absence
// of a kill at a less specific scope is never an allow that could override a more
// specific kill. An agent kill matches only the named agent; an agent_version kill matches
// its version and, while active and owned, every unproven version of its agent;
// neither stops the whole tenant unless the agent's version label is missing. A subject
// of another tenant is denied outright. When the caller itself is not denied, an active
// agent_version kill of the calling agent denies a call whose version is not proven
// (Unproven), and then an agent kill, or an owned agent_version kill, on any link of
// Subject.Chain denies with Upstream set. A scope the subject lists as not
// applicable and has no value for is skipped.
func Evaluate(snap KillSnapshotV1, subject Subject, now time.Time) Decision {
	if subject.TenantID == "" || subject.TenantID != snap.TenantID {
		return Decision{Denied: true, Scope: ScopeTenant, Unidentified: true}
	}
	for _, scope := range precedence {
		if (scope == ScopeAgent || scope == ScopeAgentVersion) && subject.AgentID == "" {
			continue // not an agent call: agent-scoped kills do not apply
		}
		want := subject.value(scope)
		if want == "" && subject.notApplicable(scope) {
			continue // the point has no such field, so neither a kill at this scope nor applies
		}
		var suspended *Decision
		for _, entry := range snap.Entries {
			if entry.Scope != scope || !entry.ActiveAt(now) {
				continue
			}
			if want == "" {
				return Decision{Denied: true, Scope: scope, KillID: entry.ID, Unidentified: true}
			}
			if entry.ScopeID == want {
				if scope == ScopeTenant && entry.ID == LifecycleEntryID(snap.TenantID) {
					suspended = &Decision{Denied: true, Scope: scope, KillID: entry.ID, Suspended: true}
					continue // a kill of the tenant is reported before its suspension
				}
				return Decision{Denied: true, Scope: scope, KillID: entry.ID}
			}
		}
		if suspended != nil {
			return *suspended
		}
	}
	if d := evaluateUnproven(snap, subject, now); d.Denied {
		return d
	}
	return evaluateChain(snap, subject.Chain, now)
}

// evaluateUnproven denies an agent call whose version is not proven while an active agent_version
// kill names a version of the same agent. It runs after the precedence
// loop, so an exact version match, the missing-label rule and the caller's other kills are
// reported first; it reports the first such entry of the snapshot. An entry without an agent id
// (engaged before shared 0021 and not backfilled) never matches here.
func evaluateUnproven(snap KillSnapshotV1, subject Subject, now time.Time) Decision {
	if subject.AgentID == "" {
		return Decision{} // not an agent call: the caller's version is not in question
	}
	if subject.VersionProven {
		return Decision{} // a proven version is judged by the exact match above alone
	}
	for _, entry := range snap.Entries {
		if entry.Scope == ScopeAgentVersion && entry.AgentID == subject.AgentID && entry.ActiveAt(now) {
			return Decision{Denied: true, Scope: ScopeAgentVersion, KillID: entry.ID, Unproven: true}
		}
	}
	return Decision{}
}

// evaluateChain denies a call whose delegation chain passes through a killed agent: an
// active agent kill on the link, or an active agent_version kill of the link's agent (: the
// chain carries no proven version of an upstream agent). Tool, purpose and tenant are the call's
// own, already evaluated. The first link, root first, that such a kill names decides, reported
// with the first such entry of the snapshot and that entry's scope.
func evaluateChain(snap KillSnapshotV1, chain []string, now time.Time) Decision {
	if len(chain) == 0 {
		return Decision{}
	}
	killed := map[string]KillRecord{}
	for _, entry := range snap.Entries {
		if !entry.ActiveAt(now) {
			continue
		}
		var agent string
		switch {
		case entry.Scope == ScopeAgent:
			agent = entry.ScopeID
		case entry.Scope == ScopeAgentVersion && entry.AgentID != "":
			agent = entry.AgentID
		default:
			continue
		}
		if _, seen := killed[agent]; !seen {
			killed[agent] = entry
		}
	}
	for _, link := range chain {
		if entry, ok := killed[link]; ok && link != "" {
			return Decision{Denied: true, Scope: entry.Scope, KillID: entry.ID, Upstream: true}
		}
	}
	return Decision{}
}
