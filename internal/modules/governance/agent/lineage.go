package agent

// Run lineage (governance 0040). A run may start as the child of a running run of its tenant:
// POST /v1/agents/{id}/runs with parent_run_id. A child of a run of the same agent needs nothing more.
// A child of another agent's run needs the PeerCall (agp.a2a, governance 0007) that lets the parent's
// agent call this agent: active, unexpired, caller the parent's agent, callee this agent, in the run's
// environment. The platform sets root_run_id (the insert trigger and the parent read below), never
// the request, and hop_token_id stays null until per-task hop tokens exist.
//
// The checks run in one order for every caller: the parent is visible, then the relation (the same
// agent, or a valid PeerCall), then the parent is running, its agent active, its environment the run's.
// For an agent principal a refused relation is ErrNotFound, the answer for a random id, so an
// agent learns nothing of a run it may not name.
//
// The parent's row is read FOR KEY SHARE. Every change of a run's state locks the row FOR UPDATE first
// (the runtime store's lockRun, EndRun), so the parent's end commits either before the start, which
// then refuses, or after the child exists. The lease claim and renewal update non-key columns and do
// not wait. The PeerCall is read without a lock: a kill's suspension of it that commits during
// the start leaves the child recorded, and the Tool Gateway denies its calls. Ending a parent does not
// end its children, and the start consults no kill.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

var (
	// The refusals of a child run start (412, FAILED_PRECONDITION); their messages are fixed.
	ErrParentNotRunning    = fmt.Errorf("parent run is not running: %w", ErrPrecondition)
	ErrParentAgentInactive = fmt.Errorf("parent agent is not active: %w", ErrPrecondition)
	ErrParentEnvironment   = fmt.Errorf("parent run is in another environment: %w", ErrPrecondition)
	ErrPeerCallRequired    = fmt.Errorf("peer call required: %w", ErrPrecondition)
	ErrPeerCallRefused     = fmt.Errorf("peer call does not authorize this run: %w", ErrPrecondition)
)

// lineage is what resolveLineage found for a run start; the zero value is a root run.
type lineage struct {
	parent, root  *types.AgentRunID
	peerCall      *string
	parentStarted time.Time
}

// validateLineageInput refuses a malformed parent or PeerCall id, and a PeerCall without a parent.
func validateLineageInput(in RunInput) error {
	if in.ParentRunID != "" && !types.Valid(in.ParentRunID) {
		return ErrInvalid
	}
	if in.PeerCallID != "" && (in.ParentRunID == "" || !types.Valid(in.PeerCallID)) {
		return ErrInvalid
	}
	return nil
}

// sameLineage reports whether a replayed run was started with the parent and PeerCall of in.
func sameLineage(run AgentRun, in RunInput) bool {
	parent, peerCall := "", ""
	if run.ParentRunID != nil {
		parent = string(*run.ParentRunID)
	}
	if run.PeerCallID != nil {
		peerCall = *run.PeerCallID
	}
	return parent == string(in.ParentRunID) && peerCall == in.PeerCallID
}

// parentSelect reads the parent under the tenant's RLS and holds a key-share lock on it until the start
// commits: the end paths' FOR UPDATE waits for it, the lease renewal does not.
const parentSelect = `SELECT r.state::text, r.environment::text, coalesce(r.root_run_id, r.id)::text, r.started_at, a.id::text, a.state,
	a.deleted_at IS NOT NULL
	FROM agent_runs r JOIN agent_versions v ON v.id = r.agent_version_id AND v.tenant_id = r.tenant_id
	JOIN agents a ON a.id = v.agent_id AND a.tenant_id = v.tenant_id
	WHERE r.id = $1 FOR KEY SHARE OF r`

// peerCallSelect reads the PeerCall under the tenant's RLS, without a lock (see the file comment).
const peerCallSelect = `SELECT caller_agent_id::text, callee_agent_id::text, environment, state, expires_at FROM a2a_peer_calls
	WHERE id = $1::uuid`

// resolveLineage checks a child run's parent and PeerCall inside StartRun's transaction, after the
// agent and version are resolved and before the guards: the parent is visible (a missing run, or
// another tenant's, is ErrNotFound), then the relation (checkHop), then the parent's state, its
// agent's state and its environment. self is true for an agent principal (selfRun): a relation
// it may not claim is then ErrNotFound, the answer for a random id.
func (s *Service) resolveLineage(ctx context.Context, tx *sql.Tx, agentID types.AgentID, in RunInput, self bool) (lineage, error) {
	if in.ParentRunID == "" {
		return lineage{}, nil
	}
	var (
		state, environment, root, parentAgent, agentState string
		started                                           time.Time
		deleted                                           bool
	)
	err := tx.QueryRowContext(ctx, parentSelect, string(in.ParentRunID)).Scan(&state, &environment, &root, &started, &parentAgent, &agentState, &deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return lineage{}, ErrNotFound // missing, or another tenant's: the same answer
	}
	if err != nil {
		return lineage{}, ErrUnavailable // the parent read failed
	}
	peerCall, err := s.checkHop(ctx, tx, agentID, parentAgent, in)
	if err != nil {
		if self && (errors.Is(err, ErrPeerCallRequired) || errors.Is(err, ErrPeerCallRefused)) {
			return lineage{}, ErrNotFound // another agent's run it may not name answers as missing
		}
		return lineage{}, err
	}
	switch {
	case state != RunRunning:
		return lineage{}, ErrParentNotRunning
	case deleted || agentState != StateActive:
		return lineage{}, ErrParentAgentInactive
	case environment != in.Environment:
		return lineage{}, ErrParentEnvironment
	}
	parent, rootID := in.ParentRunID, types.AgentRunID(root)
	return lineage{parent: &parent, root: &rootID, peerCall: peerCall, parentStarted: started.UTC()}, nil
}

// checkHop checks the relation of the run's agent to the parent's. A parent of the same agent takes no
// PeerCall. Another agent's parent needs the PeerCall that lets the parent's agent call this agent:
// active, unexpired, in the run's environment. It returns that PeerCall, nil for a same-agent child; a
// PeerCall that is missing or of another tenant is ErrPeerCallRefused.
func (s *Service) checkHop(ctx context.Context, tx *sql.Tx, agentID types.AgentID, parentAgent string, in RunInput) (*string, error) {
	if types.AgentID(parentAgent) == agentID {
		if in.PeerCallID != "" {
			return nil, ErrInvalid // a child of its own agent's run is no hop
		}
		return nil, nil
	}
	if in.PeerCallID == "" {
		return nil, ErrPeerCallRequired
	}
	var caller, callee, peerEnvironment, peerState string
	var expires time.Time
	err := tx.QueryRowContext(ctx, peerCallSelect, in.PeerCallID).Scan(&caller, &callee, &peerEnvironment, &peerState, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPeerCallRefused // missing, or another tenant's
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	if peerState != "active" || !expires.After(s.clock()) || caller != parentAgent || callee != string(agentID) || peerEnvironment != in.Environment {
		return nil, ErrPeerCallRefused
	}
	peerCall := in.PeerCallID
	return &peerCall, nil
}

// startedAt keeps a child's start no earlier than its parent's.
func (l lineage) startedAt(now time.Time) time.Time {
	if l.parent != nil && now.Before(l.parentStarted) {
		return l.parentStarted
	}
	return now
}

// apply sets the run's lineage and the audit and event data of its start: no id, only that it is a
// child and whether a PeerCall proved the hop (audit payloads may not carry UUIDs).
func (l lineage) apply(run *AgentRun, data map[string]string) {
	run.ParentRunID, run.RootRunID, run.PeerCallID = l.parent, l.root, l.peerCall
	if l.parent != nil {
		data["lineage"] = "child"
	}
	if l.peerCall != nil {
		data["hop"] = "peer_call"
	}
}
