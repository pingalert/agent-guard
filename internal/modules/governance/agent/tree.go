package agent

// The run tree: GET /v1/agent-runs/{root}/tree reads, under tenant RLS, a root run and the
// runs whose root_run_id is that run (governance 0040), in start order. Each node is a run with its
// lineage, its depth below the root, the totals of the calls the gateways linked to it (counted as its
// timeline counts them), its approvals, the taint labels the Tool Gateway recorded on its decisions
// and the state of the PeerCall that proved its hop. The read appends an audit.read row like the
// timeline. Its merged timeline is not here: each node's own timeline is.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

const (
	// MaxTreeNodes caps one tree, the root included; a larger tree is truncated (earliest started kept).
	MaxTreeNodes = 500
	// resourceTreeRead is the resource of the audit.read row a tree read appends.
	resourceTreeRead = "agent_run_tree"
)

// ErrNotRootRun is FAILED_PRECONDITION: the tree is read by its root run.
var ErrNotRootRun = fmt.Errorf("run is not a root run: %w", ErrPrecondition)

// TreeNode is one run of a tree. Every absent value is null; fields are added, never renamed or removed.
type TreeNode struct {
	Run
	ParentRunID *types.AgentRunID `json:"parent_run_id"`
	RootRunID   *types.AgentRunID `json:"root_run_id"`
	PeerCallID  *string           `json:"peer_call_id"`
	// PeerCallState is active, suspended, revoked or expired (active past its expiry), null without a PeerCall.
	PeerCallState *string `json:"peer_call_state"`
	// HopTokenID is null until per-task hop tokens exist.
	HopTokenID *string `json:"hop_token_id"`
	// Depth is 0 for the root; null when the node's parent is not in a truncated tree.
	Depth  *int           `json:"depth"`
	Totals TimelineTotals `json:"totals"`
	// TaintLabels are the distinct taint labels of the run's Tool Gateway decisions, sorted, at most 32.
	TaintLabels []string `json:"taint_labels"`
}

// RunTree is a root run and its descendants. Totals sum the returned nodes.
type RunTree struct {
	RootRunID types.AgentRunID `json:"root_run_id"`
	Nodes     []TreeNode       `json:"nodes"`
	Totals    TimelineTotals   `json:"totals"`
	Truncated bool             `json:"truncated"`
}

const treeNodeSelect = `SELECT r.id, a.id, a.name, v.id, v.ordinal, r.purpose, r.environment::text, r.state::text, r.started_at, r.ended_at,
	r.attached, r.parent_run_id::text, r.root_run_id::text, r.peer_call_id::text, r.hop_token_id::text
	FROM agent_runs r JOIN agent_versions v ON v.id = r.agent_version_id AND v.tenant_id = r.tenant_id
	JOIN agents a ON a.id = v.agent_id AND a.tenant_id = v.tenant_id`

// treeCalls counts each node's linked gateway rows as timelineTotals does; the agent predicate keeps
// out a row of another agent that claimed the node's run (the run label of a call is caller-asserted).
const treeCalls = `SELECT n.run_id::text,
	count(*) FILTER (WHERE e.action = 'agp.tool.invoke' AND e.outcome IN ('allowed', 'denied')),
	count(*) FILTER (WHERE e.action = 'agp.tool.invoke' AND e.outcome = 'allowed'),
	count(*) FILTER (WHERE e.action = 'agp.tool.invoke' AND e.outcome = 'denied'),
	count(*) FILTER (WHERE e.action = 'agp.model.complete'),
	coalesce(sum(CASE WHEN e.payload_redacted->>'cost_micros' ~ '^[0-9]{1,18}$' THEN (e.payload_redacted->>'cost_micros')::bigint ELSE 0 END), 0)::bigint
	FROM unnest($1::uuid[], $2::uuid[]) AS n(run_id, agent_id)
	JOIN agent_trail_events t ON t.agent_run_id = n.run_id AND t.agent_id = n.agent_id
	JOIN audit_events e ON e.id = t.audit_event_id AND e.tenant_id = t.tenant_id
	WHERE e.action IN ('agp.tool.invoke', 'agp.tool.execute', 'agp.model.complete')
	GROUP BY n.run_id`

// treeApprovals counts by the run label alone, as the timeline does; binding it to the agent is.
const treeApprovals = `SELECT agent_run_id::text, count(*) FROM hitl_approval_requests WHERE agent_run_id = ANY($1::uuid[]) GROUP BY agent_run_id`

const treeTaint = `SELECT n.run_id::text, (array_agg(DISTINCT l.label ORDER BY l.label))[1:32]
	FROM unnest($1::uuid[], $2::uuid[]) AS n(run_id, agent_id)
	JOIN policy_decisions d ON d.agent_run_id = n.run_id AND d.agent_id = n.agent_id
	CROSS JOIN LATERAL unnest(d.taint_labels) AS l(label)
	GROUP BY n.run_id`

const treePeerCalls = `SELECT id::text, CASE WHEN state = 'active' AND expires_at <= $2 THEN 'expired' ELSE state END
	FROM a2a_peer_calls WHERE id = ANY($1::uuid[])`

func scanTreeNode(row scanner) (TreeNode, error) {
	var node TreeNode
	var ended sql.NullTime
	var parent, root, peerCall, hopToken sql.NullString
	err := row.Scan(&node.ID, &node.AgentID, &node.AgentName, &node.AgentVersionID, &node.AgentVersionOrdinal, &node.Purpose, &node.Environment,
		&node.State, &node.StartedAt, &ended, &node.Attached, &parent, &root, &peerCall, &hopToken)
	if errors.Is(err, sql.ErrNoRows) {
		return TreeNode{}, ErrNotFound
	}
	if err != nil {
		return TreeNode{}, err
	}
	node.StartedAt = node.StartedAt.UTC()
	if ended.Valid {
		at := ended.Time.UTC()
		node.EndedAt = &at
	}
	node.ParentRunID, node.RootRunID = nullRunID(parent), nullRunID(root)
	node.PeerCallID, node.HopTokenID = nullText(peerCall), nullText(hopToken)
	node.TaintLabels = []string{}
	return node, nil
}

func nullRunID(v sql.NullString) *types.AgentRunID {
	if !v.Valid {
		return nil
	}
	id := types.AgentRunID(v.String)
	return &id
}

func nullText(v sql.NullString) *string {
	if !v.Valid {
		return nil
	}
	text := v.String
	return &text
}

// RunTree returns the tree of a root run. An unknown, malformed or other-tenant run is ErrNotFound; a
// run that has a parent is ErrNotRootRun. The read appends an audit.read row in the same transaction.
func (s *Service) RunTree(ctx context.Context, root types.AgentRunID) (RunTree, error) {
	scope, actor, err := s.authorizeRunRead(ctx)
	if err != nil {
		return RunTree{}, err
	}
	if s.db == nil {
		return RunTree{}, ErrUnavailable
	}
	// Not read-only: the audit.read row is appended in this transaction.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RunTree{}, ErrUnavailable // the tree transaction did not begin
	}
	defer tx.Rollback()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return RunTree{}, ErrUnavailable
	}
	top, err := scanTreeNode(tx.QueryRowContext(ctx, treeNodeSelect+` WHERE r.id = $1`, string(root)))
	if err != nil {
		return RunTree{}, storeErr(err)
	}
	if top.ParentRunID != nil {
		return RunTree{}, ErrNotRootRun
	}
	tree := RunTree{RootRunID: top.ID, Nodes: []TreeNode{top}}
	rows, err := tx.QueryContext(ctx, treeNodeSelect+` WHERE r.root_run_id = $1 ORDER BY r.started_at, r.id LIMIT $2`, string(top.ID), MaxTreeNodes)
	if err != nil {
		return RunTree{}, ErrUnavailable
	}
	for rows.Next() {
		node, err := scanTreeNode(rows)
		if err != nil {
			rows.Close()
			return RunTree{}, ErrUnavailable
		}
		tree.Nodes = append(tree.Nodes, node)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return RunTree{}, ErrUnavailable
	}
	if len(tree.Nodes) > MaxTreeNodes {
		tree.Nodes, tree.Truncated = tree.Nodes[:MaxTreeNodes], true
	}
	if err = s.treeFacts(ctx, tx, tree.Nodes); err != nil {
		return RunTree{}, err
	}
	treeDepths(tree.Nodes)
	for _, node := range tree.Nodes {
		tree.Totals.ToolCalls += node.Totals.ToolCalls
		tree.Totals.Allowed += node.Totals.Allowed
		tree.Totals.Denied += node.Totals.Denied
		tree.Totals.Approvals += node.Totals.Approvals
		tree.Totals.ModelCalls += node.Totals.ModelCalls
		tree.Totals.CostMicros += node.Totals.CostMicros
	}

	payload, err := json.Marshal(map[string]string{"nodes": strconv.Itoa(len(tree.Nodes)), "truncated": strconv.FormatBool(tree.Truncated)})
	if err != nil {
		return RunTree{}, ErrUnavailable
	}
	sum := sha256.Sum256([]byte("ent-harness/actor/v1:" + scope.TenantID + ":" + actor.PrincipalID))
	if _, err = s.audit.AppendTx(ctx, tx, audit.Event{
		TenantID: scope.TenantID, OccurredAt: s.clock(), Actor: "principal:" + hex.EncodeToString(sum[:]),
		Action: actionTimelineRead, Resource: resourceTreeRead, Outcome: "allowed", RequestID: actor.RequestID,
		TraceID: actor.TraceID, PolicyBundle: rbac.BundleID(), Payload: payload,
	}); err != nil {
		return RunTree{}, ErrUnavailable
	}
	return tree, commit(tx)
}

// treeFacts fills each node's totals, approvals, taint labels and PeerCall state.
func (s *Service) treeFacts(ctx context.Context, tx *sql.Tx, nodes []TreeNode) error {
	index := make(map[string]int, len(nodes))
	runs, agents, peerCalls := make([]string, 0, len(nodes)), make([]string, 0, len(nodes)), []string{}
	for i, node := range nodes {
		index[string(node.ID)] = i
		runs, agents = append(runs, string(node.ID)), append(agents, string(node.AgentID))
		if node.PeerCallID != nil {
			peerCalls = append(peerCalls, *node.PeerCallID)
		}
	}
	rows, err := tx.QueryContext(ctx, treeCalls, pq.Array(runs), pq.Array(agents))
	if err != nil {
		return ErrUnavailable
	}
	for rows.Next() {
		var id string
		var totals TimelineTotals
		if err = rows.Scan(&id, &totals.ToolCalls, &totals.Allowed, &totals.Denied, &totals.ModelCalls, &totals.CostMicros); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		if i, ok := index[id]; ok {
			nodes[i].Totals = totals
		}
	}
	if err = closeRows(rows); err != nil {
		return err
	}
	if rows, err = tx.QueryContext(ctx, treeApprovals, pq.Array(runs)); err != nil {
		return ErrUnavailable
	}
	for rows.Next() {
		var id string
		var count int
		if err = rows.Scan(&id, &count); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		if i, ok := index[id]; ok {
			nodes[i].Totals.Approvals = count
		}
	}
	if err = closeRows(rows); err != nil {
		return err
	}
	if rows, err = tx.QueryContext(ctx, treeTaint, pq.Array(runs), pq.Array(agents)); err != nil {
		return ErrUnavailable
	}
	for rows.Next() {
		var id string
		var labels pq.StringArray
		if err = rows.Scan(&id, &labels); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		if i, ok := index[id]; ok {
			nodes[i].TaintLabels = append([]string{}, labels...)
		}
	}
	if err = closeRows(rows); err != nil {
		return err
	}
	if len(peerCalls) == 0 {
		return nil
	}
	if rows, err = tx.QueryContext(ctx, treePeerCalls, pq.Array(peerCalls), s.clock()); err != nil {
		return ErrUnavailable
	}
	states := map[string]string{}
	for rows.Next() {
		var id, state string
		if err = rows.Scan(&id, &state); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		states[id] = state
	}
	if err = closeRows(rows); err != nil {
		return err
	}
	for i := range nodes {
		if nodes[i].PeerCallID != nil {
			if state, ok := states[*nodes[i].PeerCallID]; ok {
				nodes[i].PeerCallState = &state
			}
		}
	}
	return nil
}

func closeRows(rows *sql.Rows) error {
	err := rows.Err()
	rows.Close()
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// treeDepths sets each node's depth from its parent's, in passes, so the order of the nodes does not
// matter; a node whose parent is not in the list (a truncated tree) keeps a null depth.
func treeDepths(nodes []TreeNode) {
	index := make(map[types.AgentRunID]int, len(nodes))
	for i, node := range nodes {
		index[node.ID] = i
	}
	for changed := true; changed; {
		changed = false
		for i := range nodes {
			node := &nodes[i]
			if node.Depth != nil {
				continue
			}
			if node.ParentRunID == nil {
				node.Depth, changed = ptr(0), true
				continue
			}
			if j, ok := index[*node.ParentRunID]; ok && nodes[j].Depth != nil {
				node.Depth, changed = ptr(*nodes[j].Depth+1), true
			}
		}
	}
}
