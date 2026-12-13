/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required
// (Playwright's own jsx transform, exercised by ui/e2e/capability-graph.spec.ts).
//
// Registered-only capability graph. Renders exactly the parsed,
// schema-valid CapabilityNodeV1[]/CapabilityEdgeV1[] handed to it -- see
// ui/lib/agents/capability-graph.ts `parseCapabilityGraph`, which is the single choke point that
// fetches and validates the wire response. This component never fetches, never re-validates
// and never widens the closed node-kind (agent|tool|delegation) or relation (can-invoke)
// vocabulary; a discovered/unregistered node or a non-can-invoke edge cannot reach this
// component at all, by construction upstream, not by any check here.

export type NodeKind = 'agent' | 'tool' | 'delegation';

export interface CapabilityNodeV1 {
  id: string;
  kind: NodeKind;
  registry_ref: string;
}

export interface CapabilityEdgeV1 {
  from: string;
  to: string;
  relation: 'can-invoke';
}

export interface CapabilityGraphV1 {
  nodes: CapabilityNodeV1[];
  edges: CapabilityEdgeV1[];
}

const KIND_LABELS: Record<NodeKind, string> = {
  agent: 'Agent',
  tool: 'Tool',
  delegation: 'Delegation',
};

function nodeLabel(nodes: CapabilityNodeV1[], id: string): string {
  const node = nodes.find((n) => n.id === id);
  return node ? `${KIND_LABELS[node.kind]}: ${node.registry_ref}` : id;
}

/**
 * Renders the registered-only capability graph as two plain, accessible tables (nodes and
 * can-invoke edges) rather than a canvas/SVG diagram -- this v1 is a picture of the
 * registered capability landscape, not a science project, and adds no charting dependency.
 */
export function CapabilityGraph({ graph }: { graph: CapabilityGraphV1 }) {
  const { nodes, edges } = graph;
  return (
    <div className="capability-graph">
      <div className="table-wrap"><table className="capability-graph__nodes" aria-label="Capability graph nodes">
        <thead>
          <tr>
            <th scope="col">Kind</th>
            <th scope="col">Registry reference</th>
          </tr>
        </thead>
        <tbody>
          {nodes.length === 0 ? (
            <tr>
              <td colSpan={2} className="capability-graph__empty">
                No registered agents, tools or delegations yet.
              </td>
            </tr>
          ) : (
            nodes.map((node) => (
              <tr key={node.id} data-node-id={node.id} data-kind={node.kind}>
                <td>
                  <span className={`node-kind-badge node-kind-badge--${node.kind}`} data-kind={node.kind}>
                    {KIND_LABELS[node.kind]}
                  </span>
                </td>
                <td data-testid="registry-ref">{node.registry_ref}</td>
              </tr>
            ))
          )}
        </tbody>
      </table></div>
      <div className="table-wrap"><table className="capability-graph__edges" aria-label="Capability graph can-invoke edges">
        <thead>
          <tr>
            <th scope="col">From</th>
            <th scope="col">Relation</th>
            <th scope="col">To</th>
          </tr>
        </thead>
        <tbody>
          {edges.length === 0 ? (
            <tr>
              <td colSpan={3} className="capability-graph__empty">
                No can-invoke edges yet.
              </td>
            </tr>
          ) : (
            edges.map((edge, index) => (
              <tr key={`${edge.from}->${edge.to}`} data-from={edge.from} data-to={edge.to} data-index={index}>
                <td>{nodeLabel(nodes, edge.from)}</td>
                <td>
                  <span className="relation-badge" data-relation={edge.relation}>
                    {edge.relation}
                  </span>
                </td>
                <td>{nodeLabel(nodes, edge.to)}</td>
              </tr>
            ))
          )}
        </tbody>
      </table></div>
    </div>
  );
}
