// The capability graph wire parser and fetcher, moved out of app/agents/graph/page.tsx (a Next page
// file may export only page symbols, so the production build failed its type check).
import { serverTransport } from '../api/transport';
import type { CapabilityEdgeV1, CapabilityGraphV1, CapabilityNodeV1, NodeKind } from '../../components/agents/CapabilityGraph';

const NODE_KINDS: readonly NodeKind[] = ['agent', 'tool', 'delegation'];

function isNodeKind(value: unknown): value is NodeKind {
  return typeof value === 'string' && (NODE_KINDS as readonly string[]).includes(value);
}

/**
 * Parses and validates one wire node. Presence-checked: a missing/null/wrong-typed field, an
 * empty id/registry_ref, or a kind outside the closed agent|tool|delegation vocabulary makes
 * the whole node (and therefore, below, the whole graph) untrusted -- never silently dropped
 * or zero-valued into a partially-rendered graph.
 */
function parseNode(raw: unknown): CapabilityNodeV1 | null {
  if (!raw || typeof raw !== 'object') return null;
  const { id, kind, registry_ref: registryRef } = raw as Record<string, unknown>;
  if (typeof id !== 'string' || id === '' || typeof registryRef !== 'string' || registryRef === '' || !isNodeKind(kind)) return null;
  return { id, kind, registry_ref: registryRef };
}

/** Parses and validates one wire edge; relation must be exactly 'can-invoke'. */
function parseEdge(raw: unknown): CapabilityEdgeV1 | null {
  if (!raw || typeof raw !== 'object') return null;
  const { from, to, relation } = raw as Record<string, unknown>;
  if (typeof from !== 'string' || from === '' || typeof to !== 'string' || to === '' || relation !== 'can-invoke') return null;
  return { from, to, relation: 'can-invoke' };
}

/**
 * Parses and validates the whole wire response into a CapabilityGraphV1, or returns null for
 * anything that does not fully conform: an unparseable node/edge (see parseNode/parseEdge), a
 * duplicate node id, or a dangling edge (from/to naming no node in the same response). This
 * is the client-side mirror of internal/modules/governance/graph.Validate -- the server
 * already enforces the registered-only, can-invoke-only contract, but this page never trusts
 * a wire payload on its own and fails closed (renders nothing) rather than ever risk
 * rendering a malformed or partial graph.
 */
export function parseCapabilityGraph(body: unknown): CapabilityGraphV1 | null {
  if (!body || typeof body !== 'object') return null;
  const { nodes: rawNodes, edges: rawEdges } = body as Record<string, unknown>;
  if (!Array.isArray(rawNodes) || !Array.isArray(rawEdges)) return null;

  const nodes: CapabilityNodeV1[] = [];
  const seenIDs = new Set<string>();
  for (const rawNode of rawNodes) {
    const node = parseNode(rawNode);
    if (!node || seenIDs.has(node.id)) return null;
    seenIDs.add(node.id);
    nodes.push(node);
  }

  const edges: CapabilityEdgeV1[] = [];
  for (const rawEdge of rawEdges) {
    const edge = parseEdge(rawEdge);
    if (!edge || !seenIDs.has(edge.from) || !seenIDs.has(edge.to)) return null;
    edges.push(edge);
  }

  return { nodes, edges };
}

export type CapabilityGraphResult =
  | { status: 'ok'; graph: CapabilityGraphV1 }
  | { status: 'unauthorized' }
  | { status: 'not_entitled' }
  | { status: 'forbidden' }
  | { status: 'unavailable' };

// Not exercised against a live endpoint by unit/e2e tests (recorded fixture only, same
// pattern as ui/lib/api/agents.ts fetchInventory): the AGP capability-graph HTTP API is not
// mounted in control-api yet (see internal/modules/governance/graph/http.go doc). This
// naturally resolves 'not_entitled' against any real control-api instance today (an
// unmounted route 404s exactly like a disabled pack), recorded in evidence blocked_by.
export async function fetchCapabilityGraph(): Promise<CapabilityGraphResult> {
  const transport = await serverTransport('auditor');
  if (transport.status !== 'ok') return transport;
  try {
    const response = await fetch(transport.base + '/v1/agents/capability-graph', { cache: 'no-store', headers: transport.headers });
    if (response.status === 401) return { status: 'unauthorized' };
    // Disabled packs and an unmounted route are indistinguishable 404s (P0 pack contract).
    if (response.status === 404) return { status: 'not_entitled' };
    // a role without agent.manage is refused (403); that is not an outage.
    if (response.status === 403) return { status: 'forbidden' };
    if (!response.ok) return { status: 'unavailable' };
    const graph = parseCapabilityGraph(await response.json());
    if (!graph) return { status: 'unavailable' };
    return { status: 'ok', graph };
  } catch {
    return { status: 'unavailable' };
  }
}
