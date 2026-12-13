import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { parseCapabilityGraph } from '../../lib/agents/capability-graph';
import { CapabilityGraph } from '../../components/agents/CapabilityGraph';
import rawFixtures from '../../e2e/fixtures/capability-graph.json';

interface GraphFixture {
  name: string;
  raw: unknown;
  expect_parsed: boolean;
  expected_node_count?: number;
  expected_edge_count?: number;
}

const fixtures = rawFixtures as GraphFixture[];

// registered-only capability graph. parseCapabilityGraph is the single
// choke point that turns an untrusted wire response into a CapabilityGraphV1 -- it is the
// client-side mirror of internal/modules/governance/graph.Validate. Every rejection case
// here proves the schema-closure guarantees the client can itself check (closed node-kind
// vocabulary, can-invoke-only relation, no dangling edge, no duplicate node id, no missing/
// empty required field): a graph that fails any of these is never rendered, not even
// partially. The server (internal/modules/governance/graph/service.go buildGraph) is the
// sole authority for excluding discovered/shadow agents and vendor-mediated tools in the
// first place -- this page never receives, and therefore never needs to re-derive, an agent
// origin or a tool's registration status.
describe('parseCapabilityGraph (schema guard, fixture-driven)', () => {
  for (const fixture of fixtures) {
    it(`${fixture.name}: expect_parsed=${fixture.expect_parsed}`, () => {
      const parsed = parseCapabilityGraph(fixture.raw);
      if (!fixture.expect_parsed) {
        expect(parsed).toBeNull();
        return;
      }
      expect(parsed).not.toBeNull();
      expect(parsed!.nodes).toHaveLength(fixture.expected_node_count ?? 0);
      expect(parsed!.edges).toHaveLength(fixture.expected_edge_count ?? 0);
    });
  }

  it('rejects a non-object body', () => {
    expect(parseCapabilityGraph(null)).toBeNull();
    expect(parseCapabilityGraph('a string')).toBeNull();
    expect(parseCapabilityGraph(42)).toBeNull();
  });

  it('rejects an edge whose relation is merely close to can-invoke (no case-folding, no trimming)', () => {
    const raw = {
      nodes: [
        { id: 'agent:a1', kind: 'agent', registry_ref: 'a1' },
        { id: 'tool:t1', kind: 'tool', registry_ref: 't1' },
      ],
      edges: [{ from: 'agent:a1', to: 'tool:t1', relation: 'Can-Invoke' }],
    };
    expect(parseCapabilityGraph(raw)).toBeNull();
  });
});

describe('CapabilityGraph renders exactly the parsed graph (fixture-driven)', () => {
  const hostedAttached = fixtures.find((f) => f.name === 'hosted_and_attached_registered_render')!;

  it('renders every registered node and can-invoke edge from the hosted/attached fixture', () => {
    const graph = parseCapabilityGraph(hostedAttached.raw)!;
    const html = renderToStaticMarkup(CapabilityGraph({ graph }));
    for (const node of graph.nodes) {
      expect(html).toContain(node.registry_ref);
    }
    expect((html.match(/data-relation="can-invoke"/g) ?? []).length).toBe(graph.edges.length);
  });

  it('never renders hosted-control or Copilot-mediation wording', () => {
    const graph = parseCapabilityGraph(hostedAttached.raw)!;
    const html = renderToStaticMarkup(CapabilityGraph({ graph })).toLowerCase();
    for (const phrase of ['hosted control', 'copilot control', 'copilot mediation', 'agentforce control']) {
      expect(html).not.toContain(phrase);
    }
  });

  it('renders an honest empty state for an empty graph, not a blank table', () => {
    const empty = fixtures.find((f) => f.name === 'empty_graph_renders_empty_state')!;
    const graph = parseCapabilityGraph(empty.raw)!;
    const html = renderToStaticMarkup(CapabilityGraph({ graph }));
    expect(html).toContain('capability-graph__empty');
  });

  it('only ever emits the three known node-kind badges', () => {
    const graph = parseCapabilityGraph(hostedAttached.raw)!;
    const html = renderToStaticMarkup(CapabilityGraph({ graph }));
    const kinds = [...html.matchAll(/data-kind="([^"]+)"/g)].map((m) => m[1]);
    for (const kind of kinds) {
      expect(['agent', 'tool', 'delegation']).toContain(kind);
    }
  });
});
