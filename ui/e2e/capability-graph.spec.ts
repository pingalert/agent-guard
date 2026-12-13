import { test, expect } from '@playwright/test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { CapabilityGraph } from '../components/agents/CapabilityGraph';
import { parseCapabilityGraph } from '../lib/agents/capability-graph';
import rawFixtures from './fixtures/capability-graph.json';

interface GraphFixture {
  name: string;
  raw: unknown;
  expect_parsed: boolean;
  expected_node_count?: number;
  expected_edge_count?: number;
}

const fixtures = rawFixtures as GraphFixture[];

// registered-only capability graph. Fixture-driven rendering assertions
// use recorded fixtures only (same pattern as ui/e2e/inventory.spec.ts) -- the AGP
// capability-graph HTTP API is not mounted in control-api yet (see
// internal/modules/governance/graph/http.go doc), so these never hit a live registry
// endpoint. Only the final pack-off test below exercises the real running app/control-api
// pair from ui/playwright.config.ts's webServer.
const FORBIDDEN = ['hosted control', 'copilot control', 'copilot mediation', 'agentforce control'];

test.describe('capability graph renders registered-only fixtures honestly', () => {
  const hostedAttached = fixtures.find((f) => f.name === 'hosted_and_attached_registered_render')!;

  test('renders every node and can-invoke edge from the hosted/attached fixture, with no forbidden wording', async ({ page }) => {
    const graph = parseCapabilityGraph(hostedAttached.raw)!;
    const html = renderToStaticMarkup(createElement(CapabilityGraph, { graph }));
    await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

    const bodyText = ((await page.textContent('body')) ?? '').toLowerCase();
    for (const phrase of FORBIDDEN) expect(bodyText).not.toContain(phrase);

    for (const node of graph.nodes) {
      await expect(page.locator(`[data-node-id="${node.id}"]`)).toHaveCount(1);
    }
    await expect(page.locator('tr[data-from][data-to]')).toHaveCount(graph.edges.length);
    await expect(page.locator('.relation-badge')).toHaveCount(graph.edges.length);
    for (const badge of await page.locator('.relation-badge').all()) {
      await expect(badge).toHaveAttribute('data-relation', 'can-invoke');
    }
  });

  test('renders an honest empty state for an empty graph', async ({ page }) => {
    const empty = fixtures.find((f) => f.name === 'empty_graph_renders_empty_state')!;
    const graph = parseCapabilityGraph(empty.raw)!;
    const html = renderToStaticMarkup(createElement(CapabilityGraph, { graph }));
    await page.setContent(`<!doctype html><html><body>${html}</body></html>`);
    await expect(page.locator('.capability-graph__empty')).toHaveCount(2); // nodes table + edges table
    await expect(page.locator('tr[data-node-id]')).toHaveCount(0);
  });

  for (const fixture of fixtures.filter((f) => !f.expect_parsed)) {
    test(`rejects ${fixture.name}: parseCapabilityGraph returns null, nothing to render`, () => {
      expect(parseCapabilityGraph(fixture.raw)).toBeNull();
    });
  }
});

// pack-off: agp.graph is not entitled (the capability-graph route is not
// mounted in this control-api build -- see ui/app/agents/graph/page.tsx module doc), so
// fetchCapabilityGraph() resolves 'not_entitled' and the page calls notFound(). Unlike
// ui/app/agents/inventory/page.tsx, this route's exact scope adds no loading.tsx
// sibling, so Next.js does not auto-wrap it in a streaming Suspense boundary: the async
// component (including notFound()) resolves fully before any response is sent, so the real
// HTTP status is achievable and asserted directly below.
test('pack-off: /agents/graph shows no graph data and returns a real 404 when agp.graph is not entitled', async ({ page, request }) => {
  const response = await request.get('/agents/graph');
  expect(response.status()).toBe(404);
  expect(response.headers()['set-cookie']).toBeUndefined();
  const rawBody = await response.text();
  expect(rawBody).not.toContain('capability-graph__nodes');
  expect(rawBody).not.toContain('can-invoke');

  await page.goto('/agents/graph');
  await expect(page.getByText(/This page could not be found/)).toBeVisible();
  await expect(page.locator('table.capability-graph__nodes')).toHaveCount(0);
  expect(await page.locator('meta[name="robots"][content="noindex"]').count()).toBeGreaterThan(0);
});
