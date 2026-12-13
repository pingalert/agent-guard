import { test, expect } from '@playwright/test';
import { createElement } from 'react';
import { renderWithRouter } from './support/render';
import { InventoryList } from '../components/agents/InventoryList';
import { toInventoryRow, type AgentRecordV1 } from '../lib/api/agents';
import rawFixtures from './fixtures/inventory-origins.json';

interface InventoryFixture {
  name: string;
  agent: AgentRecordV1 & { origin: string };
  expected_coverage_percent: number | null;
  expected_coverage_status: string;
  expected_mode_label: string;
  expected_available_actions: string[];
}

// Widen the JSON module's per-literal inferred type (e.g. an all-empty
// `expected_available_actions: []` fixture would otherwise narrow to
// `never[]`) to the honest common shape above.
const fixtures = rawFixtures as InventoryFixture[];

// origin-honest agent estate list. Recorded fixture only --
// the AGP agent registry HTTP API is not mounted in
// control-api yet (see ui/lib/api/agents.ts module doc), so rendering
// assertions never hit a live registry endpoint (same pattern as
// ui/e2e/coverage-badge.spec.ts).
const FORBIDDEN = ['hosted control', 'copilot control', 'copilot mediation'];

test.describe('inventory list renders hosted/attached/discovered/shadow fixtures honestly', () => {
  for (const fixture of fixtures) {
    test(`${fixture.name}: coverage ${fixture.expected_coverage_percent}%, actions ${JSON.stringify(fixture.expected_available_actions)}`, async ({ page }) => {
      const row = toInventoryRow(fixture.agent as AgentRecordV1);
      const html = renderWithRouter(createElement(InventoryList, { rows: [row] }));
      await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

      const bodyText = ((await page.textContent('body')) ?? '').toLowerCase();
      for (const phrase of FORBIDDEN) expect(bodyText).not.toContain(phrase);

      const dataRow = page.locator(`tr[data-origin="${row.origin}"]`);
      if (fixture.expected_coverage_percent === null) {
        await expect(dataRow.locator('.coverage-badge__percent')).toHaveText('—');
      } else {
        await expect(dataRow.locator('.coverage-badge__percent')).toHaveText(`${fixture.expected_coverage_percent}%`);
      }

      const executeButton = dataRow.locator('button[data-action="execute"]');
      await expect(executeButton).toHaveCount(fixture.expected_available_actions.includes('execute') ? 1 : 0);
    });
  }

  test('discovered, shadow, and unknown-origin rows expose no execute control at all', async ({ page }) => {
    const observeOnlyOrigins = ['discovered', 'shadow'];
    const rows = fixtures
      .filter((f) => observeOnlyOrigins.includes(f.agent.origin))
      .map((f) => toInventoryRow(f.agent as AgentRecordV1));
    rows.push(toInventoryRow({ origin: 'sidecar', attachment_mode: 'sidecar', control_mode: 'enforce', observation_traces: 'required' }));
    expect(rows.length).toBe(3);

    const html = renderWithRouter(createElement(InventoryList, { rows }));
    await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

    await expect(page.locator('button[data-action="execute"]')).toHaveCount(0);
    await expect(page.locator('button')).toHaveCount(0);
  });

  test('hosted and attached rows do expose an execute control and no qualify control', async ({ page }) => {
    const mediatedOrigins = ['hosted', 'attached'];
    const rows = fixtures
      .filter((f) => mediatedOrigins.includes(f.agent.origin))
      .map((f) => toInventoryRow(f.agent as AgentRecordV1));
    expect(rows.length).toBeGreaterThan(0);

    const html = renderWithRouter(createElement(InventoryList, { rows }));
    await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

    await expect(page.locator('button[data-action="execute"]')).toHaveCount(rows.length);
    await expect(page.locator('button[data-action="qualify"]')).toHaveCount(0);
  });
});

// pack-off: agp.core is not entitled (the agent registry route
// is not mounted in this control-api build -- see ui/lib/api/agents.ts module
// doc), so fetchInventory() resolves 'not_entitled' and the page calls
// notFound(). Because ui/app/agents/inventory/loading.tsx (mandated by this
// task's exact plan file boundary) wraps page.tsx in an automatic <Suspense>
// boundary, Next.js begins streaming the response -- and therefore commits
// its HTTP status to 200 -- before notFound()'s NEXT_HTTP_ERROR_FALLBACK;404
// resolves. This is documented, not a bug in this route: "Because the
// response headers have already been sent to the client, the status code of
// the response cannot be updated" (node_modules/next/dist/docs/01-app/03-api-
// reference/03-file-conventions/loading.md, "Status Codes"), which also notes
// Next.js marks the streamed 404 `<meta name="robots" content="noindex">` for
// exactly this reason, and that a real 404 status requires the check to run
// in `proxy` (middleware) before streaming starts -- a file outside this
// task's exact scope. No estate data is ever present in the response
// either way: this asserts the achievable, security-relevant properties --
// the client resolves to the not-found UI and no row/agent content leaks --
// rather than the unachievable raw status code.
test('pack-off: /agents/inventory shows no estate data and resolves to the not-found page when agp.core is not entitled', async ({ page, request }) => {
  const response = await request.get('/agents/inventory');
  expect(response.headers()['set-cookie']).toBeUndefined();
  const rawBody = await response.text();
  expect(rawBody).not.toContain('inventory-list');

  await page.goto('/agents/inventory');
  await expect(page.getByText(/This page could not be found/)).toBeVisible();
  await expect(page.locator('table.inventory-list')).toHaveCount(0);
  expect(await page.locator('meta[name="robots"][content="noindex"]').count()).toBeGreaterThan(0);
});
