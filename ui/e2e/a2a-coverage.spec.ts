import { test, expect } from '@playwright/test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { CoverageBadge } from '../components/a2a/CoverageBadge';
import { toA2ACoverage } from '../lib/api/a2a';
import fixtures from './fixtures/a2a-coverage.json';

// DoD "Coverage shown in UI": the A2A coverage badge renders
// the observe/enforce coverage of live peer calls from the recorded public
// A2A HTTP shape (GET /v1/a2a/coverage). The A2A API is not mounted in
// control-api by this change, so this never hits a live A2A endpoint.
for (const fixture of fixtures) {
  test(`${fixture.name}: A2A coverage badge shows ${fixture.expected_percent} (${fixture.expected_mode_label})`, async ({ page }) => {
    const html = renderToStaticMarkup(createElement(CoverageBadge, { coverage: toA2ACoverage(fixture.coverage) }));
    await page.setContent(`<!doctype html><html><body>${html}</body></html>`);
    const badge = page.locator('.a2a-coverage-badge');
    await expect(badge).toHaveCount(1);
    await expect(badge).toHaveAttribute('data-status', fixture.expected_status);
    await expect(badge.locator('.a2a-coverage-badge__percent')).toHaveText(fixture.expected_percent);
    await expect(badge.locator('[data-mode-label]')).toHaveAttribute('data-mode-label', fixture.expected_mode_label);
    await expect(badge.locator('.a2a-coverage-row')).toHaveCount(fixture.expected_rows);
    if (fixture.expected_status === 'partial') {
      await expect(badge.locator('[data-row-mode="enforce"]')).toHaveCount(1);
      await expect(badge.locator('[data-row-mode="observe"]')).toHaveCount(1);
    }
    if (fixture.expected_status === 'unknown') {
      await expect(badge).toContainText('Coverage unknown');
    }
  });
}

// pack-off: agp.a2a is not entitled (the A2A route is not mounted in this
// control-api build), so fetchA2ACoverage() resolves 'not_entitled' and the
// page calls notFound(). As documented in ui/e2e/inventory.spec.ts, the
// plan-mandated loading.tsx makes Next.js stream (status 200) before
// notFound() resolves; this asserts the achievable properties: the client
// resolves to the not-found UI and no coverage data leaks.
test('pack-off: /a2a shows no coverage data and resolves to the not-found page when agp.a2a is not entitled', async ({ page, request }) => {
  const response = await request.get('/a2a');
  expect(response.headers()['set-cookie']).toBeUndefined();
  const rawBody = await response.text();
  expect(rawBody).not.toContain('a2a-coverage-badge');

  await page.goto('/a2a');
  await expect(page.getByText(/This page could not be found/)).toBeVisible();
  await expect(page.locator('.a2a-coverage-badge')).toHaveCount(0);
  expect(await page.locator('meta[name="robots"][content="noindex"]').count()).toBeGreaterThan(0);
});
