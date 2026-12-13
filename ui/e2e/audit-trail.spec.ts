import { test, expect } from '@playwright/test';

// lineage UI. Runs against the playwright.config.ts web servers: a local
// mock-auth control API with the audit-trail pack off (no CONTROL_API_AUDIT_TRAIL), so the
// public trail route is an unrouted 404. The populated trail (events, hash-chain proof,
// archive segment links) is proven against a running control API with Postgres by
// TestRunningControlAPIInstallsTrailRouteAndPrivilegedReadAlert.

const agent = '01999999-0000-7000-8000-00000000a0a1';

test('trail page renders the bounded query form', async ({ page }) => {
  await page.goto('/audit/trail');
  await expect(page.getByRole('heading', { name: /Evidence/ })).toBeVisible();
  await expect(page.getByRole('form', { name: 'Trail query' })).toBeVisible();
  await expect(page.getByText(/limited to 30 days/)).toBeVisible();
});

test('a window wider than 30 days is refused before any request', async ({ page }) => {
  await page.goto(`/audit/trail?agent=${agent}&from=2026-08-01T00:00:00Z&to=2026-09-15T00:00:00Z`);
  await expect(page.getByRole('alert').filter({ hasText: 'Invalid window' })).toContainText('The trail window is limited to 30 days.');
  await expect(page.getByTestId('evidence-link')).toHaveCount(0);
});

test('a malformed agent id is refused', async ({ page }) => {
  await page.goto('/audit/trail?agent=not-an-agent&from=2026-09-01T00:00:00Z&to=2026-09-02T00:00:00Z');
  await expect(page.getByRole('alert').filter({ hasText: 'Invalid window' })).toContainText('Enter an agent ID');
});

test('pack off: the trail is not found and nothing leaks', async ({ page }) => {
  const to = new Date();
  const from = new Date(to.getTime() - 24 * 60 * 60 * 1000);
  await page.goto(`/audit/trail?agent=${agent}&from=${from.toISOString()}&to=${to.toISOString()}`);
  await expect(page.getByRole('alert').filter({ hasText: 'No evidence trail found' })).toBeVisible();
  await expect(page.getByText('Trail unavailable')).toHaveCount(0);
  await expect(page.getByRole('list', { name: 'Trail events' })).toHaveCount(0);
  await expect.poll(() => page.evaluate(() => localStorage.length)).toBe(0);
});
