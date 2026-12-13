import { test, expect } from '@playwright/test';

test('pack-off local preview provides login and empty shell but denies direct capability graph route', async ({ page, request }) => {
  await page.goto('/login');
  await expect(page.getByRole('heading', { name: /Enter the workspace/ })).toBeVisible();
  const callback = await request.get('/auth/callback', { maxRedirects: 0 });
  expect(callback.status()).toBe(307);
  const destination = new URL(callback.headers()['location']);
  expect(destination.pathname).toBe('/');
  expect(destination.hostname).toMatch(/^(localhost|127\.0\.0\.1)$/);
  expect(callback.headers()['set-cookie']).toBeUndefined();
  await page.getByRole('link', { name: /Continue to local preview/ }).click();
  await expect(page.getByRole('heading', { name: /Build with clear boundaries/ })).toBeVisible();
  await expect(page.getByText('No packs enabled', { exact: true })).toBeVisible();
  await expect(page.getByRole('navigation', { name: 'Product packs' }).getByRole('link', { name: 'Capability graph' })).toHaveCount(0);
  const response = await request.get('/agents/graph');
  expect(response.status()).toBe(404);
  expect(response.headers()['set-cookie']).toBeUndefined();
  await page.evaluate(() => {
    const link = document.createElement('a');
    link.href = '/agents/graph';
    link.textContent = 'Open disabled pack';
    document.body.append(link);
  });
  const [navigation] = await Promise.all([
    page.waitForResponse(result => result.url().endsWith('/agents/graph') && result.request().isNavigationRequest()),
    page.getByRole('link', { name: 'Open disabled pack' }).click(),
  ]);
  expect(navigation.status()).toBe(404);
  await expect(page).toHaveURL(/\/agents\/graph$/);
  await expect(page.getByText(/This page could not be found/)).toBeVisible();
  await expect.poll(() => page.evaluate(() => localStorage.length)).toBe(0);
});

test('production-mode Docker shell rejects enabled mock backend', async ({ page, request }) => {
  test.skip(!process.env.PRODUCTION_SMOKE_URL, 'Runs with the production-mode Docker smoke fixture');
  const origin = process.env.PRODUCTION_SMOKE_URL!;
  await page.goto(`${origin}/login`);
  await expect(page.getByRole('link', { name: /Continue to local preview/ })).toHaveCount(0);
  const callback = await request.get(`${origin}/auth/callback`, { maxRedirects: 0 });
  expect(callback.status()).toBe(307);
  expect(new URL(callback.headers()['location'], origin).pathname).toBe('/login');
  expect(callback.headers()['set-cookie']).toBeUndefined();
  const graph = await request.get(`${origin}/agents/graph`, { maxRedirects: 0 });
  expect(graph.status()).not.toBe(200);
  expect(new URL(graph.headers()['location'], origin).pathname).toBe('/login');
  await page.goto(`${origin}/agents/graph`);
  await expect(page).toHaveURL(/\/login$/);
});
