import { test, expect, type BrowserContext, type Page } from '@playwright/test';

// live demo journeys (spec §8, decision 2026-10-07). Runs only with
// PLAYWRIGHT_LIVE=1 from playwright.live.config.ts against the compose stack: the session-mode
// demo UI at http://localhost:3000 (CONTROL_API_ORIGIN=http://control-api:8080, no APP_LOCAL_*)
// and the OIDC mock published as one issuer at http://oidc.localhost:18090/local, which browsers
// resolve to loopback, so the context needs no reroute. One browser context carries the session
// from L1 through L4.

test.describe.configure({ mode: 'serial' });

const LIVE = process.env.PLAYWRIGHT_LIVE === '1';
const BASE = process.env.PLAYWRIGHT_LIVE_URL ?? 'http://localhost:3000';
let context: BrowserContext;
let page: Page;

test.beforeAll(async ({ browser }) => {
  context = await browser.newContext({ baseURL: BASE });
  page = await context.newPage();
});

test.afterAll(async () => {
  await context?.close();
});

async function cookie(name: string) {
  return (await context.cookies(BASE)).find((c) => c.name === name);
}

test('L1 sign-in round trip through the OIDC mock', async () => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  await page.goto('/login');
  const signIn = page.getByRole('link', { name: /Sign in/ });
  await expect(signIn).toHaveAttribute('href', '/auth/login');
  await signIn.click();
  // The OIDC mock's login page (deploy/local/oidc-mock/login.html): one button per seeded user.
  // L2-L7 assume admin, so sign in as Avery Stone.
  await page.getByRole('button', { name: /Avery Stone/ }).click();
  await page.waitForURL((url) => url.origin === new URL(BASE).origin && url.pathname === '/');
  await expect(page.getByRole('heading', { name: /Build with clear boundaries/ })).toBeVisible();
  const session = await cookie('ag_session');
  const csrf = await cookie('ag_csrf');
  expect(session?.httpOnly).toBe(true);
  expect(session?.secure).toBe(true);
  expect(session?.domain).toBe('localhost');
  expect(csrf?.secure).toBe(true);
  expect(csrf?.domain).toBe('localhost');
});

test('L2 the shell lists the demo workspaces', async () => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  await page.goto('/');
  const nav = page.getByRole('navigation', { name: 'Product packs' });
  for (const name of ['Agent inventory', 'Approvals', 'Status', 'Kill switch']) {
    await expect(nav.getByRole('link', { name: new RegExp(`${name}$`) })).toBeVisible();
  }
});

test('L3 /v1 reaches the control API same-origin with the session', async () => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  const response = await page.request.get('/v1/agents');
  expect(response.status()).toBe(200);
  expect(response.headers()['content-type']).toContain('application/json');
  expect(Array.isArray((await response.json()).items)).toBe(true);
});

test('L4 the demo pages answer without not-found or a sign-in redirect', async () => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  for (const path of ['/agents/inventory', '/a2a', '/approvals', '/agents/graph']) {
    const response = await page.goto(path);
    expect(response?.status(), path).toBe(200);
    expect(new URL(page.url()).pathname, path).toBe(path);
    await expect(page.getByText(/This page could not be found/), path).toHaveCount(0);
  }
});
