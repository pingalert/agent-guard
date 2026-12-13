import { test, type Browser } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import path from 'node:path';

// screenshots for visual review (not QA). Runs only with PLAYWRIGHT_LIVE=1 from
// playwright.live.config.ts against the compose stack (http://localhost:3000). For each seeded
// user it signs in through the OIDC mock's login page (one button per user) and saves a
// full-page screenshot of every route to e2e/screenshots/<user>/<route>.png (gitignored).
// SCREENSHOT_USERS (comma-separated keys) narrows the users; SCREENSHOT_WIDTH sets the viewport
// width (default 1440; 390 for a phone-width pass); SCREENSHOT_SCHEME (light | dark, default light)
// sets the color scheme, and a dark pass adds -dark to the folder. Each user's folder also gets
// signin.png, the OIDC mock's login page before the button is clicked.

const LIVE = process.env.PLAYWRIGHT_LIVE === '1';
const BASE = process.env.PLAYWRIGHT_LIVE_URL ?? 'http://localhost:3000';
const WIDTH = Number(process.env.SCREENSHOT_WIDTH ?? '1440') || 1440;
const SCHEME: 'light' | 'dark' = process.env.SCREENSHOT_SCHEME === 'dark' ? 'dark' : 'light';

// Button names on deploy/local/oidc-mock/login.html.
const USERS: Readonly<Record<string, RegExp>> = {
  avery: /^Avery Stone/, priya: /^Priya Nair/, olivia: /^Olivia Park/, sam: /^Sam Okafor/, jordan: /^Jordan Vale/, taylor: /^Taylor Reed/,
};

const ROUTES = ['/', '/agents/inventory',
  '/agents/graph', '/a2a', '/approvals', '/approvals/inbox', '/audit/trail', '/operator/kill', '/status',
  // the governance (AGP) pages.
  '/governance/change-requests', '/governance/risk-context',
  '/agents/delegations', '/agents/peer-calls', '/agents/tools', '/agents/data-planes', '/marketplace', '/approvals?state=approved'];

const OUT = path.resolve(__dirname, 'screenshots');
const selected = (process.env.SCREENSHOT_USERS ?? Object.keys(USERS).join(',')).split(',').map((u) => u.trim()).filter((u) => u in USERS);

function fileName(route: string): string {
  return route === '/' ? 'home' : route.slice(1).replaceAll('/', '_').replace(/[?=&]/g, '_');
}

async function shoot(browser: Browser, user: string) {
  const context = await browser.newContext({ baseURL: BASE, viewport: { width: WIDTH, height: 900 }, colorScheme: SCHEME });
  const page = await context.newPage();
  try {
    await page.goto('/login');
    await page.getByRole('link', { name: /Sign in/ }).click();
    const button = page.getByRole('button', { name: USERS[user] });
    if (await button.count() === 0) { test.info().annotations.push({ type: 'skipped-user', description: `${user}: no login button` }); return; }
    const dir = path.join(OUT, (WIDTH === 1440 ? user : `${user}-${WIDTH}`) + (SCHEME === 'dark' ? '-dark' : ''));
    mkdirSync(dir, { recursive: true });
    await page.screenshot({ path: path.join(dir, 'signin.png'), fullPage: true });
    await button.first().click();
    await page.waitForURL((url) => url.origin === new URL(BASE).origin && url.pathname === '/');
    for (const route of ROUTES) {
      await page.goto(route);
      // Client components load in the browser; give them a moment past network idle.
      await page.waitForLoadState('networkidle', { timeout: 8_000 }).catch(() => undefined);
      await page.waitForTimeout(500);
      await page.screenshot({ path: path.join(dir, `${fileName(route)}.png`), fullPage: true });
    }
  } finally {
    await context.close();
  }
}

test.describe.configure({ mode: 'serial' });

for (const user of selected) {
  test(`screenshots as ${user}`, async ({ browser }) => {
    test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
    test.setTimeout(300_000);
    await shoot(browser, user);
  });
}
