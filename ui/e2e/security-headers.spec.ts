import { test, expect, type ConsoleMessage } from '@playwright/test';

// every page is served with the strict nonce CSP plus the static security headers, the
// browser applies it (Next.js scripts carry the request's nonce), and nothing on the page is
// refused by the policy. Runs against the real webServer (playwright.config.ts).
const PAGES = ['/', '/login', '/approvals/inbox', '/agents/inventory'];

for (const path of PAGES) {
  test(`${path}: strict CSP with a per-request nonce, static headers, no CSP violations`, async ({ page }) => {
    const violations: string[] = [];
    page.on('console', (message: ConsoleMessage) => {
      if (!/Content Security Policy|Refused to (load|execute|apply|connect|frame)/i.test(message.text())) return;
      // The webServer is a production build: no violation from any source is tolerated.
      violations.push(`${message.location().url}: ${message.text()}`);
    });
    const response = await page.goto(path);
    expect(response, path).not.toBeNull();
    const headers = response!.headers();
    const csp = headers['content-security-policy'];
    expect(csp, `${path} CSP`).toMatch(/^default-src 'self'; script-src 'self' 'nonce-[A-Za-z0-9+/=]+' 'strict-dynamic'; style-src 'self' 'nonce-[A-Za-z0-9+/=]+';/);
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toMatch(/unsafe|\*/);
    expect(headers['x-frame-options']).toBe('DENY');
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['referrer-policy']).toBe('same-origin');

    await page.waitForLoadState('load');
    await page.waitForFunction(() => 'next' in window); // hydrated runtime (some pages poll, so never networkidle)
    // Server-rendered HTML: every <script> tag carries that response's nonce. Scripts the Next runtime
    // inserts later are trusted through 'strict-dynamic'. No style="" attribute is rendered (the policy
    // would ignore it); CSSOM writes after mount are allowed.
    const raw = await page.request.get(path);
    const rawNonce = /'nonce-([A-Za-z0-9+/=]+)'/.exec(raw.headers()['content-security-policy'])![1];
    const html = await raw.text();
    const scripts = html.match(/<script\b[^>]*>/gi) ?? [];
    expect(scripts.length).toBeGreaterThan(0);
    for (const tag of scripts) expect(tag, tag).toContain(`nonce="${rawNonce}"`);
    expect(html).not.toMatch(/<[a-z][^>]*\sstyle="/i);
    expect(violations, violations.join('\n')).toEqual([]);
  });
}

test('a second request gets a different nonce', async ({ request }) => {
  const a = (await request.get('/login')).headers()['content-security-policy'];
  const b = (await request.get('/login')).headers()['content-security-policy'];
  expect(a).toBeTruthy();
  expect(a).not.toBe(b);
});

test('static build assets carry nosniff and the anti-framing header', async ({ page }) => {
  const assets: string[] = [];
  page.on('response', (r) => { if (r.url().includes('/_next/static/')) assets.push(r.url()); });
  await page.goto('/login');
  await page.waitForLoadState('load');
    await page.waitForFunction(() => 'next' in window); // hydrated runtime (some pages poll, so never networkidle)
  expect(assets.length).toBeGreaterThan(0);
  const r = await page.request.get(assets[0]);
  expect(r.headers()['x-content-type-options']).toBe('nosniff');
  expect(r.headers()['x-frame-options']).toBe('DENY');
});
