import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import SetupIncomplete from '../../app/setup-incomplete/page';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

async function page(state: string, status = 200) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const paths: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    paths.push(new URL(url).pathname);
    return Response.json({ state, checks: [
      { check: 'issuer_discovery', status: 'failing', remedy: 'Check issuer' },
      { check: 'groups_claim', status: 'ok', remedy: 'Check claim' },
      { check: 'bootstrap_group', status: 'failing', remedy: 'Check admin' },
      { check: 'scim_sync', status: 'unknown', remedy: 'Check sync' },
    ] }, { status });
  });
  const html = render(await SetupIncomplete());
  expect(paths).toEqual(['/auth/setup-status']);
  return html;
}

test('setup-incomplete page shows the failing check and remedy and nothing else', async () => {
  const html = await page('incomplete');
  for (const text of ['Setup is not complete', 'Identity provider discovery', 'Check issuer', 'Bootstrap admin group', 'Check admin']) expect(html).toContain(text);
  for (const text of ['Groups claim', 'Check claim', 'SCIM sync', 'Check sync', 'ag-shell', '<nav']) expect(html).not.toContain(text);
});

test('setup-status without checks shows retry', async () => {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  for (const response of [Response.json({ state: 'incomplete' }), new Response(null)]) {
    vi.stubGlobal('fetch', async () => response);
    const html = await SetupIncomplete().then(node => render(node), (error: Error) => error.message);
    expect(html).toContain('Something went wrong');
    expect(html).toContain('href="/setup-incomplete"');
  }
});

test('a failing check with an unknown name is left out', async () => {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('fetch', async () => Response.json({ state: 'incomplete', checks: [
    { check: 'new_check', status: 'failing', remedy: 'Unknown remedy' },
    { check: 'groups_claim', status: 'failing', remedy: 'Check claim' },
  ] }));
  const html = render(await SetupIncomplete());
  expect(html).toContain('Check claim');
  expect(html).not.toContain('new_check');
  expect(html).not.toContain('Unknown remedy');
});

test('setup-incomplete always offers Check again and Sign in', async () => {
  const incomplete = await page('incomplete');
  for (const html of [incomplete, await page('ok', 503)]) {
    expect(html).toContain('href="/setup-incomplete">Check again</a>');
    expect(html).toContain('href="/auth/login?return=%2F">Sign in</a>');
  }
  expect(incomplete).toContain('A fix can take up to a minute to show.');
});

test('setup-incomplete page offers sign-in or retry', async () => {
  const html = await page('ok');
  expect(html).toContain('Setup is complete');
  expect(html).toContain('href="/auth/login?return=%2F"');
  expect(await page('ok', 503)).toContain('Something went wrong');
});

test('the unreadable setup page offers no Try again', async () => {
  const unavailable = await page('ok', 503);
  expect(unavailable).toContain('Something went wrong');
  expect(unavailable).not.toContain('>Try again</a>');
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('fetch', async () => Response.json({ state: 'incomplete' }));
  const unchecked = render(await SetupIncomplete());
  expect(unchecked).toContain('Something went wrong');
  expect(unchecked).not.toContain('>Try again</a>');
});
