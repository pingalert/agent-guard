import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ConsoleLayout from '../../app/(console)/layout';
import { enabledPacks } from '../../lib/shell/reads';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ redirect: (url: string) => { throw new Error('REDIRECT ' + url); }, usePathname: () => '/' }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

function api(status: number, setup: string | number | null = 'ok', packs: unknown = [{ pack_id: 'agp.core', enabled: true }], edition = 'enterprise',
  features?: unknown) {
  const reads: string[] = [];
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const sessionHeaders: Headers[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    reads.push(new URL(url).pathname);
    switch (new URL(url).pathname) {
      case '/auth/session':
        sessionHeaders.push(new Headers(init.headers));
        return Response.json({ principal_id: 'p', tenant_id: 't', tenant_name: 'North', display_name: 'Sam',
        role: 'admin', capabilities: ['agent.manage', 'kill.manage', 'entitlement.manage', 'directory.read', 'audit.read',
          'policy.draft', 'approval.decide', 'riskcontext.approve', 'tool.register', 'a2a.grant', 'delegation.grant', 'marketplace.approve'],
        idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-02T00:00:00Z' }, { status });
      case '/auth/setup-status': return setup === null ? new Response(null) : Response.json({ state: setup }, { status: typeof setup === 'number' ? setup : 200 });
      case '/api/v1/packs': return Response.json({ packs });
      case '/v1/edition': return Response.json(features === undefined ? { edition } : { edition, features });
      default: return new Response(null, { status: 404 });
    }
  });
  return Object.assign(sessionHeaders, { reads });
}

function layout() {
  return ConsoleLayout({ children: 'Content' }).then(node => render(node), (error: Error) => error.message);
}

test('signed-out visit with setup incomplete goes to setup-incomplete', async () => {
  api(401, 'incomplete');
  expect(await layout()).toBe('REDIRECT /setup-incomplete');
});

test('signed-out visit with setup ok or unreadable signs in', async () => {
  for (const state of ['ok', 503]) {
    api(401, state);
    const html = await layout();
    expect(html).toContain('Signing you in');
    expect(html).toContain('href="/auth/login?return=%2F"');
  }
});

test('setup-status 200 with an empty body goes to sign-in', async () => {
  api(401, null);
  expect(await layout()).toContain('Signing you in');
});

test('an unknown edition shows no badge', async () => {
  api(200, 'ok', [], 'x');
  const html = await layout();
  expect(html).toContain('ag-shell');
  expect(html).not.toContain('ag-badge');
});

test("the layout's session read is not passive", async () => {
  const headers = api(200);
  await layout();
  expect(headers.map(h => h.get('X-AG-Passive'))).toEqual([null]);
});

test('a session outage shows retry without the shell', async () => {
  api(503);
  const html = await layout();
  expect(html).toContain('Something went wrong');
  expect(html).not.toContain('ag-shell');
});

test('the shell shows the rail top bar edition and user menu', async () => {
  api(200);
  const html = await layout();
  for (const text of ['ag-shell', 'Operate', 'Agents', 'Kill switch', 'Set up', 'North', 'Enterprise', 'Theme: System',
    'Sam', 'My account', 'aria-current="page">Home', 'Content']) expect(html).toContain(text);
  api(200, 'ok', [{ pack_id: 'agp.core', enabled: false }]);
  expect(await enabledPacks()).toEqual([]);
  api(200, 'ok', [{ pack_id: 'agp.core', enabled: true }, null]);
  expect(await enabledPacks()).toEqual([]);
});

test('the rail lists Compliance report only when the licence turns on signed evidence', async () => {
  const packs = ['agp.core', 'agp.policy', 'audit-trail'].map(pack_id => ({ pack_id, enabled: true }));
  const on = api(200, 'ok', packs, 'enterprise', [{ id: 'evidence.signed_packs', enabled: true }, { id: 'siem.sinks', enabled: false }]);
  const html = await layout();
  for (const text of ['Audit trail', 'Policy decisions', 'Compliance report', 'Verdict keys', 'Enterprise']) expect(html).toContain(text);
  expect(on.reads.filter(path => path === '/v1/edition')).toHaveLength(1);
  for (const features of [[{ id: 'evidence.signed_packs', enabled: false }], [{ id: 'evidence.signed_packs' }], 'x', undefined,
    [{ id: 'evidence.signed_packs', enabled: 'true' }], [{ id: 'evidence.signed_packs', enabled: 1 }]]) {
    api(200, 'ok', packs, 'enterprise', features);
    const off = await layout();
    expect(off).toContain('Policy decisions');
    expect(off).not.toContain('Compliance report');
  }
});
