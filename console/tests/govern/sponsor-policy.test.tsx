import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import SponsorPolicyPage from '../../app/(console)/govern/sponsor-policy/page';
import { GRACE_TEXT, READ_ONLY_TEXT, graceHours, hoursText, saveSponsorPolicy, sponsorText } from '../../areas/govern/sponsor-policy';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: vi.fn() }) }));
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const at = '2026-12-31T10:00:00Z';
const future = '2099-01-01T00:00:00Z';
const ADMIN = ['agent.manage', 'agent.sponsor', 'directory.read'];
const error = { code: 'X', message: 'internal detail text', request_id: '', details: [] };
type Call = { method: string; path: string; key: string | null; body: unknown };
function api(opts: { capabilities?: string[]; packs?: string[]; policy?: unknown; put?: [number, unknown]; readStatus?: number } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, key: new Headers(init.headers).get('Idempotency-Key'), body: init.body });
    if (pathname === '/auth/session') return Response.json({ principal_id: 'me', tenant_id: 't', role: 'admin', display_name: 'Avery Stone',
      capabilities: opts.capabilities ?? ADMIN, idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.core']).map(pack_id => ({ pack_id, enabled: true })) });
    if (method === 'PUT') {
      const [status, body] = opts.put ?? [200, { grace_period_hours: 720, source: 'tenant', version: 4, updated_at: at }];
      return Response.json(body, { status });
    }
    if (opts.readStatus) return Response.json(error, { status: opts.readStatus });
    return Response.json(opts.policy ?? { grace_period_hours: 168, source: 'default' });
  });
  return calls;
}
const paths = (calls: Call[]) => calls.map(call => call.path).filter(path => path.startsWith('/v1/'));
const page = async () => render(await SponsorPolicyPage());

test('sponsor policy is read-only without agent.sponsor', async () => {
  const calls = api({ capabilities: ['agent.manage', 'directory.read'] });
  const html = await page();
  expect(paths(calls)).toEqual(['/v1/agent-sponsor-policy']);
  expect(html).toContain('<dt>Grace period</dt><dd>168 hours</dd>');
  expect(html).toContain('<dt>Source</dt><dd>Platform default</dd>');
  expect(html).toContain('<dt>Version</dt><dd>Never changed</dd>');
  expect(html).toContain('<dt>Last changed</dt><dd>Never changed</dd>');
  expect(html).toContain(GRACE_TEXT);
  expect(html).toContain(READ_ONLY_TEXT);
  expect(html).not.toContain('<form');
  api({ policy: { grace_period_hours: 1, source: 'tenant', version: 3, updated_at: at } });
  const editable = await page();
  expect(editable).toContain('<dt>Grace period</dt><dd>1 hour</dd>');
  expect(editable).toContain('<dt>Source</dt><dd>Set by your organisation</dd>');
  expect(editable).toContain('<dt>Version</dt><dd>3</dd>');
  expect(editable).toContain('name="grace_period_hours" value="1"');
  expect(editable).toContain('>Save grace period</button>');
  expect(editable).not.toContain(READ_ONLY_TEXT);
  expect(editable).not.toContain('style=');
  api({ put: [403, error] });
  const denied = await saveSponsorPolicy(24, 'k-1');
  expect(denied).toEqual({ kind: 'failed', outcome: { kind: 'forbidden' } });
  expect(sponsorText(denied)).toBe(READ_ONLY_TEXT);
  expect(hoursText(48)).toBe('48 hours');
});

test('grace hours outside 1-720 are refused before any request', async () => {
  const calls = api();
  for (const hours of [0, 721, -1, 1.5, Number.NaN]) expect(await saveSponsorPolicy(hours, 'k-1'), String(hours)).toEqual({ kind: 'invalid' });
  expect(paths(calls)).toEqual([]);
  for (const text of ['0', '721', '1.5', '', 'abc', '1000', '-5', '24 hours']) expect(graceHours(text), text).toBeNull();
  expect(graceHours(' 1 ')).toBe(1);
  expect(graceHours('720')).toBe(720);
  expect(graceHours('048')).toBe(48);
  expect(await saveSponsorPolicy(720, 'k-2')).toEqual({ kind: 'saved', policy: { grace_period_hours: 720, source: 'tenant', version: 4, updated_at: at } });
  expect(calls.filter(call => call.method === 'PUT')).toEqual([{ method: 'PUT', path: '/v1/agent-sponsor-policy', key: 'k-2', body: '{"grace_period_hours":720}' }]);
});

test('with agp.core off the sponsor policy page renders not found and makes no read', async () => {
  const off = api({ packs: [] });
  expect(await page()).toContain('Not found');
  expect(paths(off)).toEqual([]);
  const auditor = api({ capabilities: ['audit.read', 'directory.read'] });
  const denied = await page();
  expect(denied).toContain('<code class="ag-code">agent.manage</code>');
  expect(paths(auditor)).toEqual([]);
  api({ policy: { grace_period_hours: '168', source: 'default' } });
  expect(await page()).toContain('Something went wrong');
  api({ readStatus: 403 });
  const forbidden = await page();
  expect(forbidden).toContain('<code class="ag-code">agent.manage</code>');
  expect(forbidden).not.toContain('internal detail text');
});
