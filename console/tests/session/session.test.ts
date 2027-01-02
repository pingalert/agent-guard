import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { can, getSession } from '../../lib/session/session';

const jar = new Map<string, string>();
vi.mock('next/headers', () => ({ cookies: async () => ({
  get: (name: string) => jar.has(name) ? { value: jar.get(name) } : undefined,
}) }));
const get = vi.fn<typeof fetch>();
const body = {
  principal_id: 'p1', display_name: 'Alex', role: 'admin', capabilities: ['agent.manage'],
  tenant_id: 't1', tenant_name: 'Example', bootstrap_admin: true, user_name: 'alex@example.org', groups: ['admins', 'sre'],
  idle_expires_at: '2026-12-01T10:02:00Z', absolute_expires_at: '2026-12-01T22:00:00Z',
};
const mapped = {
  principalId: 'p1', displayName: 'Alex', role: 'admin', capabilities: ['agent.manage'],
  tenantId: 't1', tenantName: 'Example', bootstrapAdmin: true, userName: 'alex@example.org', groups: ['admins', 'sre'],
  idleExpiresAt: body.idle_expires_at, absoluteExpiresAt: body.absolute_expires_at,
};

beforeEach(() => {
  jar.set('ag_session', 's1');
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('fetch', get);
});
afterEach(() => {
  jar.clear();
  get.mockReset();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

test('getSession maps the session body', async () => {
  get.mockResolvedValueOnce(Response.json({ ...body, extra: 'ignored' }));
  expect(await getSession()).toStrictEqual(mapped);
  for (const tenant_name of [undefined, '', 1]) {
    get.mockResolvedValueOnce(Response.json({ ...body, tenant_name }));
    expect(await getSession()).not.toHaveProperty('tenantName');
  }
});

test('getSession returns null on 401', async () => {
  get.mockResolvedValueOnce(new Response(null, { status: 401 }));
  expect(await getSession().catch((e: Error) => e.message)).toBeNull();
});

function rejection() {
  return getSession().then(() => 'resolved', (e: Error) => e.message);
}

test('getSession throws on other outcomes', async () => {
  for (const status of [403, 404, 500, 400, 409]) {
    get.mockResolvedValueOnce(Response.json({ message: 'SECRET-TEXT' }, { status }));
    expect(await rejection()).toBe('session unavailable');
  }
  get.mockRejectedValueOnce(new Error('SECRET-TEXT'));
  expect(await rejection()).toBe('session unavailable');
});

test('getSession throws on a malformed body', async () => {
  for (const overrides of [{ principal_id: undefined }, { principal_id: '' }, { tenant_id: '' },
    { role: false }, { display_name: null }, { idle_expires_at: 'soon' }, { absolute_expires_at: 0 },
    { absolute_expires_at: 'soon' }, { capabilities: 'a.b' }]) {
    get.mockResolvedValueOnce(Response.json({ ...body, ...overrides }));
    expect(await rejection()).toBe('session unavailable');
  }
  get.mockResolvedValueOnce(Response.json(null));
  expect(await rejection()).toBe('session unavailable');
});

test('getSession keeps only string capabilities', async () => {
  get.mockResolvedValueOnce(Response.json({ ...body, capabilities: [1, 'a.b', null, {}, 'c.d'] }));
  expect((await getSession())?.capabilities).toEqual(['a.b', 'c.d']);
});

test('getSession reads bootstrap_admin only when true', async () => {
  for (const bootstrap_admin of ['true', true]) {
    get.mockResolvedValueOnce(Response.json({ ...body, bootstrap_admin }));
    expect((await getSession())?.bootstrapAdmin).toBe(bootstrap_admin === true);
  }
});

test('getSession reads user_name and groups', async () => {
  get.mockResolvedValueOnce(Response.json(body));
  const read = await getSession();
  expect(read?.userName).toBe('alex@example.org');
  expect(read?.groups).toEqual(['admins', 'sre']);
  // A missing or hostile claim never throws, never grants anything, and keeps only text entries.
  const hostile = [
    { groups: undefined }, { groups: null }, { groups: 'admins' }, { groups: { 0: 'admins', length: 1 } },
    { groups: [1, null, {}, ['admins'], 'ops', '__proto__'] }, { user_name: 7 }, { user_name: '' }, { user_name: ['alex'] },
  ];
  const expected = [[], [], [], [], ['ops', '__proto__'], ['admins', 'sre'], ['admins', 'sre'], ['admins', 'sre']];
  for (const [n, overrides] of hostile.entries()) {
    get.mockResolvedValueOnce(Response.json({ ...body, bootstrap_admin: false, ...overrides }));
    const session = await getSession();
    expect(session?.groups).toEqual(expected[n]);
    expect(session?.bootstrapAdmin).toBe(false);
    if ('user_name' in overrides) expect(session).not.toHaveProperty('userName');
  }
  get.mockResolvedValueOnce(new Response('{"__proto__": {"bootstrapAdmin": true}, "principal_id": "p1", "tenant_id": "t1", ' +
    '"role": "", "display_name": "", "capabilities": [], "groups": ["__proto__"], "idle_expires_at": "2026-12-01T10:02:00Z", ' +
    '"absolute_expires_at": "2026-12-01T22:00:00Z"}', { headers: { 'Content-Type': 'application/json' } }));
  const polluted = await getSession();
  expect(polluted?.bootstrapAdmin).toBe(false);
  expect(polluted?.groups).toEqual(['__proto__']);
  expect(({} as Record<string, unknown>).bootstrapAdmin).toBeUndefined();
});

test('can checks the capability list', () => {
  expect(can(mapped, 'agent.manage')).toBe(true);
  for (const name of ['agent', 'AGENT.MANAGE', 'agent.manage.x', '']) expect(can(mapped, name)).toBe(false);
  expect(can({ ...mapped, capabilities: ['', '*'] }, '')).toBe(false);
  expect(can({ ...mapped, capabilities: ['*'] }, 'agent.manage')).toBe(false);
});
