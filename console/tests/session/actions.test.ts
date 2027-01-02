import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { pollSession, staySignedIn } from '../../lib/session/actions';

const jar = new Map<string, string>();
vi.mock('next/headers', () => ({ cookies: async () => ({
  get: (name: string) => jar.has(name) ? { value: jar.get(name) } : undefined,
}) }));
const get = vi.fn<typeof fetch>();
const times = { idleExpiresAt: '2026-12-01T10:02:00Z', absoluteExpiresAt: '2026-12-01T22:00:00Z' };
const headers = { Accept: 'application/json', Cookie: 'ag_session=s1' };

beforeEach(() => {
  jar.set('ag_session', 's1');
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('fetch', get.mockImplementation(async () => Response.json({
    principal_id: 'p1', display_name: '', role: '', capabilities: [], tenant_id: 't1', bootstrap_admin: false,
    idle_expires_at: times.idleExpiresAt, absolute_expires_at: times.absoluteExpiresAt,
  })));
});
afterEach(() => {
  jar.clear();
  get.mockReset();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

test('stay signed in makes a non-passive call', async () => {
  expect(await staySignedIn()).toStrictEqual(times);
  expect(get.mock.calls[0][0]).toBe('http://control-api:8080/auth/session');
  expect(get.mock.calls[0][1]?.headers).toStrictEqual(headers);
});

test('polls send X-AG-Passive', async () => {
  expect(await pollSession()).toStrictEqual(times);
  expect(get.mock.calls[0][1]?.headers).toStrictEqual({ ...headers, 'X-AG-Passive': '1' });
});

test('pollSession returns null on 401', async () => {
  get.mockResolvedValueOnce(new Response(null, { status: 401 }));
  expect(await pollSession()).toBeNull();
});
