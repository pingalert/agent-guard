import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { defineCall, edition, logout } from '../../lib/api/calls';
import { request } from '../../lib/api/request';

const jar = new Map<string, string>();
vi.mock('next/headers', () => ({ cookies: async () => ({
  get: (name: string) => jar.has(name) ? { value: jar.get(name) } : undefined,
}) }));
const get = vi.fn<typeof fetch>();
beforeEach(() => {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('fetch', get.mockImplementation(async () => Response.json({})));
});
afterEach(() => {
  jar.clear();
  get.mockReset();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

test('forwards the session cookie', async () => {
  jar.set('ag_session', 's1').set('ag_csrf', 'c1').set('other', 'x');
  await request(edition, {});
  expect(get.mock.calls[0][1]?.headers).toEqual({ Accept: 'application/json', Cookie: 'ag_session=s1' });
});

test('sends X-AG-Passive only when passive', async () => {
  await request(edition, {});
  await request(edition, {}, { passive: true });
  expect(get.mock.calls[0][1]?.headers).toEqual({ Accept: 'application/json' });
  expect(get.mock.calls[1][1]?.headers).toHaveProperty('X-AG-Passive', '1');
});

test('uses no-store', async () => {
  await request(edition, {}, { query: { q: 'a/b' } });
  expect(get).toHaveBeenCalledWith('http://control-api:8080/v1/edition?q=a%2Fb', expect.objectContaining({
    method: 'GET', cache: 'no-store', redirect: 'manual',
  }));
});

test('maps a network error to retry', async () => {
  get.mockRejectedValueOnce(new Error());
  expect(await request(edition, {})).toEqual({ kind: 'retry' });
  expect(get).toHaveBeenCalledTimes(1);
});

test('refuses a dot-segment path parameter without fetching', async () => {
  const item = defineCall<{ id?: string }, unknown>({ id: 'item', method: 'GET', path: '/items/{id}', fields: [] });
  for (const id of ['..', '.', '', undefined]) {
    expect(await request(item, { id })).toEqual({ kind: 'not_found' });
  }
  expect(get).not.toHaveBeenCalled();
  await request(item, { id: 'a/b' });
  expect(get.mock.calls[0][0]).toBe('http://control-api:8080/items/a%2Fb');
});

test('returns retry without fetching when the origin is unset', async () => {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', undefined);
  expect(await request(edition, {})).toEqual({ kind: 'retry' });
  expect(get).not.toHaveBeenCalled();
});

test('rejects writes', async () => {
  await expect(request(logout, {})).rejects.toThrow();
  expect(get).not.toHaveBeenCalled();
});
