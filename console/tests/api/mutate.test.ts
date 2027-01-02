import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { defineCall, edition, logout } from '../../lib/api/calls';
import { keyKeeper, mutate } from '../../lib/api/mutate';

const write = vi.fn<typeof fetch>();
beforeEach(() => {
  vi.stubGlobal('fetch', write.mockImplementation(async () => Response.json(null)));
  vi.stubGlobal('document', { cookie: 'ag_session=s1; ag_csrf=c1' });
});
afterEach(() => {
  write.mockReset();
  vi.unstubAllGlobals();
});

test('sends CSRF from the ag_csrf cookie', async () => {
  await mutate(logout, {}, undefined);
  expect(write).toHaveBeenCalledWith('/auth/logout', {
    method: 'POST', cache: 'no-store', credentials: 'same-origin', redirect: 'manual',
    headers: { Accept: 'application/json', 'X-CSRF-Token': 'c1', 'Idempotency-Key': expect.any(String) },
  });
});

test('rejects GET and unsafe paths and sends JSON without absent cookies', async () => {
  vi.stubGlobal('document', { cookie: 'not_ag_csrf=x' });
  const item = defineCall<{ id: string }, unknown>({ id: 'edit', method: 'PATCH', path: '/items/{id}', fields: [] });
  await expect(mutate(edition, {}, null)).rejects.toThrow();
  expect(await mutate(item, { id: '..' }, null)).toEqual({ kind: 'not_found' });
  expect(write).not.toHaveBeenCalled();
  await mutate(item, { id: '1' }, { value: true });
  expect(write).toHaveBeenCalledWith('/items/1', expect.objectContaining({
    method: 'PATCH', body: '{"value":true}',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'Idempotency-Key': expect.any(String) },
  }));
});

test('mutate does not retry when retry is false', async () => {
  write.mockRejectedValueOnce(new Error());
  expect(await mutate(logout, {}, undefined, { retry: false }).catch(error => error)).toStrictEqual({ kind: 'retry' });
  expect(write).toHaveBeenCalledTimes(1);
});

test('mutate does not follow a redirect', async () => {
  write.mockResolvedValueOnce(Object.defineProperty(new Response(null, { status: 200 }), 'type', { value: 'opaqueredirect' }));
  const outcome = await mutate(logout, {}, undefined).catch(error => error);
  expect(write.mock.calls[0]?.[1]?.redirect).toBe('manual');
  expect(outcome).toStrictEqual({ kind: 'retry' });
  expect(write).toHaveBeenCalledTimes(1);
});

test('mutate sends the given key on both attempts', async () => {
  write.mockRejectedValueOnce(new Error());
  expect(await mutate(logout, {}, undefined, { idempotencyKey: 'key-1' })).toEqual({ kind: 'ok', data: null });
  expect(write.mock.calls.map(([, opts]) => new Headers(opts?.headers).get('Idempotency-Key'))).toEqual(['key-1', 'key-1']);
});

test('mutate sends If-Match', async () => {
  await mutate(logout, {}, undefined, { ifMatch: '7' });
  await mutate(logout, {}, undefined);
  expect(write.mock.calls.map(([, opts]) => new Headers(opts?.headers).get('If-Match'))).toEqual(['7', null]);
});

test('keyKeeper keeps the key for an equal body and changes it for another', () => {
  const keep = keyKeeper();
  const body = { scope: 'agent', reason: 'x' };
  const key = keep(body);
  expect(key).toMatch(/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/);
  expect(keep({ ...body })).toBe(key);
  expect(keyKeeper()(body)).not.toBe(key);
  const second = keep({ scope: 'agent', reason: 'y' });
  expect(second).not.toBe(key);
  expect([key, second]).not.toContain(keep(body));
  expect(keep(undefined)).toBe(keep(undefined));
});

test('new Idempotency-Key per attempt', async () => {
  write.mockRejectedValueOnce(new Error());
  await mutate(logout, {}, undefined);
  const keys = write.mock.calls.map(([, opts]) => new Headers(opts?.headers).get('Idempotency-Key'));
  expect(keys).toHaveLength(2);
  for (const key of keys) expect(key).toMatch(/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/);
  expect(keys[0]).not.toBe(keys[1]);
});

test('retries once on a network error with a new key', async () => {
  write.mockRejectedValueOnce(new Error());
  expect(await mutate(logout, {}, undefined)).toEqual({ kind: 'ok', data: null });
  expect(write).toHaveBeenCalledTimes(2);
});

test('gives up after a second network error', async () => {
  write.mockRejectedValue(new Error());
  expect(await mutate(logout, {}, undefined)).toEqual({ kind: 'retry' });
  expect(write).toHaveBeenCalledTimes(2);
});

for (const [status, kind] of [[401, 'unauthenticated'], [409, 'conflict'], [500, 'retry']] as const) {
  test(`does not retry after a ${status}`, async () => {
    write.mockResolvedValueOnce(new Response(null, { status }));
    expect(await mutate(logout, {}, undefined)).toEqual({ kind });
    expect(write).toHaveBeenCalledTimes(1);
  });
}

test('mutate sends rawBody unchanged and refuses rawBody with a body', async () => {
  const raw = defineCall<Record<string, never>, unknown>({ id: 'raw', method: 'POST', path: '/raw', fields: [] });
  const text = '{"name":"caf\\u00e9","count":1.0}\n';
  write.mockRejectedValueOnce(new Error());
  expect(await mutate(raw, {}, undefined, { rawBody: text })).toEqual({ kind: 'ok', data: null });
  expect(write).toHaveBeenCalledTimes(2);
  for (const [, init] of write.mock.calls) {
    expect(init?.body).toBe(text);
    expect(new Headers(init?.headers).get('Content-Type')).toBe('application/json');
  }
  write.mockClear();
  await expect(mutate(raw, {}, { name: 'x' }, { rawBody: text })).rejects.toThrow('mutate refuses rawBody with a body');
  await expect(mutate(raw, {}, null, { rawBody: text })).rejects.toThrow('mutate refuses rawBody with a body');
  expect(write).not.toHaveBeenCalled();
  await mutate(raw, {}, { name: 'x' });
  expect(write.mock.calls[0]?.[1]?.body).toBe('{"name":"x"}');
});

test('mutate sends a query and keeps it on the retry with the same key', async () => {
  const replay = defineCall<{ id: string }, unknown>({ id: 'replay', method: 'POST', path: '/subscriptions/{id}/replay', fields: [] });
  write.mockRejectedValueOnce(new Error());
  expect(await mutate(replay, { id: 'a/b' }, undefined, { idempotencyKey: 'key-1', query: { from_cursor: 'c 1&x=2' } })).toEqual({ kind: 'ok', data: null });
  expect(write.mock.calls.map(([url]) => url)).toEqual(Array(2).fill('/subscriptions/a%2Fb/replay?from_cursor=c+1%26x%3D2'));
  expect(write.mock.calls.map(([, opts]) => new Headers(opts?.headers).get('Idempotency-Key'))).toEqual(['key-1', 'key-1']);
  await mutate(replay, { id: '1' }, undefined);
  expect(write.mock.calls[2]?.[0]).toBe('/subscriptions/1/replay');
});

test('mutate sends If-None-Match only when asked', async () => {
  await mutate(logout, {}, undefined, { ifNoneMatch: '*' });
  await mutate(logout, {}, undefined, { ifMatch: '7' });
  expect(write.mock.calls.map(([, opts]) => new Headers(opts?.headers).get('If-None-Match'))).toEqual(['*', null]);
});
