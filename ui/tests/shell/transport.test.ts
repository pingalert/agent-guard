import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// spec §1: auth modes, the control-api origin, the server transport and the
// browser CSRF double-submit. next/headers is mocked: serverTransport reads only cookies().
const jar = vi.hoisted(() => ({ cookies: new Map<string, string>(), throws: false }));
vi.mock('next/headers', () => ({
  cookies: async () => {
    if (jar.throws) throw new Error('outside a request scope');
    return {
      get: (name: string) => (jar.cookies.has(name) ? { name, value: jar.cookies.get(name)! } : undefined),
      getAll: () => [...jar.cookies].map(([name, value]) => ({ name, value })),
      has: (name: string) => jar.cookies.has(name),
      toString: () => [...jar.cookies].map(([name, value]) => `${name}=${value}`).join('; '),
    };
  },
}));

import { apiFetch, authMode, controlApiOrigin, CSRF_COOKIE, localIdentity, serverTransport, SESSION_COOKIE } from '../../lib/api/transport';

const TENANT = '01900000-0000-7000-8000-0000000000a1';
const PRINCIPAL = '01900000-0000-7000-8000-0000000000b1';

function clearEnv() {
  for (const key of ['APP_AUTH_MODE', 'APP_MODE', 'APP_MOCK_AUTH', 'CONTROL_API_ORIGIN', 'CONTROL_API_URL', 'APP_LOCAL_TENANT_ID', 'APP_LOCAL_PRINCIPAL_ID']) vi.stubEnv(key, undefined);
}

beforeEach(() => { clearEnv(); jar.cookies.clear(); jar.throws = false; });
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

describe('AuthModeTable', () => {
  it.each([
    [{}, 'none'],
    [{ APP_MODE: 'local' }, 'none'],
    [{ APP_MOCK_AUTH: 'enabled' }, 'none'],
    [{ APP_MODE: 'local', APP_MOCK_AUTH: 'enabled' }, 'local'],
    [{ APP_AUTH_MODE: '', APP_MODE: 'local', APP_MOCK_AUTH: 'enabled' }, 'local'],
    [{ APP_AUTH_MODE: 'local', APP_MODE: 'local', APP_MOCK_AUTH: 'enabled' }, 'local'],
    [{ APP_AUTH_MODE: 'local' }, 'none'],
    [{ APP_AUTH_MODE: 'local', APP_MODE: 'prod-saas', APP_MOCK_AUTH: 'enabled' }, 'none'],
    [{ APP_AUTH_MODE: 'local', APP_MODE: 'local', APP_MOCK_AUTH: 'disabled' }, 'none'],
    [{ APP_AUTH_MODE: 'session' }, 'session'],
    [{ APP_AUTH_MODE: 'session', APP_MODE: 'local', APP_MOCK_AUTH: 'enabled' }, 'session'],
    [{ APP_AUTH_MODE: 'Session' }, 'none'],
    [{ APP_AUTH_MODE: 'oidc' }, 'none'],
    [{ APP_AUTH_MODE: 'oidc', APP_MODE: 'local', APP_MOCK_AUTH: 'enabled' }, 'none'],
  ] as const)('%j -> %s', (env, want) => {
    expect(authMode(env as unknown as NodeJS.ProcessEnv)).toBe(want);
  });

  it('reads process.env by default', () => {
    vi.stubEnv('APP_AUTH_MODE', 'session');
    expect(authMode()).toBe('session');
  });
});

describe('ControlApiOriginTable', () => {
  it.each([
    // a set CONTROL_API_ORIGIN must be exactly an http(s) origin
    [{ CONTROL_API_ORIGIN: 'http://127.0.0.1:18080' }, 'http://127.0.0.1:18080'],
    [{ CONTROL_API_ORIGIN: 'https://api.example.test' }, 'https://api.example.test'],
    [{ CONTROL_API_ORIGIN: 'http://control-api:8080' }, 'http://control-api:8080'],
    [{ CONTROL_API_ORIGIN: 'http://control-api:8080', CONTROL_API_URL: 'http://other:1/api/v1/packs' }, 'http://control-api:8080'],
    [{ CONTROL_API_ORIGIN: 'ftp://control-api:8080' }, null],
    [{ CONTROL_API_ORIGIN: 'file://control-api' }, null],
    [{ CONTROL_API_ORIGIN: 'javascript://control-api' }, null],
    [{ CONTROL_API_ORIGIN: 'http://user:pass@control-api:8080' }, null],
    [{ CONTROL_API_ORIGIN: 'http://user@control-api:8080' }, null],
    [{ CONTROL_API_ORIGIN: 'http://control-api:8080/api' }, null],
    [{ CONTROL_API_ORIGIN: 'http://control-api:8080/v1' }, null],
    [{ CONTROL_API_ORIGIN: 'http://control-api:8080/' }, null],
    [{ CONTROL_API_ORIGIN: 'http://control-api:8080?x=1' }, null],
    [{ CONTROL_API_ORIGIN: 'http://control-api:8080/?' }, null],
    [{ CONTROL_API_ORIGIN: 'http://control-api:8080#frag' }, null],
    [{ CONTROL_API_ORIGIN: 'HTTP://Control-API:8080' }, null],
    [{ CONTROL_API_ORIGIN: 'http://control-api:80' }, null],
    [{ CONTROL_API_ORIGIN: ' http://control-api:8080' }, null],
    [{ CONTROL_API_ORIGIN: 'not a url' }, null],
    // unset: the legacy CONTROL_API_URL's origin, else the default
    [{ CONTROL_API_URL: 'http://127.0.0.1:18080/api/v1/packs' }, 'http://127.0.0.1:18080'],
    [{ CONTROL_API_URL: 'http://control-api:8080/api/v1/packs' }, 'http://control-api:8080'],
    [{ CONTROL_API_URL: 'not a url' }, null],
    // A legacy URL that parses but has an opaque origin is not an origin
    [{ CONTROL_API_URL: 'file:///srv/x' }, null],
    [{ CONTROL_API_URL: 'data:text/plain,x' }, null],
    [{}, 'http://127.0.0.1:8080'],
  ] as const)('%j -> %s', (env, want) => {
    expect(controlApiOrigin(env as unknown as NodeJS.ProcessEnv)).toBe(want);
  });
});

describe('ServerTransportLocalHeaders', () => {
  beforeEach(() => { vi.stubEnv('APP_MODE', 'local'); vi.stubEnv('APP_MOCK_AUTH', 'enabled'); vi.stubEnv('CONTROL_API_ORIGIN', 'http://127.0.0.1:18080'); });

  it('sends the local preview identity with the call role when both ids are set', async () => {
    vi.stubEnv('APP_LOCAL_TENANT_ID', TENANT);
    vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', PRINCIPAL);
    jar.cookies.set(SESSION_COOKIE, 'ignored-in-local');
    expect(await serverTransport('auditor')).toEqual({ status: 'ok', base: 'http://127.0.0.1:18080',
      headers: { 'X-Ent-Local-Tenant': TENANT, 'X-Ent-Local-Principal': PRINCIPAL, 'X-Ent-Local-Role': 'auditor' } });
  });

  it.each([[TENANT, ''], ['', PRINCIPAL], [TENANT, undefined], [undefined, PRINCIPAL]])('no identity unless both ids are set (%s, %s)', async (tenant, principal) => {
    vi.stubEnv('APP_LOCAL_TENANT_ID', tenant);
    vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', principal);
    expect(localIdentity('admin')).toBeNull();
    expect(await serverTransport('admin')).toEqual({ status: 'ok', base: 'http://127.0.0.1:18080', headers: {} });
  });

  it('localIdentity reads an explicit env', () => {
    expect(localIdentity('operator', { APP_LOCAL_TENANT_ID: TENANT, APP_LOCAL_PRINCIPAL_ID: PRINCIPAL } as unknown as NodeJS.ProcessEnv))
      .toEqual({ 'X-Ent-Local-Tenant': TENANT, 'X-Ent-Local-Principal': PRINCIPAL, 'X-Ent-Local-Role': 'operator' });
  });

  it('an invalid origin is unavailable', async () => {
    vi.stubEnv('CONTROL_API_ORIGIN', 'http://control-api:8080/api');
    expect(await serverTransport('admin')).toEqual({ status: 'unavailable' });
  });
});

describe('ServerTransportSessionCookieOnly', () => {
  beforeEach(() => {
    vi.stubEnv('APP_AUTH_MODE', 'session');
    vi.stubEnv('CONTROL_API_ORIGIN', 'http://control-api:8080');
    vi.stubEnv('APP_LOCAL_TENANT_ID', TENANT);
    vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', PRINCIPAL);
  });

  it('forwards exactly the well-formed ag_session cookie and nothing else', async () => {
    jar.cookies.set('other', 'leak-me');
    jar.cookies.set(SESSION_COOKIE, 'AbC-123_xyz');
    jar.cookies.set(CSRF_COOKIE, 'csrf-value');
    expect(await serverTransport('admin')).toEqual({ status: 'ok', base: 'http://control-api:8080', headers: { Cookie: 'ag_session=AbC-123_xyz' } });
  });

  it.each([
    ['missing', undefined],
    ['empty', ''],
    ['space', 'abc def'],
    ['semicolon', 'abc;other=1'],
    ['comma', 'abc,def'],
    ['equals', 'abc='],
    ['crlf', 'abc\r\nX-Ent-Local-Tenant: x'],
    ['too long', 'a'.repeat(257)],
    ['non-ascii', 'abcé'],
  ])('a %s session cookie is unauthorized', async (_name, value) => {
    jar.cookies.set('other', 'x');
    if (value !== undefined) jar.cookies.set(SESSION_COOKIE, value);
    expect(await serverTransport('admin')).toEqual({ status: 'unauthorized' });
  });

  it('accepts the 256-character maximum', async () => {
    jar.cookies.set(SESSION_COOKIE, 'a'.repeat(256));
    expect(await serverTransport('agent-owner')).toEqual({ status: 'ok', base: 'http://control-api:8080', headers: { Cookie: `ag_session=${'a'.repeat(256)}` } });
  });

  it('outside a request scope it is unauthorized', async () => {
    jar.throws = true;
    expect(await serverTransport('admin')).toEqual({ status: 'unauthorized' });
  });

  it('an invalid origin is unavailable before any cookie is read', async () => {
    vi.stubEnv('CONTROL_API_ORIGIN', 'https://control-api:8080/');
    jar.cookies.set(SESSION_COOKIE, 'abc');
    expect(await serverTransport('admin')).toEqual({ status: 'unavailable' });
  });
});

describe('ServerTransportNoneUnauthorized', () => {
  it.each([{}, { APP_MODE: 'prod-saas', APP_MOCK_AUTH: 'enabled' }, { APP_AUTH_MODE: 'local' }, { APP_AUTH_MODE: 'other' }])('%j', async (env) => {
    for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
    vi.stubEnv('APP_LOCAL_TENANT_ID', TENANT);
    vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', PRINCIPAL);
    jar.cookies.set(SESSION_COOKIE, 'abc');
    expect(await serverTransport('admin')).toEqual({ status: 'unauthorized' });
  });
});

describe('BrowserFetchCsrfOnUnsafeMethodsOnly', () => {
  function stubBrowser(cookie: string) {
    const calls: { input: string; init: RequestInit }[] = [];
    vi.stubGlobal('document', { cookie });
    vi.stubGlobal('fetch', vi.fn(async (input: string, init: RequestInit) => { calls.push({ input, init }); return new Response('{}'); }));
    return calls;
  }
  const csrfOf = (init: RequestInit) => new Headers(init.headers).get('X-CSRF-Token');

  it('sends the ag_csrf cookie as X-CSRF-Token on unsafe methods, case-insensitively', async () => {
    const calls = stubBrowser('a=1; ag_csrf=Tok_en-1; ag_session=zzz');
    for (const method of ['POST', 'put', 'Patch', 'DELETE']) await apiFetch('/v1/agents', { method, headers: { 'Idempotency-Key': 'k' } });
    expect(calls.map((c) => csrfOf(c.init))).toEqual(['Tok_en-1', 'Tok_en-1', 'Tok_en-1', 'Tok_en-1']);
    expect(new Headers(calls[0].init.headers).get('Idempotency-Key')).toBe('k');
    expect(calls.every((c) => c.init.credentials === 'same-origin' && c.init.cache === 'no-store')).toBe(true);
  });

  it('never on GET, HEAD, OPTIONS or the default method', async () => {
    const calls = stubBrowser('ag_csrf=token');
    await apiFetch('/v1/agents');
    for (const method of ['GET', 'get', 'HEAD', 'options']) await apiFetch('/v1/agents', { method });
    expect(calls.map((c) => csrfOf(c.init))).toEqual([null, null, null, null, null]);
    expect(calls[0].init).toEqual({ credentials: 'same-origin', cache: 'no-store' });
  });

  it('keeps an explicit X-CSRF-Token header', async () => {
    const calls = stubBrowser('ag_csrf=from-cookie');
    await apiFetch('/v1/x', { method: 'POST', headers: { 'x-csrf-token': 'explicit' } });
    await apiFetch('/v1/x', { method: 'POST', headers: new Headers({ 'X-CSRF-Token': 'explicit2' }) });
    expect(calls.map((c) => csrfOf(c.init))).toEqual(['explicit', 'explicit2']);
  });

  it('no header for a missing or malformed cookie', async () => {
    for (const cookie of ['', 'ag_session=abc', 'ag_csrf=', 'ag_csrf=a b', 'ag_csrf=a%3Bb', 'xag_csrf=abc', `ag_csrf=${'a'.repeat(257)}`]) {
      const calls = stubBrowser(cookie);
      await apiFetch('/v1/x', { method: 'POST' });
      expect(csrfOf(calls[0].init)).toBeNull();
    }
  });

  it('keeps explicit credentials and cache', async () => {
    const calls = stubBrowser('ag_csrf=t');
    await apiFetch('/v1/x', { method: 'GET', credentials: 'omit', cache: 'default' });
    expect(calls[0].init.credentials).toBe('omit');
    expect(calls[0].init.cache).toBe('default');
  });

  it('on the server it is plain fetch', async () => {
    const calls: { input: string; init?: RequestInit }[] = [];
    vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => { calls.push({ input, init }); return new Response('{}'); }));
    const init = { method: 'POST', headers: { A: 'b' } };
    await apiFetch('http://control-api:8080/v1/x', init);
    expect(calls).toEqual([{ input: 'http://control-api:8080/v1/x', init }]);
  });
});
