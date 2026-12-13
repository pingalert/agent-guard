import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { controlApiRewrite as rewriteWith, proxy } from '../../proxy';

// spec §2: the runtime same-origin forward. Next applies a middleware rewrite
// from x-middleware-rewrite and replaces the request headers with x-middleware-request-*
// (listed in x-middleware-override-headers); these tests read exactly those headers.
const TENANT = '01900000-0000-7000-8000-0000000000a1';
const PRINCIPAL = '01900000-0000-7000-8000-0000000000b1';
const LOCAL = { APP_MODE: 'local', APP_MOCK_AUTH: 'enabled', CONTROL_API_ORIGIN: 'http://127.0.0.1:18080' } as const;
const SESSION = { APP_AUTH_MODE: 'session', CONTROL_API_ORIGIN: 'http://control-api:8080' } as const;
const IDENTITY = { APP_LOCAL_TENANT_ID: TENANT, APP_LOCAL_PRINCIPAL_ID: PRINCIPAL } as const;

const controlApiRewrite = (request: NextRequest, env: object) => rewriteWith(request, env as unknown as NodeJS.ProcessEnv);

function req(path: string, init: { method?: string; headers?: Record<string, string>; body?: string } = {}) {
  return new NextRequest(new URL(path, 'http://127.0.0.1:3210'), init);
}

function forwardedHeaders(response: Response): Record<string, string> {
  const names = (response.headers.get('x-middleware-override-headers') ?? '').split(',').filter(Boolean);
  return Object.fromEntries(names.map((n) => [n, response.headers.get('x-middleware-request-' + n) ?? '']));
}

beforeEach(() => {
  for (const key of ['APP_AUTH_MODE', 'APP_MODE', 'APP_MOCK_AUTH', 'CONTROL_API_ORIGIN', 'CONTROL_API_URL', 'APP_LOCAL_TENANT_ID', 'APP_LOCAL_PRINCIPAL_ID']) vi.stubEnv(key, undefined);
});
afterEach(() => vi.unstubAllEnvs());

describe('controlApiRewrite', () => {
  it('ProxyLocalForwardsV1WithInjectedIdentity', () => {
    for (const path of ['/v1', '/v1/agents', '/v1/agents/x/versions']) {
      const response = controlApiRewrite(req(path), { ...LOCAL, ...IDENTITY })!;
      expect(response).not.toBeNull();
      expect(response.headers.get('x-middleware-rewrite')).toBe('http://127.0.0.1:18080' + path);
      expect(forwardedHeaders(response)).toMatchObject({ 'x-ent-local-tenant': TENANT, 'x-ent-local-principal': PRINCIPAL, 'x-ent-local-role': 'admin' });
    }
    // F4: without APP_LOCAL_* the call is forwarded with no identity (the control API answers 401).
    const bare = controlApiRewrite(req('/v1/agents'), LOCAL)!;
    expect(bare.headers.get('x-middleware-rewrite')).toBe('http://127.0.0.1:18080/v1/agents');
    expect(Object.keys(forwardedHeaders(bare)).filter((k) => k.startsWith('x-ent-local'))).toEqual([]);
    // Paths that merely start with "v1" are UI paths.
    for (const path of ['/v10', '/v1x/a', '/', '/agents/graph', '/api/v1/packs']) expect(controlApiRewrite(req(path), { ...LOCAL, ...IDENTITY })).toBeNull();
  });

  it('ProxySessionForwardsV1AndAuthWithCookies', () => {
    for (const path of ['/v1/agents', '/auth/login', '/auth/callback', '/auth/logout']) {
      const response = controlApiRewrite(req(path, { headers: { cookie: 'ag_session=abc; ag_csrf=def', 'x-csrf-token': 'def' } }), { ...SESSION, ...IDENTITY })!;
      expect(response.headers.get('x-middleware-rewrite')).toBe('http://control-api:8080' + path);
      const headers = forwardedHeaders(response);
      expect(headers.cookie).toBe('ag_session=abc; ag_csrf=def');
      expect(headers['x-csrf-token']).toBe('def');
      // session mode never injects the local identity
      expect(Object.keys(headers).filter((k) => k.startsWith('x-ent-local'))).toEqual([]);
    }
    expect(controlApiRewrite(req('/auth'), SESSION)).toBeNull();
    expect(controlApiRewrite(req('/login'), SESSION)).toBeNull();
  });

  it('ProxyStripsClientIdentityAndAuthorization', () => {
    const hostile = { 'X-Ent-Local-Tenant': '01900000-0000-7000-8000-0000000000ff', 'X-Ent-Local-Principal': 'p', 'X-Ent-Local-Role': 'admin', Authorization: 'Bearer abc', 'X-Other': 'kept' };
    for (const env of [LOCAL, SESSION]) {
      const headers = forwardedHeaders(controlApiRewrite(req('/v1/agents', { headers: hostile }), env)!);
      expect(headers['x-ent-local-tenant']).toBeUndefined();
      expect(headers['x-ent-local-principal']).toBeUndefined();
      expect(headers['x-ent-local-role']).toBeUndefined();
      expect(headers.authorization).toBeUndefined();
      expect(headers['x-other']).toBe('kept');
    }
    // In local mode the configured identity replaces the client's, never merges with it.
    const local = forwardedHeaders(controlApiRewrite(req('/v1/agents', { headers: hostile }), { ...LOCAL, ...IDENTITY })!);
    expect(local['x-ent-local-tenant']).toBe(TENANT);
    expect(local['x-ent-local-principal']).toBe(PRINCIPAL);
    expect(local['x-ent-local-role']).toBe('admin');
    expect(local.authorization).toBeUndefined();
  });

  it('ProxyNoneForwardsNothing', () => {
    for (const env of [{}, { APP_MODE: 'local' }, { APP_AUTH_MODE: 'local', CONTROL_API_ORIGIN: 'http://127.0.0.1:18080' }, { APP_AUTH_MODE: 'oidc', ...IDENTITY }]) {
      for (const path of ['/v1/agents', '/v1', '/auth/login', '/auth/callback']) expect(controlApiRewrite(req(path), env)).toBeNull();
    }
  });

  it('ProxyLocalKeepsCallbackStub', () => {
    for (const path of ['/auth/callback', '/auth/login', '/auth/logout']) expect(controlApiRewrite(req(path), { ...LOCAL, ...IDENTITY })).toBeNull();
  });

  it('ProxyInvalidOrigin503', async () => {
    for (const origin of ['http://control-api:8080/', 'http://control-api:8080/api', 'ftp://control-api', 'http://u:p@control-api:8080', 'http://control-api:8080?x', 'http://control-api:8080#x']) {
      for (const env of [{ ...LOCAL, CONTROL_API_ORIGIN: origin }, { ...SESSION, CONTROL_API_ORIGIN: origin }]) {
        const response = controlApiRewrite(req('/v1/agents'), env)!;
        expect(response.status).toBe(503);
        expect(response.headers.get('x-middleware-rewrite')).toBeNull();
        expect(response.headers.get('Cache-Control')).toBe('no-store');
        expect(await response.text()).toBe('{"code":"ERROR_CODE_V1_UNAVAILABLE","message":"unavailable","request_id":""}');
      }
    }
  });

  it('ProxyPreservesQueryAndMethod', () => {
    const response = controlApiRewrite(req('/v1/approvals?state=pending&limit=50&cursor=a%2Fb', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } }), LOCAL)!;
    expect(response.headers.get('x-middleware-rewrite')).toBe('http://127.0.0.1:18080/v1/approvals?state=pending&limit=50&cursor=a%2Fb');
    expect(forwardedHeaders(response)['content-type']).toBe('application/json');
    // A rewrite never turns into a redirect: Next proxies it with the original method and body.
    expect(response.status).toBe(200);
    expect(response.headers.get('location')).toBeNull();
  });

  // the local forward adds the mock admin identity and control-api skips CSRF for it, so
  // a cross-site write is refused here, before any forward and without the identity.
  it('ProxyLocalRefusesCrossSiteWrites', async () => {
    const env = { ...LOCAL, ...IDENTITY };
    // The browser addressed this Host; the UI's own origin is http:// plus it.
    const HOST = '127.0.0.1:3210';
    const own = 'http://' + HOST;
    const refused: Record<string, string>[] = [
      { 'sec-fetch-site': 'cross-site' }, { 'sec-fetch-site': 'same-site' }, { 'sec-fetch-site': 'none' },
      { 'sec-fetch-site': 'cross-site', origin: own }, { origin: 'http://evil.example' }, { origin: 'null' },
      { origin: 'http://127.0.0.1:3211' }, { origin: 'https://127.0.0.1:3210' }, { origin: 'http://localhost:3210' },
      { 'sec-fetch-site': 'same-origin', origin: 'http://evil.example' },
    ];
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'post']) {
      for (const headers of refused) {
        const response = controlApiRewrite(req('/v1/agents', { method, headers: { host: HOST, ...headers }, body: method === 'DELETE' ? undefined : '{}' }), env)!;
        expect(response.status, `${method} ${JSON.stringify(headers)}`).toBe(403);
        expect(response.headers.get('x-middleware-rewrite')).toBeNull();
        expect(response.headers.get('x-middleware-override-headers')).toBeNull();
        expect(response.headers.get('Cache-Control')).toBe('no-store');
        expect(await response.json()).toEqual({ code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'cross-site request refused', request_id: '' });
      }
    }
    // Same-origin writes, writes with neither header (not a browser's cross-site request) and
    // every safe method are forwarded with the identity, whatever the headers say.
    const allowed: Record<string, string>[] = [{}, { 'sec-fetch-site': 'same-origin' }, { origin: own }, { 'sec-fetch-site': 'same-origin', origin: own }];
    for (const headers of allowed) {
      const response = controlApiRewrite(req('/v1/agents', { method: 'POST', headers: { host: HOST, ...headers }, body: '{}' }), env)!;
      expect(response.headers.get('x-middleware-rewrite'), JSON.stringify(headers)).toBe('http://127.0.0.1:18080/v1/agents');
      expect(forwardedHeaders(response)['x-ent-local-role']).toBe('admin');
    }
    // The own origin is the Host the browser addressed, so localhost works when it is the Host.
    const byName = controlApiRewrite(new NextRequest(new URL('/v1/agents', 'http://localhost:3210'), { method: 'POST', headers: { origin: 'http://localhost:3210', host: 'localhost:3210', 'sec-fetch-site': 'same-origin' }, body: '{}' }), env)!;
    expect(byName.headers.get('x-middleware-rewrite')).toBe('http://127.0.0.1:18080/v1/agents');
    // Without a Host header (not an HTTP/1.1 browser request) the request URL's origin is the own one.
    const noHost = controlApiRewrite(req('/v1/agents', { method: 'POST', headers: { origin: 'http://localhost:3210' }, body: '{}' }), env)!;
    expect(noHost.headers.get('x-middleware-rewrite')).toBe('http://127.0.0.1:18080/v1/agents');
    expect(controlApiRewrite(req('/v1/agents', { method: 'POST', headers: { origin: 'http://evil.example' }, body: '{}' }), env)!.status).toBe(403);
    for (const method of ['GET', 'HEAD', 'OPTIONS']) {
      const response = controlApiRewrite(req('/v1/agents', { method, headers: { 'sec-fetch-site': 'cross-site', origin: 'http://evil.example' } }), env)!;
      expect(response.headers.get('x-middleware-rewrite'), method).toBe('http://127.0.0.1:18080/v1/agents');
    }
    // Session mode is unchanged: control-api's CSRF double-submit decides.
    const session = controlApiRewrite(req('/v1/agents', { method: 'POST', headers: { 'sec-fetch-site': 'cross-site', origin: 'http://evil.example' }, body: '{}' }), SESSION)!;
    expect(session.headers.get('x-middleware-rewrite')).toBe('http://control-api:8080/v1/agents');
    // Through proxy() as well: the refusal carries no nonce CSP and is not forwarded.
    vi.stubEnv('APP_MODE', 'local');
    vi.stubEnv('APP_MOCK_AUTH', 'enabled');
    vi.stubEnv('CONTROL_API_ORIGIN', 'http://127.0.0.1:18080');
    const viaProxy = proxy(req('/v1/agents', { method: 'POST', headers: { 'sec-fetch-site': 'cross-site' }, body: '{}' }));
    expect(viaProxy.status).toBe(403);
    expect(viaProxy.headers.get('x-middleware-rewrite')).toBeNull();
  });
});

describe('proxy', () => {
  it('ProxyPagesKeepNonceCsp', () => {
    vi.stubEnv('APP_MODE', 'local');
    vi.stubEnv('APP_MOCK_AUTH', 'enabled');
    vi.stubEnv('CONTROL_API_ORIGIN', 'http://127.0.0.1:18080');
    const page = proxy(req('/agents/graph'));
    const csp = page.headers.get('Content-Security-Policy')!;
    expect(csp).toMatch(/script-src 'self' 'nonce-[^']+'/);
    expect(page.headers.get('x-middleware-request-x-nonce')).toBeTruthy();
    expect(page.headers.get('x-middleware-next')).toBe('1');
    const forwarded = proxy(req('/v1/agents'));
    expect(forwarded.headers.get('x-middleware-rewrite')).toBe('http://127.0.0.1:18080/v1/agents');
    expect(forwarded.headers.get('Content-Security-Policy')).toBeNull();
    expect(forwarded.headers.get('x-middleware-request-x-nonce')).toBeNull();
    expect(forwarded.headers.get('x-middleware-request-content-security-policy')).toBeNull();
    // In local mode /auth/callback is a page route: it keeps the nonce CSP and is not forwarded.
    const callback = proxy(req('/auth/callback'));
    expect(callback.headers.get('x-middleware-rewrite')).toBeNull();
    expect(callback.headers.get('Content-Security-Policy')).toBeTruthy();
  });
});
