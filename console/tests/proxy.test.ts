import { NextRequest } from 'next/server';
import * as staticInfo from 'next/dist/build/analysis/get-page-static-info';
import { buildCustomRoute } from 'next/dist/server/lib/router-utils/filesystem';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as layout from '../app/layout';
import nextConfig from '../next.config';
import { STRIPPED_HEADERS, STRIPPED_PREFIXES, config, contentSecurityPolicy, crossSiteWrite, newNonce, proxy } from '../proxy';
import { controlApiOrigin } from '../lib/runtime';

// Next's own compiler of a proxy's config.matcher, the one its build runs (not in its type declarations).
const { getMiddlewareMatchers } = staticInfo as unknown as {
  getMiddlewareMatchers: (matcher: string[], nextConfig: object) => { regexp: string }[];
};

// Next applies a proxy rewrite from x-middleware-rewrite and replaces the request headers with the
// x-middleware-request-* headers listed in x-middleware-override-headers; these tests read exactly those.
const ORIGIN = 'http://control-api:8080';
const HOST = '127.0.0.1:3220';
const OWN = `http://${HOST}`;

function req(path: string, init: { method?: string; headers?: HeadersInit; body?: string } = {}) {
  return new NextRequest(new URL(path, OWN), init);
}

function forwardedHeaders(response: Response): Record<string, string> {
  const names = (response.headers.get('x-middleware-override-headers') ?? '').split(',').filter(Boolean);
  return Object.fromEntries(names.map((n) => [n, response.headers.get('x-middleware-request-' + n) ?? '']));
}

function nonceOf(policy: string | null): string {
  const found = /script-src 'self' 'nonce-([A-Za-z0-9+/=]+)'/.exec(policy ?? '');
  expect(found, 'the policy carries a script nonce').not.toBeNull();
  return found![1];
}

function directives(policy: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of policy.split(';').map((p) => p.trim()).filter(Boolean)) {
    const [name, ...values] = part.split(/\s+/);
    expect(out.has(name), `duplicate directive ${name}`).toBe(false);
    out.set(name, values);
  }
  return out;
}

beforeEach(() => {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', ORIGIN);
  vi.stubEnv('NODE_ENV', 'production');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('proxy forward', () => {
  it('rewrites /v1 and /auth to the origin', () => {
    for (const path of ['/v1', '/v1/agents', '/v1/agents/a-1/versions', '/auth/login', '/auth/callback', '/auth/session']) {
      const response = proxy(req(path));
      expect(response.headers.get('x-middleware-rewrite'), path).toBe(ORIGIN + path);
      expect(response.headers.get('x-middleware-next'), path).toBeNull();
      expect(response.status, path).toBe(200);
      expect(response.headers.get('location'), path).toBeNull();
    }
    const query = proxy(req('/v1/approvals?state=pending&limit=50&cursor=a%2Fb'));
    expect(query.headers.get('x-middleware-rewrite')).toBe(ORIGIN + '/v1/approvals?state=pending&limit=50&cursor=a%2Fb');
  });

  it('forwards only the API paths, and only to the configured origin', () => {
    for (const path of ['/', '/v10', '/v1x/a', '/auth', '/authx/login', '/api/v1/packs', '/login', '/x/v1/agents']) {
      const response = proxy(req(path));
      expect(response.headers.get('x-middleware-rewrite'), path).toBeNull();
      expect(response.headers.get('x-middleware-next'), path).toBe('1');
    }
    for (const path of ['/v1/@evil.example/x', '/v1//evil.example/x', '/auth/%2F%2Fevil.example', '/v1/..%2F..%2Fx', '/v1/a/../b']) {
      const target = proxy(req(path)).headers.get('x-middleware-rewrite');
      expect(target, path).not.toBeNull();
      expect(new URL(target!).origin, path).toBe(ORIGIN);
      expect(target!.startsWith(ORIGIN + '/v1') || target!.startsWith(ORIGIN + '/auth/'), path).toBe(true);
    }
  });

  it('strips every STRIPPED_HEADERS entry', () => {
    expect(STRIPPED_HEADERS).toEqual([
      'authorization', 'x-ent-local-tenant', 'x-ent-local-principal', 'x-ent-local-role',
      'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'forwarded',
    ]);
    expect(STRIPPED_PREFIXES).toEqual(['x-forwarded-', 'x-ent-']);
    const hostile: Record<string, string> = {
      Authorization: 'Bearer placeholder-token',
      'X-Ent-Local-Tenant': 'placeholder-tenant',
      'X-Ent-Local-Principal': 'placeholder-principal',
      'X-Ent-Local-Role': 'admin',
      'X-Forwarded-For': '203.0.113.7',
      'X-Forwarded-Host': 'evil.example',
      'X-Forwarded-Proto': 'https',
      'X-Real-IP': '203.0.113.7',
      Forwarded: 'for=203.0.113.7;host=evil.example;proto=https',
      'X-Forwarded-Port': '443',
      'X-Forwarded-Prefix': '/placeholder-prefix',
      'X-Ent-Service-Tenant': 'placeholder-tenant',
      'X-Ent-Service-Agent': 'placeholder-agent',
      cookie: 'ag_session=placeholder-session; ag_csrf=placeholder-csrf',
      'x-csrf-token': 'placeholder-csrf',
      'content-type': 'application/json',
    };
    for (const path of ['/v1/agents', '/auth/logout']) {
      const headers = new Headers({ host: HOST, origin: OWN, 'sec-fetch-site': 'same-origin', ...hostile });
      // A header sent twice is removed whole.
      headers.append('Authorization', 'Bearer placeholder-second-token');
      headers.append('X-Forwarded-For', '198.51.100.9');
      const response = proxy(req(path, { method: 'POST', headers, body: '{}' }));
      expect(response.headers.get('x-middleware-rewrite'), path).toBe(ORIGIN + path);
      const forwarded = forwardedHeaders(response);
      for (const name of [
        'authorization', 'x-ent-local-tenant', 'x-ent-local-principal', 'x-ent-local-role',
        'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip', 'forwarded',
        'x-forwarded-port', 'x-forwarded-prefix', 'x-ent-service-tenant', 'x-ent-service-agent',
      ]) {
        expect(forwarded[name], `${path} forwards ${name}`).toBeUndefined();
      }
      expect(Object.keys(forwarded).filter((name) => name.startsWith('x-forwarded-') || name.startsWith('x-ent-')), path).toEqual([]);
      expect(forwarded.cookie).toBe('ag_session=placeholder-session; ag_csrf=placeholder-csrf');
      expect(forwarded['x-csrf-token']).toBe('placeholder-csrf');
      expect(forwarded['content-type']).toBe('application/json');
      expect(forwarded['x-nonce'], 'a forward carries no nonce').toBeUndefined();
    }
  });
});

describe('cross-site writes', () => {
  it('refuses a cross-site POST with 403', async () => {
    const refused: Record<string, string>[] = [
      { 'sec-fetch-site': 'cross-site' }, { 'sec-fetch-site': 'same-site' }, { 'sec-fetch-site': 'none' },
      { 'sec-fetch-site': 'cross-site', origin: OWN }, { origin: 'http://evil.example' }, { origin: 'null' },
      { origin: 'http://127.0.0.1:3221' }, { origin: 'https://127.0.0.1:3220' }, { origin: 'http://localhost:3220' },
      { 'sec-fetch-site': 'same-origin', origin: 'http://evil.example' },
    ];
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'post', 'PROPFIND']) {
      for (const headers of refused) {
        for (const path of ['/v1/agents', '/auth/logout', '/']) {
          const label = `${method} ${path} ${JSON.stringify(headers)}`;
          const request = req(path, { method, headers: { host: HOST, ...headers }, body: method === 'DELETE' || method === 'PROPFIND' ? undefined : '{}' });
          expect(crossSiteWrite(request), label).toBe(true);
          const response = proxy(request);
          expect(response.status, label).toBe(403);
          expect(response.headers.get('x-middleware-rewrite'), label).toBeNull();
          expect(response.headers.get('x-middleware-next'), label).toBeNull();
          expect(response.headers.get('x-middleware-override-headers'), label).toBeNull();
          expect(response.headers.get('cache-control'), label).toBe('no-store');
          expect(await response.json(), label).toEqual({ code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'cross-site request refused', request_id: '' });
        }
      }
    }
    // The refusal comes before the origin is read: with no usable origin a cross-site write still gets 403.
    vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', '');
    const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const unconfigured = proxy(req('/v1/agents', { method: 'POST', headers: { host: HOST, 'sec-fetch-site': 'cross-site', origin: 'http://evil.example' }, body: '{}' }));
    expect(unconfigured.status).toBe(403);
    expect(await unconfigured.json()).toEqual({ code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'cross-site request refused', request_id: '' });
    expect(logged).not.toHaveBeenCalled();
  });

  it('allows a same-origin POST', () => {
    const allowed: Record<string, string>[] = [
      {}, { 'sec-fetch-site': 'same-origin' }, { origin: OWN }, { 'sec-fetch-site': 'same-origin', origin: OWN },
    ];
    for (const headers of allowed) {
      const request = req('/v1/agents', { method: 'POST', headers: { host: HOST, ...headers }, body: '{}' });
      expect(crossSiteWrite(request), JSON.stringify(headers)).toBe(false);
      expect(proxy(request).headers.get('x-middleware-rewrite'), JSON.stringify(headers)).toBe(ORIGIN + '/v1/agents');
    }
    // The own origin is the Host the browser addressed; without a Host header, the request URL's origin.
    const byName = new NextRequest(new URL('/v1/agents', 'http://localhost:3220'), { method: 'POST', headers: { host: 'localhost:3220', origin: 'http://localhost:3220', 'sec-fetch-site': 'same-origin' }, body: '{}' });
    expect(crossSiteWrite(byName)).toBe(false);
    expect(crossSiteWrite(req('/v1/agents', { method: 'POST', headers: { origin: 'http://localhost:3220' }, body: '{}' }))).toBe(false);
    expect(crossSiteWrite(req('/v1/agents', { method: 'POST', headers: { origin: 'http://evil.example' }, body: '{}' }))).toBe(true);
    // Safe methods are never refused, whatever the headers say.
    for (const method of ['GET', 'HEAD', 'OPTIONS']) {
      const request = req('/v1/agents', { method, headers: { host: HOST, 'sec-fetch-site': 'cross-site', origin: 'http://evil.example' } });
      expect(crossSiteWrite(request), method).toBe(false);
      expect(proxy(request).headers.get('x-middleware-rewrite'), method).toBe(ORIGIN + '/v1/agents');
    }
  });
});

describe('content security policy', () => {
  it('sets CSP with a fresh nonce per request', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 32; i++) {
      const response = proxy(req(i % 2 === 0 ? '/' : '/v1/agents'));
      const policy = response.headers.get('content-security-policy')!;
      const nonce = nonceOf(policy);
      expect(nonce).toMatch(/^[A-Za-z0-9+/]{22}==$/);
      expect(Buffer.from(nonce, 'base64').length).toBe(16);
      expect(policy).toBe(contentSecurityPolicy(nonce));
      seen.add(nonce);
    }
    expect(seen.size).toBe(32);
    const nonces = new Set(Array.from({ length: 64 }, () => newNonce()));
    expect(nonces.size).toBe(64);
  });

  it('sets nosniff, no-referrer and frame-ancestors none', async () => {
    const nonce = 'cGxhY2Vob2xkZXItbm9uYw==';
    expect(contentSecurityPolicy(nonce)).toBe(
      "default-src 'self'; script-src 'self' 'nonce-cGxhY2Vob2xkZXItbm9uYw=='; style-src 'self' 'nonce-cGxhY2Vob2xkZXItbm9uYw=='; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', ORIGIN);
    const page = proxy(req('/'));
    const forward = proxy(req('/v1/agents'));
    const refused = proxy(req('/v1/agents', { method: 'POST', headers: { 'sec-fetch-site': 'cross-site' }, body: '{}' }));
    vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', '');
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const unavailable = proxy(req('/v1/agents'));
    for (const [label, response] of [['page', page], ['forward', forward], ['refused', refused], ['unavailable', unavailable]] as const) {
      const policy = response.headers.get('content-security-policy');
      expect(policy, label).toBe(contentSecurityPolicy(nonceOf(policy)));
      expect(directives(policy!).get('frame-ancestors'), label).toEqual(["'none'"]);
      expect(response.headers.get('x-content-type-options'), label).toBe('nosniff');
      expect(response.headers.get('referrer-policy'), label).toBe('no-referrer');
      expect(response.headers.get('cache-control'), label).toBe('no-store');
    }
    for (const bad of ['', "abc'; script-src *", 'cGxhY2Vob2xkZXI=']) expect(() => contentSecurityPolicy(bad), bad).toThrow();
  });

  it('development relaxes style-src only; production stays strict', () => {
    const nonce = 'cGxhY2Vob2xkZXItbm9uYw==';
    const prod = directives(contentSecurityPolicy(nonce));
    const dev = directives(contentSecurityPolicy(nonce, { development: true }));
    expect(dev.get('style-src')).toEqual(["'self'", "'unsafe-inline'"]);
    // The dev runtime evaluates its modules, so development alone admits eval, after the nonce.
    expect(dev.get('script-src')).toEqual(["'self'", `'nonce-${nonce}'`, "'unsafe-eval'"]);
    expect([...dev.keys()]).toEqual([...prod.keys()]);
    for (const [name, values] of prod) if (name !== 'style-src' && name !== 'script-src') expect(dev.get(name), name).toEqual(values);
    expect(contentSecurityPolicy(nonce)).toBe(contentSecurityPolicy(nonce, { development: false }));
    expect(contentSecurityPolicy(nonce)).not.toMatch(/unsafe|\*|https?:/);
    for (const [mode, development] of [['production', false], ['test', false], ['development', true]] as const) {
      vi.stubEnv('NODE_ENV', mode);
      const policy = proxy(req('/')).headers.get('content-security-policy')!;
      expect(policy, mode).toBe(contentSecurityPolicy(nonceOf(policy), { development }));
    }
  });

  it('hands the nonce to rendering in x-nonce and the request CSP', () => {
    const response = proxy(req('/agents', { headers: { 'x-nonce': 'cGxhY2Vob2xkZXItbm9uYw==', 'content-security-policy': "script-src 'nonce-cGxhY2Vob2xkZXItbm9uYw=='" } }));
    expect(response.headers.get('x-middleware-next')).toBe('1');
    const policy = response.headers.get('content-security-policy');
    const nonce = nonceOf(policy);
    expect(nonce).not.toBe('cGxhY2Vob2xkZXItbm9uYw==');
    const forwarded = forwardedHeaders(response);
    expect(forwarded['x-nonce']).toBe(nonce);
    expect(forwarded['content-security-policy']).toBe(policy);
  });

  it('renders every page dynamically so Next can apply the nonce', () => {
    expect(layout.dynamic).toBe('force-dynamic');
  });
});

describe('control API origin', () => {
  it('refuses an origin with a path or a non-http scheme', () => {
    for (const raw of [
      undefined, '', 'http://control-api:8080/', 'http://control-api:8080/v1', 'ftp://control-api', 'ws://control-api:8080',
      'file:///etc/passwd', 'javascript:alert(1)', 'http://placeholder-user:placeholder-pass@control-api:8080',
      'http://control-api:8080?x=1', 'http://control-api:8080#x', 'HTTP://Control-API:8080', 'http://control-api:80',
      ' http://control-api:8080', 'control-api:8080', '//control-api:8080',
    ]) {
      expect(controlApiOrigin({ CONSOLE_CONTROL_API_ORIGIN: raw } as unknown as NodeJS.ProcessEnv), String(raw)).toBeNull();
    }
    for (const raw of ['http://control-api:8080', 'https://control-api.example', 'http://127.0.0.1:18080', 'http://[::1]:8080']) {
      expect(controlApiOrigin({ CONSOLE_CONTROL_API_ORIGIN: raw } as unknown as NodeJS.ProcessEnv), raw).toBe(raw);
    }
    // Only the console's own variable counts.
    expect(controlApiOrigin({ CONTROL_API_ORIGIN: ORIGIN, CONTROL_API_URL: ORIGIN } as unknown as NodeJS.ProcessEnv)).toBeNull();
  });

  it('reads the origin at request time, not at build', () => {
    vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://first-api:8080');
    expect(controlApiOrigin()).toBe('http://first-api:8080');
    expect(proxy(req('/v1/agents')).headers.get('x-middleware-rewrite')).toBe('http://first-api:8080/v1/agents');
    vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://second-api:8080');
    expect(proxy(req('/v1/agents')).headers.get('x-middleware-rewrite')).toBe('http://second-api:8080/v1/agents');
  });

  it('answers 503 with a fixed body when the origin is unset or invalid', async () => {
    const logged = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    for (const raw of [undefined, '', 'http://placeholder-origin:8080/placeholder-path']) {
      if (raw === undefined) vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', undefined);
      else vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', raw);
      for (const path of ['/v1/agents', '/auth/login']) {
        logged.mockClear();
        const response = proxy(req(path));
        expect(response.status, `${raw} ${path}`).toBe(503);
        expect(response.headers.get('x-middleware-rewrite')).toBeNull();
        expect(response.headers.get('x-middleware-override-headers')).toBeNull();
        expect(response.headers.get('cache-control')).toBe('no-store');
        const body = await response.text();
        expect(body).toBe('{"code":"ERROR_CODE_V1_UNAVAILABLE","message":"unavailable","request_id":""}');
        expect(logged).toHaveBeenCalledTimes(1);
        expect(logged.mock.calls[0]).toEqual(['console proxy: CONSOLE_CONTROL_API_ORIGIN is unset or not an http(s) origin; /v1 and /auth answer 503']);
        expect(JSON.stringify(logged.mock.calls) + body).not.toContain('placeholder');
      }
    }
    // Pages still render without an origin.
    vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', '');
    expect(proxy(req('/')).headers.get('x-middleware-next')).toBe('1');
  });
});

describe('static security headers', () => {
  it('runs on pages and the API paths but not on static build assets', () => {
    expect(config).toEqual({ matcher: ['/((?!_next/static/|_next/image$).*)'] });
    const matchers = getMiddlewareMatchers(config.matcher, {});
    const runs = (path: string) => matchers.some((m) => new RegExp(m.regexp).test(path));
    for (const path of [
      '/', '/agents', '/no-such-page', '/v1/agents', '/auth/login', '/robots.txt',
      '/favicon.ico', '/faviconXico', '/favicon.icon', '/_next/staticfoo', '/_next/image-x',
    ]) expect(runs(path), path).toBe(true);
    for (const path of ['/_next/static/chunks/main.js', '/_next/static/css/app.css', '/_next/image']) expect(runs(path), path).toBe(false);
  });

  it('sends the static security headers on every path, static assets and error pages included', async () => {
    const rules = await nextConfig.headers!();
    expect(rules).toEqual([{
      source: '/:path*',
      headers: [
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'Referrer-Policy', value: 'no-referrer' },
        { key: 'X-Frame-Options', value: 'DENY' },
      ],
    }]);
    const route = buildCustomRoute('header', rules[0]);
    for (const path of ['/', '/_next/static/chunks/main.js', '/_next/image', '/favicon.ico', '/no-such-page', '/_not-found', '/v1/agents', '/auth/login']) {
      expect(route.match(path), path).not.toBe(false);
    }
  });
});
