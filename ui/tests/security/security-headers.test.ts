// the UI sends a strict Content-Security-Policy with a per-request nonce, plus
// X-Frame-Options, X-Content-Type-Options and Referrer-Policy. ZAP's baseline (ci/sec/
// zap-baseline.conf) fails on 10038, 10020, 10021 and 10055; these tests pin the same contract.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { describe, expect, it } from 'vitest';
import nextConfig from '../../next.config';
import { config as proxyConfig, proxy } from '../../proxy';
import { STATIC_SECURITY_HEADERS, contentSecurityPolicy, newNonce } from '../../lib/security/headers';

function directives(policy: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of policy.split(';').map((p) => p.trim()).filter(Boolean)) {
    const [name, ...values] = part.split(/\s+/);
    expect(out.has(name), `duplicate directive ${name}`).toBe(false);
    out.set(name, values);
  }
  return out;
}

describe('contentSecurityPolicy', () => {
  const nonce = 'dGVzdC1ub25jZS0xMjM0NQ==';
  const policy = directives(contentSecurityPolicy(nonce));

  it('is strict: self by default, nonce-only scripts and styles, no framing', () => {
    expect(policy.get('default-src')).toEqual(["'self'"]);
    expect(policy.get('script-src')).toEqual(["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"]);
    expect(policy.get('style-src')).toEqual(["'self'", `'nonce-${nonce}'`]);
    expect(policy.get('frame-ancestors')).toEqual(["'none'"]);
    expect(policy.get('object-src')).toEqual(["'none'"]);
    expect(policy.get('base-uri')).toEqual(["'self'"]);
    expect(policy.get('form-action')).toEqual(["'self'"]);
  });

  it('never allows eval, inline code, wildcards or foreign schemes', () => {
    const text = contentSecurityPolicy(nonce);
    for (const banned of ["'unsafe-eval'", "'unsafe-inline'", "'unsafe-hashes'", "'wasm-unsafe-eval'", '*', 'data:', 'blob:', 'http:', 'https:']) {
      for (const [name, values] of policy) expect(values, `${name} allows ${banned}`).not.toContain(banned);
    }
    expect(text).not.toMatch(/unsafe/);
  });

  it('development relaxes style-src only: unsafe-inline without a nonce, scripts stay strict', () => {
    const prod = directives(contentSecurityPolicy(nonce));
    const dev = directives(contentSecurityPolicy(nonce, { development: true }));
    expect(dev.get('style-src')).toEqual(["'self'", "'unsafe-inline'"]);
    expect([...dev.keys()]).toEqual([...prod.keys()]);
    for (const [name, values] of prod) {
      if (name !== 'style-src') expect(dev.get(name), name).toEqual(values);
    }
    expect(dev.get('script-src')).toEqual(["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"]);
    expect(contentSecurityPolicy(nonce, { development: true })).not.toMatch(/unsafe-eval|\*/);
  });

  it('the production policy is the default and never relaxes', () => {
    expect(contentSecurityPolicy(nonce)).toBe(contentSecurityPolicy(nonce, { development: false }));
    expect(contentSecurityPolicy(nonce)).not.toMatch(/unsafe|\*/);
  });

  it('rejects a nonce that is not base64 (no directive injection)', () => {
    expect(() => contentSecurityPolicy("abc'; script-src *")).toThrow();
    expect(() => contentSecurityPolicy('')).toThrow();
  });
});

describe('newNonce', () => {
  it('is fresh base64 of at least 128 bits on every call', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 64; i++) {
      const n = newNonce();
      expect(n).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);
      expect(atob(n).length).toBeGreaterThanOrEqual(16);
      seen.add(n);
    }
    expect(seen.size).toBe(64);
  });
});

describe('proxy', () => {
  it('uses the development policy only when NODE_ENV is development', () => {
    const env = process.env as Record<string, string | undefined>;
    const saved = env.NODE_ENV;
    try {
      for (const [mode, development] of [['production', false], ['test', false], ['development', true]] as const) {
        env.NODE_ENV = mode;
        const csp = proxy(new NextRequest('http://127.0.0.1:3000/')).headers.get('content-security-policy')!;
        const nonce = /'nonce-([A-Za-z0-9+/=]+)'/.exec(csp)![1];
        expect(csp, mode).toBe(contentSecurityPolicy(nonce, { development }));
      }
    } finally {
      env.NODE_ENV = saved;
    }
  });

  it('sets the CSP on the response and forwards it to rendering so Next applies the nonce', () => {
    const response = proxy(new NextRequest('http://127.0.0.1:3000/login'));
    const csp = response.headers.get('content-security-policy');
    expect(csp).toBeTruthy();
    const nonce = /'nonce-([A-Za-z0-9+/=]+)'/.exec(csp!)?.[1];
    expect(nonce).toBeTruthy();
    expect(csp).toBe(contentSecurityPolicy(nonce!));
    // NextResponse.next({ request: { headers } }) forwards request headers via x-middleware-request-*.
    expect(response.headers.get('x-middleware-request-content-security-policy')).toBe(csp);
    expect(response.headers.get('x-middleware-request-x-nonce')).toBe(nonce);
  });

  it('uses a different nonce per request', () => {
    const a = proxy(new NextRequest('http://127.0.0.1:3000/')).headers.get('content-security-policy');
    const b = proxy(new NextRequest('http://127.0.0.1:3000/')).headers.get('content-security-policy');
    expect(a).not.toBe(b);
  });

  it('runs on pages but not on static build assets', () => {
    const matcher = proxyConfig.matcher[0];
    const source = new RegExp(`^${matcher.source}$`);
    for (const p of ['/', '/login', '/agents/inventory', '/robots.txt', '/approvals/inbox']) expect(source.test(p), p).toBe(true);
    for (const p of ['/_next/static/chunks/a.js', '/_next/image', '/favicon.ico']) expect(source.test(p), p).toBe(false);
  });
});

describe('next.config headers', () => {
  it('sends X-Frame-Options DENY, nosniff and same-origin referrer on every path', async () => {
    expect(STATIC_SECURITY_HEADERS).toEqual([
      { key: 'X-Frame-Options', value: 'DENY' },
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'Referrer-Policy', value: 'same-origin' },
    ]);
    const rules = await nextConfig.headers!();
    expect(rules).toEqual([{ source: '/:path*', headers: STATIC_SECURITY_HEADERS }]);
  });

  it('turns the image service off', () => {
    expect(nextConfig.images).toEqual({ unoptimized: true });
  });

  // The image service is off; a `next/image` component would need it again.
  it('no source file imports next/image', () => {
    const root = path.resolve(__dirname, '../..');
    const imports = /(?:\bfrom|\bimport|\brequire)\s*\(?\s*['"]next\/(?:legacy\/)?image(?:\.js)?['"]/;
    const hits: string[] = [];
    let seen = 0;
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === 'node_modules' || entry.name === '.next') continue;
        const file = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(file);
        else if (/\.(?:[cm]?[jt]s|[jt]sx)$/.test(entry.name)) {
          seen++;
          if (imports.test(readFileSync(file, 'utf8'))) hits.push(path.relative(root, file));
        }
      }
    };
    walk(root);
    expect(seen).toBeGreaterThan(10);
    expect(hits).toEqual([]);
  });
});

describe('no server-rendered inline style attributes', () => {
  // style-src has no 'unsafe-inline', so a style="" attribute in server-rendered HTML is ignored by
  // the browser. Components set dynamic geometry through the CSSOM (useCssomStyle) or SVG attributes.
  it('no component or page passes a style prop', () => {
    const root = path.resolve(__dirname, '../..');
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const file = path.join(dir, name);
        if (statSync(file).isDirectory()) walk(file);
        else if (/\.tsx$/.test(name) && /\bstyle=\{/.test(readFileSync(file, 'utf8'))) hits.push(path.relative(root, file));
      }
    };
    for (const dir of ['app', 'components']) walk(path.join(root, dir));
    expect(hits).toEqual([]);
  });
});
