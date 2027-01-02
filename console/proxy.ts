// The console's only server-side logic. Every request but the static build assets (/_next/static/... and
// /_next/image) passes here:
// - an unsafe method that a browser says came from another origin is refused with 403, on every path;
// - /v1 and /auth/ are forwarded same-origin to the control API, whose origin is read at request time,
//   with client-sent identity, Authorization and forwarding headers removed, by name and by prefix
//   (cookies pass as sent);
// - every other path renders, with a fresh nonce handed to rendering in the x-nonce request header and in the
//   request's Content-Security-Policy, from which Next applies it to its own scripts and styles.
// Every response the proxy returns carries the nonce policy, nosniff, no-referrer and no-store. The static
// headers for every path, build assets included, are in next.config.ts.
import { NextResponse, type NextRequest } from 'next/server';
import { controlApiOrigin } from './lib/runtime';

export const STRIPPED_HEADERS: readonly string[] = [
  'authorization',
  'x-ent-local-tenant',
  'x-ent-local-principal',
  'x-ent-local-role',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-real-ip',
  'forwarded',
];

/** Every request header whose name starts with one of these is removed from a forward as well. */
export const STRIPPED_PREFIXES: readonly string[] = ['x-forwarded-', 'x-ent-'];

const SAFE_METHODS: readonly string[] = ['GET', 'HEAD', 'OPTIONS'];
const NONCE = /^[A-Za-z0-9+/]{22}==$/;
const UNAVAILABLE_LOG = 'console proxy: CONSOLE_CONTROL_API_ORIGIN is unset or not an http(s) origin; /v1 and /auth answer 503';

/** 16 random bytes, base64: new for every request. */
export function newNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes));
}

/**
 * The production policy is the default. `development` (`next dev` only) relaxes two directives: style-src to
 * 'unsafe-inline' without a nonce, because the dev overlay and hot reload inject <style> elements without one; and
 * script-src adds 'unsafe-eval' after the nonce, because the dev runtime evaluates its modules from strings (the
 * output of `next build` does not, so production keeps the strict policy).
 */
export function contentSecurityPolicy(nonce: string, options: { development?: boolean } = {}): string {
  if (!NONCE.test(nonce)) throw new Error('CSP nonce must be 16 bytes of base64');
  return [
    "default-src 'self'",
    options.development ? `script-src 'self' 'nonce-${nonce}' 'unsafe-eval'` : `script-src 'self' 'nonce-${nonce}'`,
    options.development ? "style-src 'self' 'unsafe-inline'" : `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
  ].join('; ');
}

/**
 * Whether the request is an unsafe method (anything but GET, HEAD and OPTIONS) that the browser says came from
 * another origin: Sec-Fetch-Site, when sent, is anything but same-origin, or Origin, when sent, is not this
 * console's own origin. A request with neither header is not one a page of another site can make.
 */
export function crossSiteWrite(request: NextRequest): boolean {
  if (SAFE_METHODS.includes(request.method.toUpperCase())) return false;
  const site = request.headers.get('sec-fetch-site');
  if (site !== null && site !== 'same-origin') return true;
  const origin = request.headers.get('origin');
  if (origin === null) return false;
  // The console's own origin is the Host the browser addressed (nextUrl names the server's own bind address).
  const host = request.headers.get('host');
  return origin !== (host === null ? request.nextUrl.origin : `${request.nextUrl.protocol}//${host.toLowerCase()}`);
}

function secured(response: NextResponse, policy: string): NextResponse {
  response.headers.set('Content-Security-Policy', policy);
  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('Referrer-Policy', 'no-referrer');
  response.headers.set('Cache-Control', 'no-store');
  return response;
}

export function proxy(request: NextRequest): NextResponse {
  const nonce = newNonce();
  const policy = contentSecurityPolicy(nonce, { development: process.env.NODE_ENV === 'development' });
  if (crossSiteWrite(request)) {
    const body = { code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'cross-site request refused', request_id: '' };
    return secured(NextResponse.json(body, { status: 403 }), policy);
  }
  const path = request.nextUrl.pathname;
  if (path === '/v1' || path.startsWith('/v1/') || path.startsWith('/auth/')) {
    const origin = controlApiOrigin();
    if (origin === null) {
      console.error(UNAVAILABLE_LOG);
      const body = { code: 'ERROR_CODE_V1_UNAVAILABLE', message: 'unavailable', request_id: '' };
      return secured(NextResponse.json(body, { status: 503 }), policy);
    }
    const headers = new Headers(request.headers);
    for (const name of STRIPPED_HEADERS) headers.delete(name);
    for (const name of [...headers.keys()]) {
      if (STRIPPED_PREFIXES.some((prefix) => name.startsWith(prefix))) headers.delete(name);
    }
    // The path starts with /v1 or /auth/, so the destination's origin is always the configured one.
    return secured(NextResponse.rewrite(origin + path + request.nextUrl.search, { request: { headers } }), policy);
  }
  const headers = new Headers(request.headers);
  headers.set('x-nonce', nonce);
  headers.set('Content-Security-Policy', policy);
  return secured(NextResponse.next({ request: { headers } }), policy);
}

export const config = {
  matcher: ['/((?!_next/static/|_next/image$).*)'],
};
