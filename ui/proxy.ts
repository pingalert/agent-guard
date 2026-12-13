// per-request CSP nonce. Next.js reads the nonce from the Content-Security-Policy
// request header during dynamic rendering and applies it to its scripts and styles; the same
// policy is sent on the response. The static headers come from next.config.ts.
//
// before that, controlApiRewrite forwards the control API's served
// paths same-origin at request time (/v1 in local and session mode, /auth/* in session mode
// only; in local mode /auth/callback stays the UI stub). The destination is read from the
// runtime environment (CONTROL_API_ORIGIN), never from the build. Client-sent identity headers
// and Authorization are stripped; cookies pass as sent. A forwarded request gets no CSP.
//
// in local mode the forward adds the mock admin identity to every /v1 request and
// control-api skips CSRF for a mock identity, so the forward itself refuses a cross-site write:
// an unsafe method (anything but GET, HEAD and OPTIONS) is forwarded only when the browser's
// Sec-Fetch-Site, if sent, is same-origin and its Origin, if sent, is this UI's own origin. A
// browser sends Origin on every cross-origin unsafe request, so a request with neither header is
// not one a page of another site can make (a script or curl on the machine). Session mode is
// unchanged: control-api checks the CSRF double-submit itself.
import { NextResponse, type NextRequest } from 'next/server';
import { contentSecurityPolicy, newNonce } from './lib/security/headers';
import { authMode, controlApiOrigin, localIdentity } from './lib/api/transport';

const STRIPPED_HEADERS = ['X-Ent-Local-Tenant', 'X-Ent-Local-Principal', 'X-Ent-Local-Role', 'Authorization'];
const SAFE_METHODS: readonly string[] = ['GET', 'HEAD', 'OPTIONS'];

/** Whether the request is an unsafe method that a browser says came from another origin. */
export function crossSiteWrite(request: NextRequest): boolean {
  if (SAFE_METHODS.includes(request.method.toUpperCase())) return false;
  const site = request.headers.get('sec-fetch-site');
  if (site !== null && site !== 'same-origin') return true;
  const origin = request.headers.get('origin');
  if (origin === null) return false;
  // This UI's own origin is the Host the browser addressed (nextUrl rewrites 127.0.0.1 to localhost).
  const host = request.headers.get('host');
  return origin !== (host === null ? request.nextUrl.origin : `${request.nextUrl.protocol}//${host.toLowerCase()}`);
}

export function controlApiRewrite(request: NextRequest, env: NodeJS.ProcessEnv = process.env): NextResponse | null {
  const mode = authMode(env);
  if (mode === 'none') return null;
  const path = request.nextUrl.pathname;
  const forwarded = path === '/v1' || path.startsWith('/v1/') || (mode === 'session' && path.startsWith('/auth/'));
  if (!forwarded) return null;
  const origin = controlApiOrigin(env);
  if (origin === null) {
    return NextResponse.json({ code: 'ERROR_CODE_V1_UNAVAILABLE', message: 'unavailable', request_id: '' },
      { status: 503, headers: { 'Cache-Control': 'no-store' } });
  }
  if (mode === 'local' && crossSiteWrite(request)) {
    return NextResponse.json({ code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'cross-site request refused', request_id: '' },
      { status: 403, headers: { 'Cache-Control': 'no-store' } });
  }
  const headers = new Headers(request.headers);
  for (const name of STRIPPED_HEADERS) headers.delete(name);
  if (mode === 'local') {
    const identity = localIdentity('admin', env);
    if (identity !== null) for (const [name, value] of Object.entries(identity)) headers.set(name, value);
  }
  return NextResponse.rewrite(origin + request.nextUrl.pathname + request.nextUrl.search, { request: { headers } });
}

export function proxy(request: NextRequest) {
  const forward = controlApiRewrite(request);
  if (forward !== null) return forward;
  const nonce = newNonce();
  // only `next dev` relaxes style-src (for the dev overlay); production stays strict.
  const policy = contentSecurityPolicy(nonce, { development: process.env.NODE_ENV === 'development' });
  const headers = new Headers(request.headers);
  headers.set('x-nonce', nonce);
  headers.set('Content-Security-Policy', policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set('Content-Security-Policy', policy);
  return response;
}

export const config = {
  matcher: [
    {
      source: '/((?!_next/static|_next/image|favicon.ico).*)',
      missing: [
        { type: 'header', key: 'next-router-prefetch' },
        { type: 'header', key: 'purpose', value: 'prefetch' },
      ],
    },
  ],
};
