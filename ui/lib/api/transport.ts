// path contract with the control API (spec §1).
//
// Server fetchers take their base and identity from serverTransport(role): in the local preview
// the configured APP_LOCAL_* identity (honored by the control API only in its own local mock
// mode), in session mode exactly the incoming ag_session cookie, and nothing at all in 'none'.
// Browser calls stay same-origin (/v1/..., forwarded by proxy.ts) through apiFetch, which adds
// the double-submit X-CSRF-Token from the ag_csrf cookie to unsafe methods only. Nothing here
// logs a header, cookie or body.

export type AuthMode = 'local' | 'session' | 'none';
export type LocalRole = 'admin' | 'operator' | 'agent-owner' | 'auditor';
export type ServerTransport = { status: 'ok'; base: string; headers: Record<string, string> } | { status: 'unauthorized' } | { status: 'unavailable' };

export const SESSION_COOKIE = 'ag_session';
export const CSRF_COOKIE = 'ag_csrf';

const DEFAULT_ORIGIN = 'http://127.0.0.1:8080';
// The control API's session and CSRF token alphabet (base64url); anything else is never sent.
const TOKEN = /^[A-Za-z0-9_-]{1,256}$/;
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/** 'session' only when asked for; 'local' only inside the local preview; otherwise 'none' (fail closed). */
export function authMode(env: NodeJS.ProcessEnv = process.env): AuthMode {
  const requested = env.APP_AUTH_MODE;
  if (requested === 'session') return 'session';
  if ((requested === undefined || requested === '' || requested === 'local') && env.APP_MODE === 'local' && env.APP_MOCK_AUTH === 'enabled') return 'local';
  return 'none';
}

/**
 * CONTROL_API_ORIGIN must be exactly an http(s) origin: no credentials, path, query, fragment or
 * trailing slash, and already in its canonical form. Each rule is its own check; the last one
 * compares the raw value with the parsed href (which always ends in the root path) so that only the
 * canonical spelling of an origin passes. Unset, the legacy CONTROL_API_URL's origin is used.
 */
export function controlApiOrigin(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = env.CONTROL_API_ORIGIN;
  if (raw === undefined || raw === '') return legacyOrigin(env.CONTROL_API_URL);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (url.username !== '' || url.password !== '') return null;
  if (url.pathname !== '/') return null;
  if (url.search !== '' || url.hash !== '' || raw.includes('?') || raw.includes('#')) return null;
  if (raw.endsWith('/')) return null;
  if (url.href !== raw && url.href !== raw + '/') return null;
  return url.origin;
}

function legacyOrigin(raw: string | undefined): string | null {
  if (raw === undefined || raw === '') return DEFAULT_ORIGIN;
  try {
    const origin = new URL(raw).origin;
    return origin === 'null' ? null : origin;
  } catch {
    return null;
  }
}

/** The local preview identity headers, or null unless both ids are configured. */
export function localIdentity(role: LocalRole, env: NodeJS.ProcessEnv = process.env): Record<string, string> | null {
  const tenant = env.APP_LOCAL_TENANT_ID ?? '', principal = env.APP_LOCAL_PRINCIPAL_ID ?? '';
  if (!tenant || !principal) return null;
  return { 'X-Ent-Local-Tenant': tenant, 'X-Ent-Local-Principal': principal, 'X-Ent-Local-Role': role };
}

/** Server only: where a server component calls the control API, and with which identity. */
export async function serverTransport(role: LocalRole): Promise<ServerTransport> {
  const mode = authMode();
  if (mode === 'none') return { status: 'unauthorized' };
  const base = controlApiOrigin();
  if (base === null) return { status: 'unavailable' };
  if (mode === 'local') return { status: 'ok', base, headers: localIdentity(role) ?? {} };
  let session: string | undefined;
  try {
    // Loaded lazily so browser bundles that import this module never evaluate next/headers.
    const { cookies } = await import('next/headers');
    session = (await cookies()).get(SESSION_COOKIE)?.value;
  } catch {
    return { status: 'unauthorized' };
  }
  if (typeof session !== 'string' || !TOKEN.test(session)) return { status: 'unauthorized' };
  return { status: 'ok', base, headers: { Cookie: `${SESSION_COOKIE}=${session}` } };
}

function readCookie(cookieHeader: string, name: string): string | null {
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf('=');
    if (eq > 0 && trimmed.slice(0, eq) === name) return trimmed.slice(eq + 1);
  }
  return null;
}

/** Same-origin browser fetch with the CSRF double-submit on unsafe methods; plain fetch on the server. */
export function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  if (typeof document === 'undefined') return fetch(input, init);
  const next: RequestInit = { ...init, credentials: init?.credentials ?? 'same-origin', cache: init?.cache ?? 'no-store' };
  const method = (init?.method ?? 'GET').toUpperCase();
  if (!SAFE_METHODS.has(method)) {
    const headers = new Headers(init?.headers);
    if (!headers.has('X-CSRF-Token')) {
      const token = readCookie(document.cookie, CSRF_COOKIE);
      if (token !== null && TOKEN.test(token)) {
        headers.set('X-CSRF-Token', token);
        next.headers = headers;
      }
    }
  }
  return fetch(input, next);
}
