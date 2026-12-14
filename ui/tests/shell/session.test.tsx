import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';

// demo-profile: the shell shows who is signed in. Session mode reads GET /auth/session with the
// ag_session cookie and offers Sign out (the CSRF header itself is apiFetch's, transport.test.ts);
// the local preview shows the configured principal with role admin and no Sign out.
const jar = vi.hoisted(() => ({ cookies: new Map<string, string>() }));
vi.mock('next/headers', () => ({
  cookies: async () => ({ get: (name: string) => (jar.cookies.has(name) ? { name, value: jar.cookies.get(name)! } : undefined) }),
}));

import { getSessionIdentity, identityLabel, parseSession, shortPrincipal, tenantLabel } from '../../lib/session';
import { LOCAL_ADMIN_CAPABILITIES } from '../../lib/access';
import type { PacksResult } from '../../lib/packs';
import { AppRail } from '../../components/AppShell';
import { signOut } from '../../components/SignOut';

const TENANT = '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d';
const SAM = '018f6b2a-7c3e-7a11-9b4d-00000000d0a4'; // Sam Okafor in deploy/local/oidc-mock/login.html
const ORIGIN = 'http://control-api:8080';

function sessionMode() {
  vi.stubEnv('APP_AUTH_MODE', 'session');
  vi.stubEnv('CONTROL_API_ORIGIN', ORIGIN);
  jar.cookies.set('ag_session', 'sess-1');
}

beforeEach(() => {
  for (const key of ['APP_AUTH_MODE', 'APP_MODE', 'APP_MOCK_AUTH', 'CONTROL_API_ORIGIN', 'CONTROL_API_URL', 'APP_LOCAL_TENANT_ID', 'APP_LOCAL_PRINCIPAL_ID']) vi.stubEnv(key, undefined);
  jar.cookies.clear();
});
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const env = (vars: Record<string, string>) => ({ NODE_ENV: 'test', ...vars }) as NodeJS.ProcessEnv;

describe('SessionIdentity', () => {
  it('keeps only well-formed fields of the /auth/session body', () => {
    expect(parseSession({ tenant_id: TENANT, principal_id: SAM, role: 'operator', display_name: ' Sam Okafor ' }))
      .toEqual({ principalId: SAM, role: 'operator', displayName: 'Sam Okafor', capabilities: [], tenantId: TENANT });
    expect(parseSession({ principal_id: SAM, role: 'Admin<script>', display_name: 'a\nb' })).toEqual({ principalId: SAM, role: '', displayName: '', capabilities: [] });
    expect(parseSession({ principal_id: SAM, display_name: 'x'.repeat(257) })).toEqual({ principalId: SAM, role: '', displayName: '', capabilities: [] });
    expect(parseSession({ principal_id: SAM, display_name: 'Sam\u202eOkafor' })).toEqual({ principalId: SAM, role: '', displayName: '', capabilities: [] });
    // The body now also carries the role's capabilities: kept only with a role, well-formed, sorted and unique.
    expect(parseSession({ principal_id: SAM, role: 'operator', capabilities: ['review.submit', 'dataset.read', 'dataset.read', 'Bad', 7] })?.capabilities)
      .toEqual(['dataset.read', 'review.submit']);
    expect(parseSession({ principal_id: SAM, capabilities: ['dataset.read'] })?.capabilities).toEqual([]);
    // A digit after a segment's first letter is well-formed (a2a.grant gates the peer-call actions); a leading digit is not.
    expect(parseSession({ principal_id: SAM, role: 'admin', capabilities: ['a2a.grant', 'tool.classify', '2fa.check', 'a2a.9x'] })?.capabilities)
      .toEqual(['a2a.grant', 'tool.classify']);
    expect(parseSession({ principal_id: SAM, tenant_id: 'nope' })).not.toHaveProperty('tenantId');
    for (const bad of [null, [], 'x', { tenant_id: TENANT }, { principal_id: 'not-an-id' }]) expect(parseSession(bad)).toBeNull();
  });

  it('keeps a well-formed tenant_name and labels the rail with it before APP_TENANT_NAME', () => {
    expect(parseSession({ principal_id: SAM, tenant_name: '  Acme Research ' })).toMatchObject({ tenantName: 'Acme Research' });
    for (const bad of ['', '   ', 'x'.repeat(81), 'Acme\u202eResearch', 'a\nb', 5]) expect(parseSession({ principal_id: SAM, tenant_name: bad })).not.toHaveProperty('tenantName');
    const tenantId = '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d';
    expect(tenantLabel({ tenantId, tenantName: 'Acme Research' }, { APP_TENANT_NAME: 'Other' })).toBe('Acme Research');
    expect(tenantLabel({ tenantId }, { APP_TENANT_NAME: 'Other' })).toBe('Other');
    expect(tenantLabel({ tenantId }, {})).toBe(shortPrincipal(tenantId));
    expect(tenantLabel(undefined, {})).toBeNull();
  });

  it('labels the display name and role, falling back to the short principal id', () => {
    expect(identityLabel({ principalId: SAM, role: 'operator', displayName: 'Sam Okafor' })).toBe('Sam Okafor · operator');
    expect(shortPrincipal(SAM)).toBe('…0000d0a4');
    expect(identityLabel({ principalId: SAM, role: 'admin', displayName: '' })).toBe('…0000d0a4 · admin');
    expect(identityLabel({ principalId: SAM, role: '', displayName: '' })).toBe('…0000d0a4');
  });

  it('session mode reads /auth/session with exactly the session cookie', async () => {
    sessionMode();
    const fetchMock = vi.fn(async (_input: string, _init?: RequestInit) => Response.json({ tenant_id: TENANT, principal_id: SAM, role: 'operator', display_name: 'Sam Okafor' }));
    vi.stubGlobal('fetch', fetchMock);
    expect(await getSessionIdentity()).toEqual({ principalId: SAM, role: 'operator', displayName: 'Sam Okafor', capabilities: [], tenantId: TENANT });
    expect(fetchMock).toHaveBeenCalledWith(`${ORIGIN}/auth/session`, { cache: 'no-store', headers: { Cookie: 'ag_session=sess-1' } });
  });

  it('session mode without a readable session is no identity', async () => {
    sessionMode();
    vi.stubGlobal('fetch', async () => ({ status: 401, ok: false }));
    expect(await getSessionIdentity()).toBeNull();
    vi.stubGlobal('fetch', async () => { throw new Error('down'); });
    expect(await getSessionIdentity()).toBeNull();
    jar.cookies.clear();
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    expect(await getSessionIdentity()).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('local mode is the configured principal as admin, without a request; no mode is no identity', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    expect(await getSessionIdentity()).toBeNull();
    vi.stubEnv('APP_MODE', 'local');
    vi.stubEnv('APP_MOCK_AUTH', 'enabled');
    expect(await getSessionIdentity()).toBeNull();
    vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', SAM);
    expect(await getSessionIdentity()).toEqual({ principalId: SAM, role: 'admin', displayName: '', capabilities: [...LOCAL_ADMIN_CAPABILITIES] });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  // The rail moved from each page to the shared shell (components/AppShell.tsx): these render
  // the rail itself with the identity the session read produced.
  const packs: PacksResult = { status: 'ok', packs: [] };
  const signedIn = { principalId: SAM, role: 'operator', displayName: 'Sam Okafor', capabilities: [], tenantId: TENANT };

  it('the shell rail shows the signed-in name, role, tenant and Sign out', () => {
    const html = renderToStaticMarkup(<AppRail packs={packs} identity={signedIn} mode="session" />);
    expect(html).toContain('<p class="rail-identity-mode">Signed in</p>');
    expect(html).toContain('<p class="rail-identity-name">Sam Okafor</p>');
    expect(html).toContain('Role <span class="rail-role">operator</span>');
    expect(html).toContain(`Tenant ${shortPrincipal(TENANT)}`);
    expect(html).toContain('class="rail-signout"');
    expect(html).not.toContain('No tenant session');
  });

  it('a signed-in rail whose /auth/session read fails keeps Signed in and Sign out, without a name', () => {
    const html = renderToStaticMarkup(<AppRail packs={packs} identity={null} mode="session" />);
    expect(html).toContain('<p class="rail-identity-mode">Signed in</p>');
    expect(html).toContain('class="rail-signout"');
    expect(html).not.toContain('rail-identity-name');
    expect(html).not.toContain('Local preview');
  });

  it('a session whose packs read is unauthorized shows Not signed in with a Sign in link, no Sign out', () => {
    const html = renderToStaticMarkup(<AppRail packs={{ status: 'unauthorized' }} identity={null} mode="session" />);
    expect(html).toContain('Not signed in');
    expect(html).toContain('href="/login"');
    expect(html).not.toContain('rail-signout');
  });

  it('the local preview rail shows the principal as admin, without Sign out', async () => {
    vi.stubEnv('APP_MODE', 'local');
    vi.stubEnv('APP_MOCK_AUTH', 'enabled');
    vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', SAM);
    const identity = await getSessionIdentity();
    const html = renderToStaticMarkup(<AppRail packs={packs} identity={identity} mode="local" />);
    expect(html).toContain('<p class="rail-identity-mode">Local preview</p>');
    expect(html).toContain(`<p class="rail-identity-name">${shortPrincipal(SAM)}</p>`);
    expect(html).toContain('Role <span class="rail-role">admin</span>');
    expect(html).not.toContain('rail-signout');
  });

  it('the tenant label is APP_TENANT_NAME when set and plain, else the short tenant id', () => {
    expect(tenantLabel({ tenantId: TENANT }, env({ APP_TENANT_NAME: ' Acme ' }))).toBe('Acme');
    expect(tenantLabel({ tenantId: TENANT }, env({ APP_TENANT_NAME: 'x'.repeat(81) }))).toBe(shortPrincipal(TENANT));
    expect(tenantLabel({ tenantId: TENANT }, env({ APP_TENANT_NAME: 'a\u202eb' }))).toBe(shortPrincipal(TENANT));
    expect(tenantLabel(undefined, env({}))).toBeNull();
  });

  it('signs out with a same-origin POST /auth/logout; 204 or an already-gone session is done', async () => {
    for (const [status, want] of [[204, 'ok'], [401, 'ok'], [403, 'failed'], [503, 'failed']] as const) {
      const fetcher = vi.fn(async (_input: string, _init?: RequestInit) => new Response(null, { status }));
      expect(await signOut(fetcher)).toBe(want);
      expect(fetcher).toHaveBeenCalledWith('/auth/logout', { method: 'POST' });
    }
    expect(await signOut(async () => { throw new Error('down'); })).toBe('failed');
  });
});
