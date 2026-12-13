import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import Login from '../../app/login/page';
import AuditTrail from '../../app/audit/trail/page';

// spec §5: /login links to /auth/login in session mode; local and none unchanged.
beforeEach(() => { for (const key of ['APP_AUTH_MODE', 'APP_MODE', 'APP_MOCK_AUTH']) vi.stubEnv(key, undefined); });
afterEach(() => vi.unstubAllEnvs());

describe('login page', () => {
  it('LoginSessionLinksToAuthLogin', () => {
    vi.stubEnv('APP_AUTH_MODE', 'session');
    vi.stubEnv('APP_MODE', 'local');
    vi.stubEnv('APP_MOCK_AUTH', 'enabled');
    const html = renderToStaticMarkup(<Login />);
    expect(html).toContain('Sign in with your organization account. The control API issues the session; this page holds no credentials.');
    expect(html).toContain('<a class="button" href="/auth/login">Sign in <span aria-hidden="true">+</span></a>');
    expect(html).not.toContain('/auth/callback');
    expect(html).not.toContain('Continue to local preview');
    expect(html).not.toContain('not configured');
  });

  it('LoginLocalUnchanged', () => {
    vi.stubEnv('APP_MODE', 'local');
    vi.stubEnv('APP_MOCK_AUTH', 'enabled');
    for (const requested of [undefined, '', 'local']) {
      vi.stubEnv('APP_AUTH_MODE', requested);
      const html = renderToStaticMarkup(<Login />);
      expect(html).toContain('Local preview only. No credentials, production session, or tenant identity are issued.');
      expect(html).toContain('<a class="button" href="/auth/callback">Continue to local preview <span aria-hidden="true">+</span></a>');
      expect(html).not.toContain('/auth/login');
    }
  });

  it('LoginNoneNotConfigured', () => {
    for (const env of [{}, { APP_AUTH_MODE: 'local' }, { APP_AUTH_MODE: 'oidc', APP_MODE: 'local', APP_MOCK_AUTH: 'enabled' }, { APP_MODE: 'prod-saas', APP_MOCK_AUTH: 'enabled' }]) {
      for (const key of ['APP_AUTH_MODE', 'APP_MODE', 'APP_MOCK_AUTH']) vi.stubEnv(key, (env as Record<string, string>)[key]);
      const html = renderToStaticMarkup(<Login />);
      expect(html).toContain('Authentication is not configured. Production sign-in arrives with P0-M02.');
      expect(html).not.toContain('href="/auth/');
    }
  });
});

// Pages gated on the auth mode redirect to /login in mode none (F1), before any request.
describe('auth mode none gate', () => {
  const AGENT = '01999999-0000-7000-8000-00000000a0a1';
  const trail = (params: { agent?: string; from?: string; to?: string }) => AuditTrail({ searchParams: Promise.resolve(params) });

  it('AuditTrailNoneRedirectsToLogin', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 401 }));
    vi.stubGlobal('fetch', fetchMock);
    for (const env of [{}, { APP_AUTH_MODE: 'local' }, { APP_MODE: 'prod-saas', APP_MOCK_AUTH: 'enabled' }]) {
      for (const key of ['APP_AUTH_MODE', 'APP_MODE', 'APP_MOCK_AUTH']) vi.stubEnv(key, (env as Record<string, string>)[key]);
      for (const params of [{}, { agent: AGENT, from: '2026-09-01T00:00:00Z', to: '2026-09-02T00:00:00Z' }]) {
        await expect(trail(params)).rejects.toMatchObject({ digest: expect.stringMatching(/^NEXT_REDIRECT;[a-z]+;\/login;/) });
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
    vi.stubEnv('APP_MODE', 'local');
    vi.stubEnv('APP_MOCK_AUTH', 'enabled');
    vi.stubEnv('APP_AUTH_MODE', undefined);
    expect(renderToStaticMarkup(await trail({}))).toContain('Trail query');
    vi.unstubAllGlobals();
  });
});
