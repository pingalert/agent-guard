import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import IdentityProviderPage from '../../app/(console)/setup/identity/page';
import { loadProvider, loadTokens, type TokenRow } from '../../areas/setup/identity';
import {
  BAD_LABEL, createMessage, createToken, INITIAL_TOKEN_STATE, LIMIT, LOST_ROTATION, NO_PERMISSION, type Pending, REVOKE_FAILED,
  REVOKE_GONE, revokeMessage, revokeToken, ScimTokens, ScimTokensView, SHOWN_ONCE, SIGNED_OUT, type TokenState, tokenPanel,
  tokenTarget, UNCONFIRMED,
} from '../../areas/setup/ScimTokens';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
// With `slots` set, useState keeps its values here in call order, so a test can call ScimTokens as a function and
// drive its handlers; `index` restarts at every call (one call is one render). useEffect then keeps the last effect
// in `effect`, for the test to run as a mount would.
const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0, refresh: vi.fn(), effect: null as (() => unknown) | null }));
vi.mock('react', async importOriginal => {
  const actual = await importOriginal<typeof import('react')>();
  const useState = (initial: unknown) => {
    const { slots } = hooks;
    if (!slots) return actual.useState(initial);
    const slot = hooks.index++;
    if (!(slot in slots)) slots[slot] = initial;
    return [slots[slot], (next: unknown) => { slots[slot] = typeof next === 'function' ? next(slots[slot]) : next; }];
  };
  const useEffect = (effect: () => unknown, deps?: unknown[]) => {
    if (!hooks.slots) return actual.useEffect(effect as Parameters<typeof actual.useEffect>[0], deps);
    hooks.effect = effect;
  };
  return { ...actual, useState, useEffect };
});
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh }) }));
afterEach(() => { hooks.slots = null; hooks.effect = null; hooks.refresh.mockClear(); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const TOKEN = `agscim_${'A'.repeat(43)}`;
const BASE = 'https://console.example/scim/v2';
const at = '2026-12-01T10:00:00Z';
const requestId = '01890000-0000-7000-8000-000000000001';
const SIGN_IN = '/auth/login?return=%2Fsetup%2Fidentity';
const PROVIDER = {
  protocol: 'oidc', issuer: 'https://idp.example/realms/north', client_id: 'console', bootstrap_admin_group: 'platform-admins',
  scim_enabled: true, scim_base_url: BASE, last_login_at: '2026-12-01T10:00:00Z', last_scim_at: '2026-12-01T11:00:00Z',
  checks: [{ check: 'issuer_discovery', status: 'ok' }, { check: 'groups_claim', status: 'failing' },
    { check: 'bootstrap_group', status: 'degraded' }, { check: 'future_check', status: 'ok' }, { check: 'scim_sync', status: 'unknown' }],
};
const ITEMS = [
  { id: uuid(1), label: 'Okta', created_at: '2026-12-01T09:00:00Z', last_used_at: '2026-12-01T12:00:00Z', revoked_at: null },
  { id: uuid(2), label: 'Entra', created_at: '2026-12-01T08:00:00Z', last_used_at: null, revoked_at: null },
  { id: uuid(3), label: 'Old Okta', created_at: '2026-12-01T07:00:00Z', last_used_at: '2026-12-01T07:30:00Z', revoked_at: '2026-12-01T08:30:00Z' },
];
const ROWS: TokenRow[] = [
  { id: uuid(1), label: 'Okta', createdAt: '2026-12-01T09:00:00Z', lastUsedAt: '2026-12-01T12:00:00Z', revokedAt: null },
  { id: uuid(2), label: 'Entra', createdAt: '2026-12-01T08:00:00Z', lastUsedAt: null, revokedAt: null },
  { id: uuid(3), label: 'Old Okta', createdAt: '2026-12-01T07:00:00Z', lastUsedAt: '2026-12-01T07:30:00Z', revokedAt: '2026-12-01T08:30:00Z' },
];
const ADMIN = { role: 'admin', capabilities: ['entitlement.manage', 'directory.read'] };

type Bodies = Record<string, { status?: number; body: unknown }>;
type ViewProps = Parameters<typeof ScimTokensView>[0];

function api(overrides: Bodies = {}, session: Record<string, unknown> = ADMIN) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const bodies: Bodies = {
    '/auth/session': { body: { principal_id: uuid(7), tenant_id: uuid(8), display_name: 'Avery Stone', bootstrap_admin: false,
      idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z', ...session } },
    '/v1/identity/provider': { body: PROVIDER },
    '/v1/identity/scim-tokens': { body: { items: ITEMS } },
    ...overrides,
  };
  const calls: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname, search } = new URL(url);
    calls.push(pathname + search);
    const entry = bodies[pathname];
    if (!entry) return new Response(null, { status: 404 });
    return Response.json(entry.body, { status: entry.status ?? 200 });
  });
  return calls;
}

async function page() {
  return render(await IdentityProviderPage());
}

const created = () => Response.json({ id: uuid(9), token: TOKEN, created_at: at, scim_base_url: BASE }, { status: 201 });
const failure = (status: number) => Response.json({ code: 'X', message: 'internal detail text', request_id: requestId }, { status });

function browser(responses: (Response | Error)[]) {
  vi.stubGlobal('window', { location: { assign: vi.fn(), pathname: '/setup/identity', search: '' },
    addEventListener: vi.fn(), removeEventListener: vi.fn() });
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const fetch = vi.fn<typeof globalThis.fetch>();
  for (const response of responses) {
    if (response instanceof Error) fetch.mockRejectedValueOnce(response);
    else fetch.mockResolvedValueOnce(response);
  }
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

const sent = (fetch: ReturnType<typeof browser>, n = 0) => JSON.parse(String(fetch.mock.calls[n]![1]!.body));

function view(props: Partial<ViewProps> = {}) {
  const noop = () => undefined;
  return render(<ScimTokensView tokens={ROWS} canManage state={INITIAL_TOKEN_STATE} pending={null} fields={{}}
    onGenerate={noop} onAsk={noop} onConfirm={noop} onCancel={noop} onAcknowledge={noop} {...props} />);
}

// Drives the real component: every call renders once more with the state kept in `hooks.slots`.
function panel(canManage = true) {
  hooks.slots ??= [];
  hooks.index = 0;
  return ScimTokens({ tokens: ROWS, canManage }).props as ViewProps;
}

function submit(label: string) {
  vi.stubGlobal('FormData', class { get() { return label; } });
  return { preventDefault: () => undefined, currentTarget: {} } as unknown as Parameters<ViewProps['onGenerate']>[0];
}

test('the new token panel keeps a gap above the token table', () => {
  const html = view({ state: { ...INITIAL_TOKEN_STATE, shown: { token: TOKEN } } });
  expect(html).toContain('<section class="ag-detail" aria-label="New SCIM token">');
  expect(html).toContain('</section><div class="ag-table-wrap">');
  expect(html).not.toContain('style=');
});

test('the token is shown once and cleared on acknowledge', async () => {
  let state: TokenState = tokenPanel(INITIAL_TOKEN_STATE, { type: 'failed', message: LIMIT });
  state = tokenPanel(state, { type: 'start' });
  expect(state).toEqual({ shown: null, busy: true, message: null });
  state = tokenPanel(state, { type: 'created', token: TOKEN, scimBaseUrl: BASE });
  expect(state).toEqual({ shown: { token: TOKEN, scimBaseUrl: BASE }, busy: false, message: null });
  const shown = view({ state });
  expect(shown.split(TOKEN), 'the token appears exactly once').toHaveLength(2);
  expect(shown).toContain(`<code class="ag-code">${TOKEN}</code>`);
  expect(shown).toContain('aria-label="Copy token"');
  expect(shown).toContain(`<code class="ag-code">${BASE}</code>`);
  expect(shown).toContain('>I have saved the token</button>');
  expect(shown, 'no second token while one is shown').not.toContain('Generate token');
  expect(shown.match(/<button type="button" class="ag-button" disabled="">Rotate<\/button>/g)).toHaveLength(2);
  expect(shown.match(/<button type="button" class="ag-button ag-button-danger" disabled="">Revoke<\/button>/g)).toHaveLength(2);
  state = tokenPanel(state, { type: 'acknowledged' });
  expect(state).toEqual(INITIAL_TOKEN_STATE);
  const cleared = view({ state });
  expect(cleared).not.toContain(TOKEN);
  expect(cleared).toContain('>Generate token</button>');
  expect(cleared.match(/<button type="button" class="ag-button">Rotate<\/button>/g)).toHaveLength(2);
  expect(cleared.match(/<button type="button" class="ag-button ag-button-danger">Revoke<\/button>/g)).toHaveLength(2);

  const fetch = browser([created(), created(), created()]);
  panel().onGenerate(submit('  Okta  '));
  expect(panel().state.busy).toBe(true);
  await vi.waitFor(() => expect(panel().state).toEqual({ shown: { token: TOKEN, scimBaseUrl: BASE }, busy: false, message: null }));
  expect(sent(fetch)).toEqual({ label: 'Okta' });
  expect(hooks.refresh, 'no refresh while the token shows').not.toHaveBeenCalled();
  // Generate is ignored while a token is shown, even if the hidden form were submitted.
  panel().onGenerate(submit('Again'));
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(fetch, 'no second create while a token is shown').toHaveBeenCalledTimes(1);
  panel().onAcknowledge();
  expect(panel().state).toEqual(INITIAL_TOKEN_STATE);
  expect(hooks.refresh, 'the list is reloaded after acknowledge').toHaveBeenCalledTimes(1);

  // Leaving the page (pagehide) clears a shown token, so the back-forward cache cannot show it again.
  panel().onGenerate(submit('Entra'));
  await vi.waitFor(() => expect(panel().state.shown).toEqual({ token: TOKEN, scimBaseUrl: BASE }));
  hooks.effect!();
  const listener = vi.mocked(window.addEventListener).mock.calls.find(([type]) => type === 'pagehide')?.[1];
  expect(listener, 'a pagehide listener is registered').toBeTypeOf('function');
  (listener as () => void)();
  expect(panel().state).toEqual(INITIAL_TOKEN_STATE);
});

test('the token never reaches a URL, storage or a toast', async () => {
  const history = { pushState: vi.fn(), replaceState: vi.fn() };
  const storage = { localStorage: { setItem: vi.fn() }, sessionStorage: { setItem: vi.fn() } };
  const fetch = browser([created(), created()]);
  // Every way to change the URL or write a cookie is recorded.
  const writes: string[] = [];
  const location = {
    assign: vi.fn(), replace: vi.fn(), pathname: '/setup/identity',
    get href() { return 'https://console.example/setup/identity'; }, set href(value: string) { writes.push(`href ${value}`); },
    get hash() { return ''; }, set hash(value: string) { writes.push(`hash ${value}`); },
    get search() { return ''; }, set search(value: string) { writes.push(`search ${value}`); },
  };
  const cookies: string[] = [];
  vi.stubGlobal('document', { get cookie() { return 'ag_csrf=c1'; }, set cookie(value: string) { cookies.push(value); } });
  vi.stubGlobal('window', { location, history, ...storage });
  vi.stubGlobal('location', location);
  vi.stubGlobal('history', history);
  vi.stubGlobal('localStorage', storage.localStorage);
  vi.stubGlobal('sessionStorage', storage.sessionStorage);
  const logs = (['log', 'info', 'warn', 'error', 'debug'] as const).map(name => vi.spyOn(console, name).mockImplementation(() => undefined));

  expect(await createToken('Okta')).toEqual({ kind: 'shown', token: TOKEN, scimBaseUrl: BASE });
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(fetch.mock.calls[0]![0]).toBe('/v1/identity/scim-tokens');
  expect(fetch.mock.calls[0]![1]!.method).toBe('POST');
  expect(sent(fetch)).toEqual({ label: 'Okta' });

  // The component's path: Generate, the token shown, then acknowledged.
  panel().onGenerate(submit('Okta'));
  await vi.waitFor(() => expect(panel().state.shown).toEqual({ token: TOKEN, scimBaseUrl: BASE }));
  panel().onAcknowledge();
  expect(panel().state).toEqual(INITIAL_TOKEN_STATE);
  expect(fetch).toHaveBeenCalledTimes(2);

  for (const spy of [history.pushState, history.replaceState, storage.localStorage.setItem, storage.sessionStorage.setItem,
    location.assign, location.replace]) {
    expect(spy).not.toHaveBeenCalled();
  }
  expect(writes, 'no URL write').toEqual([]);
  expect(cookies.join('\n'), 'no cookie holds the token').not.toContain('agscim_');
  const state = tokenPanel(tokenPanel(INITIAL_TOKEN_STATE, { type: 'start' }), { type: 'created', token: TOKEN, scimBaseUrl: BASE });
  expect(state.message).toBeNull();
  const html = view({ state });
  const start = html.indexOf('class="ag-toast ag-toast-success"');
  const toast = html.slice(start, html.indexOf('</div></div>', start));
  expect(toast).toContain(SHOWN_ONCE);
  expect(toast).not.toContain(TOKEN);
  expect(html.split(TOKEN), 'only the token panel holds it').toHaveLength(2);
  for (const spy of logs) expect(JSON.stringify(spy.mock.calls)).not.toContain(TOKEN);

  // The refresh after a create renders the list on the server, which never had the token.
  api({ '/v1/identity/scim-tokens': { body: { items: [{ id: uuid(9), label: 'Okta', created_at: at, last_used_at: null, revoked_at: null }, ...ITEMS] } } });
  const later = await page();
  expect(later).toContain('<td>Okta</td>');
  expect(later).not.toContain('agscim_');
});

test('create is not retried after a network error', async () => {
  let fetch = browser([new Error('offline'), created()]);
  expect(await createToken('Okta')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(createMessage({ kind: 'failed', outcome: { kind: 'retry' } })).toBe(UNCONFIRMED);
  fetch = browser([new Error('offline'), created()]);
  expect(await createToken('Okta', uuid(1))).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(fetch).toHaveBeenCalledTimes(1);

  // A second confirm while the first create is in flight sends nothing.
  fetch = browser([]);
  const answers: ((response: Response) => void)[] = [];
  fetch.mockImplementation(() => new Promise<Response>(resolve => { answers.push(resolve); }));
  panel().onAsk({ kind: 'rotate', row: ROWS[0]! });
  panel().onConfirm();
  panel().onConfirm();
  panel().onGenerate(submit('Okta'));
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(fetch).toHaveBeenCalledTimes(1);
  answers[0]!(new Response(null, { status: 503 }));
  await vi.waitFor(() => expect(panel().state).toEqual({ shown: null, busy: false, message: UNCONFIRMED }));
  expect(panel().pending).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(hooks.refresh, 'the list is reloaded, as it may hold an unseen token').toHaveBeenCalledTimes(1);

  // Leaving the page while a create is unanswered keeps the panel busy, so a restored page sends no second create.
  fetch = browser([]);
  fetch.mockImplementation(() => new Promise<Response>(() => undefined));
  panel().onGenerate(submit('Okta'));
  hooks.effect!();
  const listener = vi.mocked(window.addEventListener).mock.calls.find(([type]) => type === 'pagehide')?.[1];
  (listener as () => void)();
  expect(panel().state.busy, 'still busy after pagehide').toBe(true);
  panel().onGenerate(submit('Okta'));
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(fetch).toHaveBeenCalledTimes(1);
});

test('rotate confirms by label and sends replaces', async () => {
  const pending: Pending = { kind: 'rotate', row: ROWS[0]! };
  const html = view({ pending });
  expect(html).toContain('Rotate this token?');
  expect(html).toMatch(/Token(<!-- -->)? <strong>Okta<\/strong>/);
  expect(html).toContain(`<code class="ag-code">${uuid(1)}</code>`);
  expect(html).toContain('<button type="button" class="ag-button ag-button-danger">Rotate token</button>');
  expect(view({ pending, state: { ...INITIAL_TOKEN_STATE, busy: true } }))
    .toContain('<button type="button" class="ag-button ag-button-danger" disabled="">Rotate token</button>');
  expect(tokenTarget(ROWS[0]!)).toEqual({ label: 'Token', name: 'Okta', id: uuid(1) });

  let fetch = browser([created()]);
  expect(await createToken('Okta', uuid(1))).toEqual({ kind: 'shown', token: TOKEN, scimBaseUrl: BASE });
  expect(sent(fetch)).toEqual({ label: 'Okta', replaces: uuid(1) });

  fetch = browser([created()]);
  panel().onAsk({ kind: 'rotate', row: ROWS[1]! });
  expect(panel().pending).toEqual({ kind: 'rotate', row: ROWS[1] });
  panel().onConfirm();
  await vi.waitFor(() => expect(panel().state.shown).toEqual({ token: TOKEN, scimBaseUrl: BASE }));
  expect(sent(fetch)).toEqual({ label: 'Entra', replaces: uuid(2) });
  expect(panel().pending).toBeNull();
});

test('a lost rotation explains create then revoke', async () => {
  browser([failure(404)]);
  const lost = await createToken('Okta', uuid(1));
  expect(lost).toEqual({ kind: 'lost_rotation' });
  expect(createMessage(lost)).toBe(LOST_ROTATION);
  expect(LOST_ROTATION).toContain('Generate a new token, then revoke the one you never saw.');
  expect(LOST_ROTATION).toContain('so nothing was generated now. Reload and check the list before revoking anything.');
  browser([failure(404)]);
  const plain = await createToken('Okta');
  expect(plain).toEqual({ kind: 'failed', outcome: { kind: 'not_found' } });
  expect(createMessage(plain)).toBe(UNCONFIRMED);
  expect(UNCONFIRMED).toContain('If you were rotating, the old token may also have been revoked.');
  const html = view({ state: { ...INITIAL_TOKEN_STATE, message: LOST_ROTATION } });
  expect(html).toContain('role="alert"');
  expect(html).toContain(LOST_ROTATION);
});

test('429 shows the ten-token limit', async () => {
  browser([failure(429)]);
  const limit = await createToken('Okta');
  expect(limit).toEqual({ kind: 'limit' });
  expect(createMessage(limit)).toBe(LIMIT);
  expect(LIMIT).toContain('already has 10 live tokens');
  browser([failure(503)]);
  expect(await createToken('Okta')).toEqual({ kind: 'failed', outcome: { kind: 'retry', requestId } });
  const html = view({ state: { ...INITIAL_TOKEN_STATE, message: LIMIT } });
  expect(html).toContain('role="alert"');
  expect(html).toContain(LIMIT);
});

test('the provider view renders no field named secret', async () => {
  api({ '/v1/identity/provider': { body: { ...PROVIDER, client_secret: 'cs-secret', client_secret_name: 'sn-secret' } } });
  const html = await page();
  expect(html).not.toMatch(/secret/i);
  expect(html).toContain('<h1>Identity provider</h1>');
  expect(html).toContain('<dt>Protocol</dt><dd>OpenID Connect</dd>');
  expect(html).toContain('<dt>Issuer</dt><dd>https://idp.example/realms/north</dd>');
  expect(html).toContain('<code class="ag-code">console</code>');
  expect(html).toContain('aria-label="Copy client ID"');
  expect(html).toContain('<dt>Bootstrap admin group</dt><dd>platform-admins</dd>');
  expect(html).toMatch(/<dt>Last sign-in<\/dt><dd><time[^>]*title="2026-12-01 10:00:00 UTC"/);
  expect(html).toMatch(/<dt>Last SCIM sync<\/dt><dd><time[^>]*title="2026-12-01 11:00:00 UTC"/);
  expect(html).toContain(`<code class="ag-code">${BASE}</code>`);
  const badge = (label: string, token: string, text: string) => new RegExp(`<dt>${label}</dt><dd><span class="ag-badge ${token}"><svg(?:(?!</dd>)[^])*?<span class="ag-badge-label">${text}</span>`);
  expect(html).toMatch(badge('Identity provider discovery', 'ag-status-allowed', 'Passing'));
  expect(html).toMatch(badge('Groups claim', 'ag-status-denied', 'Failing'));
  expect(html).toMatch(badge('Bootstrap admin group', 'ag-status-pending', 'Not known yet'));
  expect(html).toMatch(badge('SCIM sync', 'ag-status-pending', 'Not known yet'));
  expect(html).not.toContain('<dt></dt>');
  expect(html).not.toContain('future_check');

  api({ '/v1/identity/provider': { body: { ...PROVIDER, protocol: null, issuer: '', client_id: '', bootstrap_admin_group: null,
    last_login_at: null, last_scim_at: null } } });
  const empty = await page();
  expect(empty).toContain('<dt>Protocol</dt><dd>Not configured</dd>');
  expect(empty).toContain('<dt>Issuer</dt><dd>Not set</dd>');
  expect(empty).toContain('<dt>Client ID</dt><dd>Not set</dd>');
  expect(empty).toContain('<dt>Bootstrap admin group</dt><dd>Not set</dd>');
  expect(empty).toContain('<dt>Last sign-in</dt><dd>None recorded</dd>');
  expect(empty).toContain('<dt>Last SCIM sync</dt><dd>None recorded</dd>');
});

test('an operator gets PermissionDenied naming entitlement.manage', async () => {
  const calls = api({}, { role: 'operator', capabilities: ['agent.manage'] });
  const html = await page();
  expect(html).toContain('You do not have permission');
  expect(html).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(calls).toEqual(['/auth/session']);
  api({ '/v1/identity/provider': { status: 403, body: { code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'permission denied', request_id: '' } } });
  const denied = await page();
  expect(denied).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(denied).not.toContain('Generate token');
});

test('revoke confirms by label and keeps the row as revoked', async () => {
  const html = view({ pending: { kind: 'revoke', row: ROWS[1]! } });
  expect(html).toContain('Revoke this token?');
  expect(html).toMatch(/Token(<!-- -->)? <strong>Entra<\/strong>/);
  expect(html).toContain('<button type="button" class="ag-button ag-button-danger">Revoke token</button>');
  const fetch = browser([new Error('offline'), new Response(null, { status: 204 })]);
  expect(await revokeToken(uuid(2))).toEqual({ kind: 'ok', data: null });
  expect(fetch.mock.calls.map(call => [call[0], call[1]!.method])).toEqual([
    [`/v1/identity/scim-tokens/${uuid(2)}`, 'DELETE'], [`/v1/identity/scim-tokens/${uuid(2)}`, 'DELETE']]);
  expect((fetch.mock.calls[0]![1]!.headers as Record<string, string>)['X-CSRF-Token']).toBe('c1');
  expect(revokeMessage({ kind: 'ok', data: null })).toBeNull();
  expect(revokeMessage({ kind: 'not_found' })).toBe(REVOKE_GONE);
  expect(revokeMessage({ kind: 'retry' })).toBe(REVOKE_FAILED);
  expect(revokeMessage({ kind: 'forbidden' })).toBe(NO_PERMISSION);
  expect(revokeMessage({ kind: 'unauthenticated' })).toBe(SIGNED_OUT);

  browser([new Response(null, { status: 204 })]);
  panel().onAsk({ kind: 'revoke', row: ROWS[1]! });
  panel().onConfirm();
  await vi.waitFor(() => expect(hooks.refresh).toHaveBeenCalledTimes(1));
  expect(panel().state).toEqual({ shown: null, busy: false, message: '' });
  expect(panel().pending).toBeNull();

  // A 401 goes to sign-in, with no refresh.
  browser([failure(401)]);
  panel().onAsk({ kind: 'revoke', row: ROWS[0]! });
  panel().onConfirm();
  await vi.waitFor(() => expect(panel().state.message).toBe(SIGNED_OUT));
  expect(window.location.assign).toHaveBeenCalledTimes(1);
  expect(window.location.assign).toHaveBeenCalledWith(SIGN_IN);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
});

test('SCIM off hides the token section and skips the token read', async () => {
  const calls = api({ '/v1/identity/provider': { body: { ...PROVIDER, scim_enabled: false } } });
  const html = await page();
  expect(html).toContain('SCIM is off for this install, so there are no tokens to manage.');
  expect(html).toContain('<dt>SCIM base URL</dt><dd>SCIM is off</dd>');
  expect(html).not.toContain(BASE);
  expect(html).not.toContain('Generate token');
  expect(calls).not.toContain('/v1/identity/scim-tokens');
});

test('the token table shows label created last used and status', async () => {
  const calls = api();
  const html = await page();
  expect(calls).toContain('/v1/identity/scim-tokens');
  expect(html).toContain('<caption class="ag-table-caption">SCIM tokens</caption>');
  const time = (title: string) => `<td><time[^>]*title="2026-12-01 ${title} UTC"[^>]*>[^<]*</time></td>`;
  const badge = (token: string, icon: string, text: string) =>
    `<td><span class="ag-badge ${token}"><svg class="ag-icon" data-icon="${icon}"[^>]*><path[^>]*></path></svg><span class="ag-badge-label">${text}</span></span></td>`;
  const live = badge('ag-status-allowed', 'check', 'Live');
  expect(html).toMatch(new RegExp(`<td>Okta</td>${time('09:00:00')}${time('12:00:00')}${live}`));
  expect(html).toMatch(new RegExp(`<td>Entra</td>${time('08:00:00')}<td>Never</td>${live}`));
  expect(html).toMatch(new RegExp(`<td>Old Okta</td>${time('07:00:00')}${time('07:30:00')}${badge('ag-status-denied', 'close', 'Revoked')}<td></td>`));
  expect(html.match(/>Rotate<\/button>/g)).toHaveLength(2);
  expect(html.match(/>Revoke<\/button>/g)).toHaveLength(2);
  expect(html).toContain('>Generate token</button>');
  const readOnly = view({ canManage: false });
  expect(readOnly).not.toContain('Generate token');
  expect(readOnly).not.toContain('Rotate');
  expect(readOnly).not.toContain('>Actions</th>');
});

test('a malformed provider or token list is retry', async () => {
  for (const body of [{ ...PROVIDER, checks: null }, { ...PROVIDER, scim_enabled: 'yes' }, { ...PROVIDER, checks: ['scim_sync'] },
    { ...PROVIDER, last_login_at: 'yesterday' }, { ...PROVIDER, protocol: 'ldap' }, { ...PROVIDER, issuer: undefined },
    { ...PROVIDER, scim_enabled: undefined }]) {
    api({ '/v1/identity/provider': { body } });
    expect(await loadProvider()).toEqual({ kind: 'retry' });
  }
  api({ '/v1/identity/provider': { body: { ...PROVIDER, checks: null } } });
  const html = await page();
  expect(html).toContain('Something went wrong');
  expect(html).toContain('href="/setup/identity">Try again</a>');

  for (const item of [{ ...ITEMS[0], id: 'not-an-id' }, { ...ITEMS[0], label: '' }, { ...ITEMS[0], revoked_at: 'soon' },
    { ...ITEMS[0], last_used_at: 'soon' }]) {
    api({ '/v1/identity/scim-tokens': { body: { items: [item] } } });
    expect(await loadTokens()).toEqual({ kind: 'retry' });
  }
  api({ '/v1/identity/scim-tokens': { status: 503, body: { request_id: requestId } } });
  const tokens = await page();
  expect(tokens).toContain('<dt>Protocol</dt><dd>OpenID Connect</dd>');
  expect(tokens).toContain('Something went wrong');
  expect(tokens).toContain(requestId);
  expect(tokens).toContain('href="/setup/identity">Try again</a>');
  expect(tokens).not.toContain('Generate token');
});

test('a failed create names the problem', async () => {
  browser([Response.json({ id: uuid(9), created_at: at }, { status: 201 })]);
  const unshown = await createToken('Okta');
  expect(unshown).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(createMessage(unshown)).toBe(UNCONFIRMED);
  browser([Response.json({ id: uuid(9), token: TOKEN, created_at: at }, { status: 201 })]);
  expect(await createToken('Okta'), 'no base URL when the install names none').toEqual({ kind: 'shown', token: TOKEN });
  browser([failure(400)]);
  const field = await createToken('Okta');
  expect(field).toEqual({ kind: 'failed', outcome: { kind: 'field', fields: {} } });
  expect(createMessage(field)).toBe(BAD_LABEL);
  expect(createMessage({ kind: 'failed', outcome: { kind: 'forbidden' } })).toBe(NO_PERMISSION);
  expect(createMessage({ kind: 'failed', outcome: { kind: 'unauthenticated' } })).toBe(SIGNED_OUT);
  expect(createMessage({ kind: 'shown', token: TOKEN })).toBeNull();

  browser([]);
  for (const label of ['   ', 'x'.repeat(65)]) {
    panel().onGenerate(submit(label));
    expect(panel().fields).toEqual({ label: 'invalid' });
  }
  expect(panel().state.busy).toBe(false);

  // A 401 goes to sign-in, with no refresh.
  browser([failure(401)]);
  panel().onGenerate(submit('Okta'));
  await vi.waitFor(() => expect(panel().state.message).toBe(SIGNED_OUT));
  expect(window.location.assign).toHaveBeenCalledTimes(1);
  expect(window.location.assign).toHaveBeenCalledWith(SIGN_IN);
  expect(hooks.refresh).not.toHaveBeenCalled();
});

// Follows every value import (static, re-export and dynamic) from the client panel, at any depth.
function valueImports(source: string): string[] {
  return [/^(?:import|export)\s+(?!type\s)(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/gm, /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g]
    .flatMap(pattern => [...source.matchAll(pattern)].map(match => match[1]!));
}

// `./x.js` and `./x.jsx` name `./x.ts` and `./x.tsx`, as TypeScript and the bundler read them.
function resolveImport(from: string, specifier: string): string | null {
  const base = path.resolve(path.dirname(from), specifier);
  const stem = base.replace(/\.jsx?$/, '');
  for (const candidate of [base, `${stem}.ts`, `${stem}.tsx`, path.join(base, 'index.ts'), path.join(base, 'index.tsx')]) {
    try {
      if (/\.tsx?$/.test(candidate)) { readFileSync(candidate); return candidate; }
    } catch { /* try the next candidate */ }
  }
  return null;
}

test('the token panel imports nothing server only', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const entry = path.join(root, 'areas/setup/ScimTokens.tsx');
  const source = readFileSync(entry, 'utf8');
  expect(source.startsWith("'use client';\n")).toBe(true);
  const lines = source.split('\n').filter(line => line.includes("'./identity'"));
  expect(lines.length).toBeGreaterThan(0);
  for (const line of lines) expect(line).toMatch(/^import type \{[^}]*\} from '\.\/identity';$/);
  const seen = new Set<string>();
  const bare = new Set<string>();
  const unresolved: string[] = [];
  const queue = [entry];
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const specifier of valueImports(readFileSync(file, 'utf8'))) {
      if (!specifier.startsWith('.')) { bare.add(specifier); continue; }
      const next = resolveImport(file, specifier);
      if (next) queue.push(next);
      else unresolved.push(`${path.relative(root, file)}: ${specifier}`);
    }
  }
  expect(unresolved, 'every relative import resolves').toEqual([]);
  const files = [...seen].map(file => path.relative(root, file).split(path.sep).join('/'));
  expect(files, 'the walk follows imports').toContain('lib/api/mutate.ts');
  for (const server of ['lib/api/request.ts', 'lib/session/session.ts', 'areas/setup/identity.ts']) {
    expect(files, `the client panel reaches ${server}`).not.toContain(server);
  }
  expect([...bare]).not.toContain('next/headers');
});
