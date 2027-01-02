import { readFileSync } from 'node:fs';
import path from 'node:path';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import AccountPage from '../../app/(console)/account/page';
import { loadEffective, loadSessions, type SessionRow } from '../../areas/account/account';
import { endSession, SessionList, SessionsView, type SessionsState, settle, signOutEverywhere } from '../../areas/account/SessionList';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
// With `held` set, useState keeps its value here, so a test can call SessionList as a function and drive its handlers.
const hooks = vi.hoisted(() => ({ held: null as { value?: unknown } | null, refresh: vi.fn() }));
vi.mock('react', async importOriginal => {
  const actual = await importOriginal<typeof import('react')>();
  const useState = (initial: unknown) => {
    const { held } = hooks;
    if (!held) return actual.useState(initial);
    if (!('value' in held)) held.value = initial;
    return [held.value, (next: unknown) => { held.value = next; }];
  };
  return { ...actual, useState };
});
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh }) }));
afterEach(() => { hooks.held = null; vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const OLD = '1'.repeat(32);
const NEW = '2'.repeat(32);
const MID = '3'.repeat(32);
const requestId = '01890000-0000-7000-8000-000000000001';
const future = '2030-01-01T00:00:00Z';

function item(ref: string, created: string, current: boolean, browser = 'firefox') {
  const seen = created.replace(':00:00Z', ':05:00Z');
  return { ref, browser, current, created_at: created, last_seen_at: seen,
    idle_expires_at: '2030-01-01T00:30:00Z', absolute_expires_at: '2030-01-01T12:00:00Z' };
}

const ITEMS = [item(OLD, '2026-12-01T08:00:00Z', false, 'chrome'), item(NEW, '2026-12-01T10:00:00Z', true),
  item(MID, '2026-12-01T09:00:00Z', false, 'safari')];

function row(ref: string, current: boolean, browser: SessionRow['browser'] = 'firefox'): SessionRow {
  return { ref, browser, current, createdAt: '2026-12-01T10:00:00Z', lastSeenAt: '2026-12-01T10:05:00Z',
    idleExpiresAt: '2030-01-01T00:30:00Z', absoluteExpiresAt: '2030-01-01T12:00:00Z' };
}

type Bodies = Record<string, { status?: number; body: unknown }>;

function api(overrides: Bodies = {}, session: Record<string, unknown> = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const bodies: Bodies = {
    '/auth/session': { body: { principal_id: 'p', tenant_id: 'placeholder-tenant', tenant_name: 'North', display_name: 'Sam Okafor',
      role: 'operator', capabilities: ['agent.manage'], idle_expires_at: future, absolute_expires_at: future, ...session } },
    '/auth/sessions': { body: { items: ITEMS } },
    '/v1/rbac/effective': { body: { actions: [
      { action: 'agent.manage', decision: 'allow' }, { action: 'kill.recover.check', decision: 'deny' },
      { action: 'approval.decide', decision: 'scoped' }] } },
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
  const node = await AccountPage();
  return render(node);
}

function browser(responses: (number | Error)[]) {
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { assign } });
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const fetch = vi.fn<typeof globalThis.fetch>();
  for (const response of responses) {
    if (response instanceof Error) fetch.mockRejectedValueOnce(response);
    else fetch.mockResolvedValueOnce(new Response(null, { status: response }));
  }
  vi.stubGlobal('fetch', fetch);
  return { assign, fetch };
}

function view(state: Partial<SessionsState>, rows = [row(NEW, true), row(OLD, false, 'edge')]) {
  const noop = () => undefined;
  return render(<SessionsView rows={rows} state={{ pending: null, busy: false, failed: null, ...state }}
    onEnd={noop} onEverywhere={noop} onConfirm={noop} onCancel={noop} />);
}

test('lists sessions newest first and marks this session', async () => {
  api();
  const outcome = await loadSessions();
  expect(outcome.kind).toBe('ok');
  const rows = outcome.kind === 'ok' ? outcome.data : [];
  expect(rows.map(each => each.ref)).toEqual([NEW, MID, OLD]);
  expect(rows.map(each => each.current)).toEqual([true, false, false]);
  expect(rows[0]).toEqual({ ref: NEW, browser: 'firefox', current: true, createdAt: '2026-12-01T10:00:00Z',
    lastSeenAt: '2026-12-01T10:05:00Z', idleExpiresAt: '2030-01-01T00:30:00Z', absoluteExpiresAt: '2030-01-01T12:00:00Z' });
  const html = await page();
  const order = ['2026-12-01 10:00:00 UTC', '2026-12-01 09:00:00 UTC', '2026-12-01 08:00:00 UTC'].map(title => html.indexOf(`title="${title}"`));
  expect(order.every(index => index > 0)).toBe(true);
  expect([...order].sort((a, b) => a - b)).toEqual(order);
  expect(html).toContain('title="2026-12-01 10:05:00 UTC"');
  expect(html.split('This session').length).toBe(2);
  const newest = html.slice(html.indexOf('<tbody>'), order[1]);
  expect(newest).toContain('Firefox');
  expect(newest).toContain('This session');
  expect(html).toContain('Chrome');
  expect(html).toContain('Safari');
  expect(html.split('>End</button>').length).toBe(4);
  expect(html).toContain('Sign out everywhere');
  expect(html).toContain('title="2030-01-01 00:30:00 UTC"');
  expect(html).not.toContain('title="2030-01-01 12:00:00 UTC"');
});

test('ending the current session goes to /', async () => {
  const { assign, fetch } = browser([204, 401]);
  expect(await endSession(row(NEW, true))).toBe('signed-out');
  expect(fetch).toHaveBeenCalledWith(`/auth/sessions/${NEW}`, expect.objectContaining({
    method: 'DELETE', headers: expect.objectContaining({ 'X-CSRF-Token': 'c1' }) }));
  expect(assign).toHaveBeenCalledWith('/');
  assign.mockClear();
  expect(await endSession(row(OLD, false))).toBe('signed-out');
  expect(assign).toHaveBeenCalledWith('/');
});

test('ending another session keeps the page', async () => {
  const { assign, fetch } = browser([204, 404, 503, 403]);
  expect(await endSession(row(OLD, false))).toBe('ended');
  expect(await endSession(row(OLD, false))).toBe('ended');
  expect(await endSession(row(OLD, false))).toBe('failed');
  expect(await endSession(row(NEW, true))).toBe('failed');
  expect(fetch).toHaveBeenCalledTimes(4);
  expect(assign).not.toHaveBeenCalled();
});

test('sign out everywhere treats 204 and 401 as signed out', async () => {
  for (const responses of [[204], [401], [new Error('offline'), 401]]) {
    const { assign, fetch } = browser(responses);
    expect(await signOutEverywhere()).toBe('signed-out');
    expect(fetch).toHaveBeenCalledTimes(responses.length);
    expect(fetch).toHaveBeenCalledWith('/auth/sessions/revoke-all', expect.objectContaining({
      method: 'POST', headers: expect.objectContaining({ 'X-CSRF-Token': 'c1' }) }));
    expect(assign).toHaveBeenCalledWith('/');
    expect(assign).toHaveBeenCalledTimes(1);
  }
});

test('sign out everywhere on 503 shows the error and stays', async () => {
  for (const status of [503, 403]) {
    const { assign } = browser([status]);
    expect(await signOutEverywhere()).toBe('failed');
    expect(assign).not.toHaveBeenCalled();
  }
  const html = view({ failed: 'all' });
  expect(html).toContain('role="alert"');
  expect(html).toContain('Sign out everywhere failed. Try again.');
  expect(html).toContain('This session');
  expect(view({ failed: 'one' })).toContain('The session could not be ended. Try again.');
  expect(view({})).not.toContain('role="alert"');
});

test('the confirm dialogs name the session or all your sessions', () => {
  expect(view({})).not.toContain('role="dialog"');
  const one = view({ pending: { kind: 'one', row: row(OLD, false, 'edge') } });
  expect(one).toContain('role="dialog"');
  expect(one).toContain('Session <strong>Edge, signed in 2026-12-01 10:00:00 UTC</strong>');
  expect(one).toContain('>End session</button>');
  const all = view({ pending: { kind: 'all' } });
  expect(all).toContain('Ends <strong>All your sessions</strong>');
  expect(all.split('>Sign out everywhere</button>').length).toBe(3);
  const busy = view({ pending: { kind: 'all' }, busy: true });
  expect(busy.split('class="ag-button ag-button-danger" disabled="">Sign out everywhere</button>').length).toBe(3);
  expect(busy.split('>End</button>').length).toBe(3);
  expect(busy.split('class="ag-button" disabled="">End</button>').length).toBe(3);
  expect(all).not.toContain('disabled="">Sign out everywhere');
  expect(all).not.toContain('disabled="">End');
});

test('capabilities hide deny and mark scoped', async () => {
  const calls = api();
  expect(await loadEffective()).toEqual({ kind: 'ok', data: [
    { action: 'agent.manage', decision: 'allow' }, { action: 'approval.decide', decision: 'scoped' }] });
  expect(calls).toEqual(['/v1/rbac/effective']);
  const html = await page();
  expect(html).toContain('<dt>agent.manage</dt><dd>Across the organisation</dd>');
  expect(html).toContain('<dt>approval.decide</dt><dd>On agents you sponsor or are bound to</dd>');
  expect(html).not.toContain('kill.recover.check');
});

test('loadEffective sends only the parameters it is given', async () => {
  const calls = api();
  const principal = '01890000-0000-7000-8000-0000000000aa';
  await loadEffective(principal, 'operator');
  await loadEffective('', '');
  expect(calls).toEqual([`/v1/rbac/effective?principal=${principal}&role=operator`, '/v1/rbac/effective']);
  api({ '/v1/rbac/effective': { body: { actions: [{ action: 'agent.manage', decision: 'allow' }, { decision: 'allow' }] } } });
  expect(await loadEffective()).toEqual({ kind: 'retry' });
  api({ '/v1/rbac/effective': { status: 403, body: { details: [] } } });
  expect(await loadEffective()).toEqual({ kind: 'forbidden' });
});

test('a 503 on the sessions read renders the retry state with its request ID', async () => {
  api({ '/auth/sessions': { status: 503, body: { request_id: requestId } } });
  expect(await loadSessions()).toEqual({ kind: 'retry', requestId });
  const html = await page();
  expect(html).toContain('Something went wrong');
  expect(html).toContain(requestId);
  expect(html).toContain('href="/account">Try again</a>');
  expect(html).not.toContain('Sign out everywhere');
  expect(html).toContain('Sam Okafor');
});

test('a malformed sessions body is retry and an unknown browser is other', async () => {
  for (const body of [{}, { items: null }, { items: [{ ...ITEMS[0], ref: 'not-a-ref' }] }, { items: [{ ...ITEMS[0], current: 'yes' }] },
    { items: [{ ...ITEMS[0], created_at: 'later' }] }]) {
    api({ '/auth/sessions': { body } });
    expect(await loadSessions()).toEqual({ kind: 'retry' });
  }
  api({ '/auth/sessions': { body: { items: [{ ...ITEMS[0], browser: 'opera' }] } } });
  const outcome = await loadSessions();
  expect(outcome.kind === 'ok' && outcome.data.map(each => each.browser)).toEqual(['other']);
  expect(await page()).toContain('Other browser');
});

test('the account page shows name role and organisation', async () => {
  api();
  const html = await page();
  expect(html).toContain('<h1>My account</h1>');
  expect(html).toContain('<dt>Name</dt><dd>Sam Okafor</dd>');
  expect(html).toContain('<dt>Role</dt><dd>operator</dd>');
  expect(html).toContain('<dt>Organisation</dt><dd>North</dd>');
  expect(html).not.toMatch(/\sstyle=/);
  api({}, { tenant_name: undefined, display_name: '<b>x</b>' });
  const unnamed = await page();
  expect(unnamed).toContain('<dt>Name</dt><dd>&lt;b&gt;x&lt;/b&gt;</dd>');
  expect(unnamed).toContain('placeholder-tenant');
  expect(unnamed).toContain('Copy organisation ID');
  api({}, { display_name: '' });
  expect(await page()).toContain('<dt>Name</dt><dd>Not given by your identity provider</dd>');
});

test('a person with no role is told so and the effective read is skipped', async () => {
  const calls = api({}, { role: '', capabilities: [] });
  const html = await page();
  expect(html).toContain('<dt>Role</dt><dd>No role</dd>');
  expect(html).toContain('Your groups in the identity provider give you no role, so you hold no capabilities.');
  expect(calls).not.toContain('/v1/rbac/effective');
  expect(calls).toContain('/auth/sessions');
});

test('a finished confirm shows the failure or refreshes the list', () => {
  const one = { kind: 'one', row: row(OLD, false) } as const;
  const all = { kind: 'all' } as const;
  expect(settle(all, 'failed')).toEqual({ state: { pending: null, busy: false, failed: 'all' }, refresh: false });
  expect(settle(one, 'failed')).toEqual({ state: { pending: null, busy: false, failed: 'one' }, refresh: false });
  expect(settle(one, 'ended')).toEqual({ state: { pending: null, busy: false, failed: null }, refresh: true });
  expect(settle(all, 'signed-out')).toBeNull();
  expect(settle(one, 'signed-out')).toBeNull();
});

test('the session list imports nothing server only', () => {
  const source = readFileSync(path.resolve(__dirname, '../../areas/account/SessionList.tsx'), 'utf8');
  expect(source.startsWith("'use client';\n")).toBe(true);
  // Line by line, so that a bare side-effect import of the server module fails too.
  const lines = source.split('\n').filter(line => line.includes('./account'));
  expect(lines.length).toBeGreaterThan(0);
  for (const line of lines) expect(line).toMatch(/^import type \{[^}]*\} from '\.\/account';$/);
  expect(source).not.toMatch(/next\/headers|lib\/api\/request|lib\/session\/session/);
});

test('a failed or empty effective read says so', async () => {
  api({ '/v1/rbac/effective': { body: {} } });
  expect(await loadEffective()).toEqual({ kind: 'retry' });
  api({ '/v1/rbac/effective': { status: 503, body: { request_id: requestId } } });
  const failed = await page();
  const panel = failed.slice(failed.indexOf('Capabilities'), failed.indexOf('Your sessions'));
  expect(panel).toContain('Something went wrong');
  expect(panel).toContain(requestId);
  expect(failed).not.toContain('holds no capabilities');
  for (const actions of [[], [{ action: 'kill.recover.check', decision: 'deny' }]]) {
    api({ '/v1/rbac/effective': { body: { actions } } });
    const html = await page();
    expect(html).toContain('Your role holds no capabilities.');
    expect(html).not.toContain('kill.recover.check');
  }
});

test('the session list sends one request at a time and ignores cancel while busy', async () => {
  const { assign, fetch } = browser([]);
  const answers: ((response: Response) => void)[] = [];
  fetch.mockImplementation(() => new Promise<Response>(resolve => { answers.push(resolve); }));
  const tick = () => new Promise(resolve => setTimeout(resolve, 0));
  hooks.held = {};
  hooks.refresh.mockClear();
  const rows = [row(NEW, true), row(OLD, false, 'edge')];
  // Each call is one render: fresh handlers that see the latest state.
  const list = () => SessionList({ rows }).props as Parameters<typeof SessionsView>[0];

  list().onEnd(rows[1]!);
  expect(list().state).toEqual({ pending: { kind: 'one', row: rows[1] }, busy: false, failed: null });
  list().onCancel();
  expect(list().state.pending).toBeNull();

  list().onEnd(rows[1]!);
  list().onConfirm();
  const busy = { pending: { kind: 'one', row: rows[1] }, busy: true, failed: null };
  expect(list().state).toEqual(busy);
  list().onConfirm();
  await tick();
  expect(fetch.mock.calls.map(call => call[0])).toEqual([`/auth/sessions/${OLD}`]);
  list().onCancel();
  expect(list().state).toEqual(busy);

  answers[0]!(new Response(null, { status: 204 }));
  await vi.waitFor(() => expect(list().state).toEqual({ pending: null, busy: false, failed: null }));
  expect(hooks.refresh).toHaveBeenCalledTimes(1);

  list().onEverywhere();
  list().onConfirm();
  await tick();
  expect(fetch.mock.calls.map(call => call[0])).toEqual([`/auth/sessions/${OLD}`, '/auth/sessions/revoke-all']);
  answers[1]!(new Response(null, { status: 204 }));
  await vi.waitFor(() => expect(assign).toHaveBeenCalledWith('/'));
  await tick();
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
});
