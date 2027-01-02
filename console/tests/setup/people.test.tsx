import { existsSync, readFileSync } from 'node:fs';
import { isValidElement, type ReactElement } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import PeoplePage from '../../app/(console)/setup/people/page';
import PersonPage from '../../app/(console)/setup/people/[id]/page';
import { endAllSessions, endDialog, endMessage, EndSessions } from '../../areas/setup/EndSessions';
import { PARTIAL_NOTE, idBefore } from '../../areas/setup/people';
import { ConfirmDialog } from '../../design';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined }) }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const ADMIN = ['agent.manage', 'directory.read', 'tool.register', 'mcp.register', 'policy.draft', 'a2a.grant',
  'marketplace.approve', 'tool.classify', 'delegation.grant', 'delegation.revoke', 'approval.decide', 'approval.deny',
  'riskcontext.approve', 'riskcontext.reject', 'policy.propose', 'kill.engage', 'kill.manage', 'agent.sponsor',
  'audit.read', 'entitlement.manage', 'session.manage'];
const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const id = uuid(1);
const cursor = uuid(5);
const auth = '/auth/session';
const users = '/v1/principals?limit=50';
const groups = `${users}&kind=group`;
const person = `/v1/identity/people/${id}`;
const sessions = `/v1/principals/${id}/sessions`;
const effective = `/v1/rbac/effective?principal=${id}&role=operator`;
const entry = `/v1/principals?limit=1&cursor=${uuid(0)}`;
const at = '2026-12-01T10:00:00Z';
const button = '>End all sessions</button>';
const detail = { principal_id: id, display_name: 'Priya Nair', user_name: 'priya@example.com',
  groups: [{ principal_id: uuid(3), display_name: 'Payments <b>team</b>' }, { principal_id: uuid(4), display_name: 'ops' }],
  mapped_role: 'operator', mapped_role_basis: 'mapping' };
const items = [{ principal_id: id, display_name: ' Priya <b>Nair</b> ', user_name: ' priya@example.com ' },
  { principal_id: uuid(2), display_name: '', user_name: 'amir@example.com' }];

function api(overrides: Record<string, unknown> = {}, capabilities = ADMIN) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const bodies: Record<string, unknown> = {
    [auth]: { principal_id: uuid(8), tenant_id: uuid(9), role: capabilities === ADMIN ? 'admin' : 'auditor',
      display_name: 'Viewer', capabilities, bootstrap_admin: capabilities === ADMIN, idle_expires_at: at, absolute_expires_at: at },
    [users]: { items, next_cursor: null }, [groups]: { items: detail.groups, next_cursor: cursor },
    [person]: detail,
    [entry]: { items: [{ principal_id: id, display_name: 'Priya Nair' }], next_cursor: id },
    [sessions]: { items: [{ ref: 'a'.repeat(32), browser: 'firefox', created_at: at, last_seen_at: at,
      idle_expires_at: at, absolute_expires_at: at }] },
    [effective]: { actions: [{ action: 'agent.manage', decision: 'allow' }, { action: 'agent.sponsor', decision: 'scoped' },
      { action: 'kill.engage', decision: 'deny' }] },
    ...overrides,
  };
  const reads: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname, search } = new URL(url);
    const key = pathname + search;
    reads.push(key);
    const body = bodies[key] ?? 404;
    if (body instanceof Response) return body.clone();
    return typeof body === 'number' ? Response.json({}, { status: body }) : Response.json(body);
  });
  return reads;
}

async function list(params: Record<string, string | string[] | undefined> = {}) {
  return render(await PeoplePage({ searchParams: Promise.resolve(params) }));
}
test('the people and groups tabs are a list with the current one marked', async () => {
  api({ [groups]: { items: detail.groups, next_cursor: null } });
  const people = await list();
  expect(people).toContain('<nav aria-label="Directory"><ul class="ag-tabs"><li><a class="ag-rail-link" href="/setup/people" aria-current="page">People</a></li><li><a class="ag-rail-link" href="/setup/people?kind=group">Groups</a></li></ul></nav>');
  const group = await list({ kind: 'group' });
  expect(group).toContain('aria-current="page">Groups</a>');
  expect(group).toContain('href="/setup/people">People</a>');
  expect(people).not.toContain('ag-table-page');
  expect(group).not.toContain('ag-table-page');
});

test('sign-in names show only to those the API shows them to', async () => {
  const header = '<th scope="col">Sign-in name</th>';
  api();
  expect(await list()).toContain(header);
  api({}, ['agent.manage', 'directory.read']);
  expect(await list()).toContain(header);
  api({}, ['entitlement.manage', 'directory.read']);
  expect(await list()).toContain(header);
  api({ [users]: { items: items.map(({ principal_id, display_name }) => ({ principal_id, display_name })), next_cursor: null } },
    ['audit.read', 'directory.read']);
  const audit = await list();
  expect(audit).not.toContain('Sign-in name');
  expect(audit).toContain('Priya');
  expect(audit).toContain('No name given');
});

async function page(value = id) {
  return render(await PersonPage({ params: Promise.resolve({ id: value }) }));
}
function writes() {
  const send = vi.fn<typeof fetch>();
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  vi.stubGlobal('fetch', send);
  return send;
}

test('a malformed cursor or unknown kind renders the bad-address state', async () => {
  for (const params of [{ cursor: 'abc' }, { kind: 'robot' }, { kind: ['user', 'group'] }]) {
    const reads = api();
    expect(await list(params)).toContain('This list address is not valid');
    expect(reads).toEqual([auth]);
  }
  const path = `${users}&cursor=${cursor}&kind=group`;
  const reads = api({ [path]: { items: detail.groups, next_cursor: null } });
  expect(await list({ cursor, kind: 'group' })).toContain('First page');
  expect(reads).toEqual([auth, path]);
  expect(await list({ kind: 'group' })).toContain(`rel="next" href="/setup/people?kind=group&amp;cursor=${cursor}"`);
  api({ [users]: { items, next_cursor: 'x' } });
  expect(await list()).toContain('Something went wrong');
});

test('the list says people are added in the identity provider', async () => {
  const reads = api();
  const html = await list();
  expect(reads).toEqual([auth, users]);
  expect(html).toContain('To add someone, add them there');
  expect(html).toContain(`href="/setup/people/${id}">Priya &lt;b&gt;Nair&lt;/b&gt;</a>`);
  expect(html).not.toContain('<b>Nair</b>');
  expect(html).toContain(`href="/setup/people/${uuid(2)}">amir@example.com</a>`);
  expect(html).toContain('<td>priya@example.com</td>');
  const groupPage = await list({ kind: 'group' });
  expect(groupPage).toContain('Payments');
  expect(groupPage).not.toContain('href="/setup/people/0');
  expect(groupPage).not.toContain('Sign-in name');
  api({ [users]: { items: items.map(({ principal_id, display_name }) => ({ principal_id, display_name })), next_cursor: null } }, ['audit.read', 'directory.read']);
  const audit = await list();
  expect(audit).toContain('Priya');
  expect(audit).toContain('No name given');
  expect(audit).not.toContain('href="/setup/people/0');
  api({ [users]: { items: [{ principal_id: 'x', display_name: 'Priya Nair' }], next_cursor: null } });
  expect(await list()).toContain('Something went wrong');
  api({ [users]: 403 });
  expect(await list()).toContain('<code class="ag-code">directory.read</code>');
});

test('a person address that is not an id reads nothing', async () => {
  for (const value of ['abc', id.toUpperCase()]) {
    const reads = api();
    expect(await page(value)).toContain('Not found');
    expect(reads).toEqual([auth]);
  }
});

test('groups and mapped role hidden without entitlement.manage', async () => {
  api();
  const html = await page();
  expect(html).toContain('<h1>Priya Nair</h1>');
  expect(html).toContain('<dt>Sign-in name</dt><dd>priya@example.com</dd>');
  expect(html).toContain('<dt>Mapped role</dt><dd>operator</dd>');
  expect(html).toContain('Given by the role mapping to one of their groups');
  expect(html).toContain('<li>Payments &lt;b&gt;team&lt;/b&gt;</li>');
  expect(html).toContain('comes from the groups claim');
  api({ [person]: { ...detail, mapped_role: 'admin', mapped_role_basis: 'bootstrap_group' } });
  expect(await page()).toContain('Member of the bootstrap admin group');
  api({ [person]: { ...detail, mapped_role_basis: 'none' } });
  expect(await page()).toContain('Something went wrong');
  api({ [person]: { ...detail, groups: [{ principal_id: 'x', display_name: 'ops' }] } });
  expect(await page()).toContain('Something went wrong');
  const reads = api({}, ['directory.read', 'session.manage']);
  const responder = await page();
  expect(reads).toEqual([auth, entry, sessions]);
  expect(responder).toContain(`<code class="ag-code">${id}</code>`);
  expect(responder).toContain(button);
  expect(responder).not.toContain('Mapped role');
  expect(responder).not.toContain('Payments');
  // Who may see a sign-in name is the API's rule: it leaves the name out, and the page adds no guess.
  expect(responder).toContain('<h1>Priya Nair</h1>');
  expect(responder).not.toContain('Sign-in name');
});

test('sessions and End all sessions hidden without session.manage', async () => {
  api();
  const admin = await page();
  expect(admin).toContain('Firefox');
  expect(admin).toContain(button);
  const reads = api({}, ADMIN.filter(value => value !== 'session.manage'));
  const manager = await page();
  expect(reads.some(path => path.endsWith('/sessions'))).toBe(false);
  expect(manager).not.toContain('aria-label="Sessions"');
  expect(manager).not.toContain(button);
  expect(manager).toContain('Mapped role');
  api({ [sessions]: { items: [] } });
  const empty = await page();
  expect(empty).toContain('No active sessions');
  expect(empty).not.toContain(button);
  // The control stays mounted with no sessions left, so its result message survives the refresh.
  const tree = await PersonPage({ params: Promise.resolve({ id }) }) as ReactElement<{ children: unknown[] }>;
  const panel = tree.props.children.find(child => isValidElement<{ title?: string }>(child) && child.props.title === 'Sessions') as
    ReactElement<{ actions: ReactElement }> | undefined;
  expect(panel?.props.actions?.type).toBe(EndSessions);
  expect(render(<EndSessions id={id} name="P" active={false} />)).not.toContain('<button');
  const row = { ref: 'b'.repeat(32), browser: 'constructor', created_at: at, last_seen_at: at,
    idle_expires_at: '2026-12-02T10:00:00Z', absolute_expires_at: '2026-12-03T10:00:00Z' };
  api({ [sessions]: { items: [row, { ...row, ref: 'c'.repeat(32), idle_expires_at: '2026-12-05T10:00:00Z',
    absolute_expires_at: '2026-12-04T10:00:00Z' }] } });
  const two = await page();
  expect(two).toContain('Other browser');
  expect(two).toContain('dateTime="2026-12-02T10:00:00.000Z"');
  expect(two).toContain('dateTime="2026-12-04T10:00:00.000Z"');
  expect(two).not.toContain('2026-12-03');
  expect(two).not.toContain('2026-12-05');
  api({ [sessions]: { items: [{ ...row, ref: 'bad' }] } });
  expect(await page()).toContain('Something went wrong');
});

test('end all sessions requires a reason and sends it', async () => {
  const send = writes().mockResolvedValueOnce(Response.json({ revoked: 2 }));
  for (const reason of ['   ', 'x'.repeat(501), 'a\nb', 'a\u200bb', 'a\u2028b', 'a\u2029b']) {
    expect(await endAllSessions(id, reason)).toStrictEqual({ kind: 'failed', outcome: { kind: 'field', fields: { reason: 'invalid' } } });
  }
  expect(send).not.toHaveBeenCalled();
  const result = await endAllSessions(id, '  Laptop stolen  ');
  expect(result).toStrictEqual({ kind: 'ended', count: 2 });
  expect(send).toHaveBeenCalledTimes(1);
  const [url, init] = send.mock.calls[0];
  expect(url).toBe(`${sessions}/revoke`);
  expect(init?.method).toBe('POST');
  const headers = new Headers(init?.headers);
  expect(headers.get('X-CSRF-Token')).toBe('c1');
  expect(headers.get('Idempotency-Key')).toBeTruthy();
  expect(JSON.parse(String(init?.body))).toStrictEqual({ reason: 'Laptop stolen' });
  expect(endMessage(result)).toBe('Ended 2 sessions.');
  expect(endMessage({ kind: 'ended', count: 1 })).toBe('Ended 1 session.');
  send.mockResolvedValueOnce(Response.json({ message: 'private' }, { status: 400 }));
  expect(endMessage(await endAllSessions(id, 'Laptop stolen'))).toContain('one line');
  for (const revoked of [-1, '2']) {
    send.mockResolvedValueOnce(Response.json({ revoked }));
    expect(await endAllSessions(id, 'Laptop stolen')).toStrictEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  }
  const dialog = render(<ConfirmDialog open {...endDialog('Priya <b>Nair</b>', id)} destructive onCancel={() => undefined} onConfirm={() => undefined} />);
  expect(dialog).toContain('>Reason</label>');
  expect(dialog).toContain('Sessions of <strong>Priya &lt;b&gt;Nair&lt;/b&gt;</strong>');
  expect(dialog).toContain(id);
  const control = render(<EndSessions id={id} name="Priya Nair" />);
  expect(control).toContain(button);
  expect(control).not.toContain('role="dialog"');
});

test('412 shows the cannot-resolve copy', async () => {
  api({ [sessions]: 412 });
  const html = await page();
  expect(html).toContain('cannot be looked up');
  expect(html).not.toContain(button);
  const send = writes().mockResolvedValueOnce(Response.json({}, { status: 412 }));
  const result = await endAllSessions(id, 'Laptop stolen');
  expect(result).toStrictEqual({ kind: 'unresolvable' });
  expect(endMessage(result)).toContain('cannot be looked up');
  send.mockResolvedValueOnce(Response.json({}, { status: 404 }));
  expect(endMessage(await endAllSessions(id, 'Laptop stolen'))).toContain('no longer in the directory');
});

test('the effective read sends principal and the mapped role and is skipped without one', async () => {
  const reads = api();
  const html = await page();
  expect(reads).toContain(effective);
  expect(html).toContain('<dt>agent.manage</dt><dd>Across the organisation</dd>');
  expect(html).toContain('<dt>agent.sponsor</dt><dd>On agents they sponsor or are bound to</dd>');
  expect(html).not.toContain('kill.engage');
  const without = api({ [person]: { ...detail, mapped_role: null, mapped_role_basis: 'none' } });
  const noRole = await page();
  expect(without.some(path => path.startsWith('/v1/rbac/effective'))).toBe(false);
  expect(noRole).toContain('<dd>No role</dd>');
  expect(noRole).toContain('With no role, this person holds no capabilities.');
  api({ [effective]: Response.json({ request_id: uuid(7) }, { status: 503 }) });
  const failed = await page();
  expect(failed).toContain(uuid(7));
  expect(failed).toContain('Payments');
});

test('the end sessions control imports nothing server only', () => {
  const entry = new URL('../../areas/setup/EndSessions.tsx', import.meta.url);
  const seen = new Set<string>();
  function visit(file: URL) {
    if (seen.has(file.href)) return;
    seen.add(file.href);
    const source = readFileSync(file, 'utf8');
    if (file === entry) expect(source.startsWith("'use client';")).toBe(true);
    expect(file.pathname).not.toMatch(/\/(areas\/setup\/people|lib\/session\/session|lib\/api\/request)\.ts$/);
    for (const [, path] of source.matchAll(/(?:\bfrom|\bimport)\s*\(?\s*['"]([^'"]+)['"]/g)) {
      expect(path).not.toMatch(/^(next\/headers|server-only)$/);
      if (!path.startsWith('.')) continue;
      const base = path.replace(/\.(jsx?|tsx?)$/, '');
      const child = ['.ts', '.tsx', '/index.ts'].map(ext => new URL(base + ext, file)).find(url => existsSync(url));
      expect(child, path).toBeDefined();
      if (child) visit(child);
    }
  }
  visit(entry);
});

test('whoever can read the directory sees who a person is', async () => {
  const reads = api({ [entry]: { items: [{ principal_id: id, display_name: 'Priya Nair', user_name: 'priya@example.com' }], next_cursor: null } }, ['agent.manage', 'directory.read']);
  const operator = await page();
  expect(reads).toEqual([auth, entry]);
  expect(operator).toContain('<h1>Priya Nair</h1>');
  expect(operator).toContain('<dt>Sign-in name</dt><dd>priya@example.com</dd>');
  expect(operator).toContain(PARTIAL_NOTE);
  for (const hidden of ['Mapped role', button, 'aria-label="Sessions"']) expect(operator).not.toContain(hidden);
  api();
  expect(await page()).not.toContain(PARTIAL_NOTE);
  // The next entry after a gap is someone else, never this person.
  for (const items of [[], [{ principal_id: uuid(2), display_name: 'Amir Khan' }]]) {
    api({ [entry]: { items, next_cursor: null } }, ['audit.read', 'directory.read']);
    const missing = await page();
    expect(missing).toContain('Not found');
    expect(missing).not.toContain('Amir');
    // Someone who left the directory may still have sessions to end.
    api({ [entry]: { items, next_cursor: null } }, ['directory.read', 'session.manage']);
    const responder = await page();
    expect(responder).toContain('<h1>Person</h1>');
    expect(responder).toContain(button);
    expect(responder).not.toContain('Amir');
  }
  const none = api({}, ['agent.manage']);
  expect(await page()).toContain('<code class="ag-code">directory.read</code>');
  expect(none).toEqual([auth]);
  const responder = api({}, ['session.manage']);
  expect(await page()).toContain('<h1>Person</h1>');
  expect(responder).toEqual([auth, sessions]);
});

test('the ID before borrows across its groups', () => {
  expect(idBefore('0189abcd-0000-7000-8000-000000000000')).toBe('0189abcd-0000-7000-7fff-ffffffffffff');
  expect(idBefore('00000000-0000-0000-0000-000000000001')).toBe('00000000-0000-0000-0000-000000000000');
  expect(idBefore('00000000-0000-0000-0000-000000000000')).toBeNull();
});
