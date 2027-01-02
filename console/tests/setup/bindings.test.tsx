import { readFileSync } from 'node:fs';
import { type ComponentProps, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import BindingsPage from '../../app/(console)/setup/bindings/page';
import { nameFor, pickerOptions, principalNames } from '../../areas/setup/bindings';
import {
  BindingForm, BindingList, createBinding, createMessage, type ListedBinding, parseSubject, revokeBinding, revokeMessage, revokeTarget,
} from '../../areas/setup/BindingForm';
import { ConfirmDialog } from '../../design/components/ConfirmDialog';
import { DataTable } from '../../design/components/DataTable';
import { Form } from '../../design/components/Form';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0, refresh: vi.fn() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh }) }));
// With `slots` set, useState keeps its values here in call order, so a test can call a component as a function and drive
// its handlers; `index` restarts at every call (one call is one render).
vi.mock('react', async importOriginal => {
  const actual = await importOriginal<typeof import('react')>();
  const useState = (initial: unknown) => {
    const { slots } = hooks;
    if (!slots) return actual.useState(initial);
    const slot = hooks.index++;
    if (!(slot in slots)) slots[slot] = initial;
    return [slots[slot], (next: unknown) => { slots[slot] = typeof next === 'function' ? next(slots[slot]) : next; }];
  };
  return { ...actual, useState };
});
afterEach(() => { hooks.slots = null; hooks.refresh.mockClear(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const ADMIN = ['agent.manage', 'directory.read', 'tool.register', 'mcp.register', 'policy.draft', 'a2a.grant',
  'marketplace.approve', 'tool.classify', 'delegation.grant', 'delegation.revoke', 'approval.decide', 'approval.deny',
  'riskcontext.approve', 'riskcontext.reject', 'policy.propose', 'kill.engage', 'kill.manage', 'agent.sponsor',
  'audit.read', 'entitlement.manage', 'session.manage'];
const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const [person, payments, platform, unknownOwner, binding, cursor] = [1, 2, 3, 4, 5, 6].map(uuid);
const at = '2026-12-01T10:00:00Z';
const users = '/v1/principals?limit=200';
const groups = `${users}&kind=group`;
const path = '/v1/rbac/role-bindings';
const list = `${path}?limit=100`;
const team = 'Payments <b>team</b>';
function row(id: string, kind: string, subject: string, owner: string) {
  return { id, subject: { kind, id: subject }, scope: { kind: 'agent_set', owner_group_id: owner }, created_at: at };
}
const items = [row(binding, 'principal', person, payments), row(uuid(7), 'group', platform, unknownOwner),
  row(uuid(8), 'principal', payments, platform)];

function api(overrides: Record<string, unknown> = {}, capabilities = ADMIN) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const bodies: Record<string, unknown> = {
    '/auth/session': { principal_id: person, tenant_id: uuid(9), role: capabilities === ADMIN ? 'admin' : 'auditor',
      display_name: 'Priya Nair', capabilities, bootstrap_admin: capabilities === ADMIN, idle_expires_at: at, absolute_expires_at: at },
    [users]: { items: [{ principal_id: person, display_name: ' ', user_name: ' Priya Nair ' },
      { principal_id: uuid(10), display_name: '' }], next_cursor: null },
    [groups]: { items: [{ principal_id: platform, display_name: 'Platform' },
      { principal_id: payments, display_name: team }], next_cursor: null },
    [list]: { items, next_cursor: null },
    ...overrides,
  };
  const reads: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname, search } = new URL(url);
    const key = pathname + search;
    reads.push(key);
    const body = bodies[key] ?? 404;
    return typeof body === 'number' ? Response.json({}, { status: body }) : Response.json(body);
  });
  return reads;
}

async function page(params: Record<string, string | string[]> = {}) {
  return render(await BindingsPage({ searchParams: Promise.resolve(params) }));
}

function writes() {
  const send = vi.fn<typeof fetch>();
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  vi.stubGlobal('fetch', send);
  return send;
}

test('names come from the principal pages and unknown ids show as copyable IDs', async () => {
  const reads = api();
  const names = await principalNames();
  expect(reads).toEqual([users, groups]);
  expect(names.get(person)).toEqual({ name: 'Priya Nair', kind: 'user' });
  expect(names.has(uuid(10))).toBe(false);
  expect(names.get(payments)).toEqual({ name: team, kind: 'group' });
  expect(nameFor(names, payments, 'user')).toBeNull();
  const html = await page();
  expect(html).toContain('<td>Priya Nair</td>');
  expect(html).toContain('<td>Payments &lt;b&gt;team&lt;/b&gt;</td>');
  expect(html).toContain('<td>Platform (group)</td>');
  expect(html).not.toContain('<b>team</b>');
  for (const id of [unknownOwner, payments]) expect(html).toContain(`<code class="ag-code">${id}</code>`);
  api({ [groups]: 403 });
  expect(await principalNames()).toEqual(new Map([[person, { name: 'Priya Nair', kind: 'user' }]]));
  // A failed read of the groups is not "no groups".
  const failed = await page();
  expect(failed).toContain('The groups could not be read, so a binding cannot be added now.');
  expect(failed).not.toContain('Owner groups come from your identity provider');
  expect(failed).not.toContain('aria-label="Add a binding"');
});

test('create sends agent-owner and an agent set scope', async () => {
  api();
  expect(pickerOptions(await principalNames())).toEqual({
    subjects: [{ value: `principal:${person}`, label: 'Priya Nair (person)' },
      { value: `group:${payments}`, label: `${team} (group)` }, { value: `group:${platform}`, label: 'Platform (group)' }],
    groups: [{ value: payments, label: team }, { value: platform, label: 'Platform' }],
  });
  expect(parseSubject(`group:${platform}`)).toEqual({ kind: 'group', id: platform });
  expect(parseSubject(`principal:${person}`)).toEqual({ kind: 'principal', id: person });
  for (const value of ['', `admin:${person}`, `principal:${person.toUpperCase()}`]) expect(parseSubject(value)).toBeNull();
  const send = writes().mockResolvedValue(Response.json(items[0], { status: 201 }));
  const subject = { kind: 'group', id: platform, extra: true } as const;
  expect((await createBinding(subject, payments)).kind).toBe('ok');
  expect(send).toHaveBeenCalledTimes(1);
  const [url, init] = send.mock.calls[0];
  expect(url).toBe(path);
  expect(init?.method).toBe('POST');
  const headers = new Headers(init?.headers);
  expect(headers.get('X-CSRF-Token')).toBe('c1');
  expect(headers.get('Idempotency-Key')).toBeTruthy();
  expect(JSON.parse(String(init?.body))).toStrictEqual({ subject: { kind: 'group', id: platform },
    role: 'agent-owner', scope: { kind: 'agent_set', owner_group_id: payments } });
});

test('create is not retried', async () => {
  const send = writes().mockRejectedValue(new Error('offline'));
  const outcome = await createBinding({ kind: 'principal', id: person }, payments);
  expect(outcome).toStrictEqual({ kind: 'retry' });
  expect(send).toHaveBeenCalledTimes(1);
  expect(createMessage(outcome)).toBe('The binding may not have been saved. Reload to check the list before you try again.');
});

test('409 shows the already-bound copy', async () => {
  const body = { code: 'ERROR_CODE_V1_ALREADY_EXISTS', message: 'conflict <b>x</b>', request_id: uuid(11) };
  const send = writes();
  for (const status of [409, 400, 403]) send.mockResolvedValueOnce(Response.json(body, { status }));
  const create = () => createBinding({ kind: 'principal', id: person }, payments);
  const outcome = await create();
  expect(outcome).toStrictEqual({ kind: 'conflict' });
  expect(createMessage(outcome)).toContain('already bound');
  expect(createMessage(outcome)).not.toContain(body.message);
  expect(createMessage(outcome)).not.toContain(body.request_id);
  expect(createMessage(await create())).toBe('The person, group or owner group was not accepted. It may have been removed in your identity provider. Reload and try again.');
  expect(createMessage(await create())).toBe('You do not have permission to change bindings. This needs entitlement.manage.');
});

test('revoke confirm names subject and owner group', async () => {
  const dialog = render(<ConfirmDialog open destructive title="Revoke this binding?" confirmLabel="Revoke binding"
    target={revokeTarget('Priya Nair', team, binding)} onConfirm={() => undefined} onCancel={() => undefined} />);
  expect(dialog).toContain('Binding of <strong>Priya Nair to the agents of Payments &lt;b&gt;team&lt;/b&gt;</strong>');
  expect(dialog).toContain(binding);
  const send = writes().mockResolvedValueOnce(new Response(null, { status: 204 }));
  expect((await revokeBinding(binding)).kind).toBe('ok');
  expect(send).toHaveBeenCalledTimes(1);
  expect(send).toHaveBeenCalledWith(`${path}/${binding}`, expect.objectContaining({ method: 'DELETE' }));
  send.mockClear().mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce(new Response(null, { status: 204 }));
  expect((await revokeBinding(binding)).kind).toBe('ok');
  expect(send).toHaveBeenCalledTimes(2);
  send.mockResolvedValueOnce(Response.json({}, { status: 404 }));
  expect(revokeMessage(await revokeBinding(binding))).toContain('already revoked');
});

test('an auditor sees the list without Add or Revoke', async () => {
  api({}, ['audit.read', 'directory.read']);
  const audit = await page();
  expect(audit).toContain('<td>Priya Nair</td>');
  expect(audit).toContain('<td>Payments &lt;b&gt;team&lt;/b&gt;</td>');
  expect(audit).not.toContain('aria-label="Add a binding"');
  expect(audit).not.toContain('>Revoke</button>');
  api();
  const admin = await page();
  expect(admin).toContain('aria-label="Add a binding"');
  expect(admin).toContain(`value="principal:${person}"`);
  expect(admin).toContain('>Revoke</button>');
});

test('a refused or malformed bindings list renders its outcome state', async () => {
  const reads = api({ [list]: 403 });
  expect(await page()).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(reads).toEqual(['/auth/session', list]);
  for (const body of [{ items: [{ id: 'x' }], next_cursor: null }, { items, next_cursor: 'bad' }, {}]) {
    api({ [list]: body });
    expect(await page()).toContain('Something went wrong');
  }
});

test('a bindings cursor that is not a UUID renders the bad-address state', async () => {
  for (const value of ['abc', ['a', 'b']]) {
    const reads = api();
    expect(await page({ cursor: value })).toContain('This list address is not valid');
    expect(reads).toEqual(['/auth/session']);
  }
  const next = `${list}&cursor=${cursor}`;
  const reads = api({ [next]: { items, next_cursor: uuid(12) } });
  const html = await page({ cursor });
  expect(reads).toContain(next);
  expect(html).toContain('First page');
  expect(html).toContain(`rel="next" href="/setup/bindings?cursor=${uuid(12)}"`);
});

test('the client form never imports server reads', () => {
  const source = readFileSync(new URL('../../areas/setup/BindingForm.tsx', import.meta.url), 'utf8');
  expect(source.startsWith("'use client';")).toBe(true);
  expect(source).not.toMatch(/from '\.\/bindings'|lib\/api\/request|next\/headers/);
});

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  return [node, ...elements(node.props.children as ReactNode)];
}
const find = (node: ReactNode, type: unknown) => elements(node).find(element => element.type === type);
/** One mounted component: its state lives here, and `props` can change as a refresh changes them. */
function mounted<C extends (props: any) => ReactNode>(component: C, first: ComponentProps<C>) {
  const slots: unknown[] = [];
  let props = first;
  const tree = () => {
    hooks.slots = slots;
    hooks.index = 0;
    try { return component(props); } finally { hooks.slots = null; }
  };
  return { tree, html: () => render(tree()), refreshed: (next: Partial<ComponentProps<C>>) => { props = { ...props, ...next }; } };
}
const settle = async () => { for (let turn = 0; turn < 20; turn += 1) await new Promise(resolve => setImmediate(resolve)); };

const listed = (n: number, subject: string | null = 'Priya Nair'): ListedBinding => ({ id: uuid(n), subject: { kind: 'principal', id: person }, ownerGroupId: payments,
  createdAt: at, names: { subject, ownerGroup: 'Platform' } });

test('an already revoked binding keeps its notice when its row goes', async () => {
  const list = mounted(BindingList, { rows: [listed(20), listed(21, null)], page: { filters: {}, invalid: false }, nextCursor: null, canManage: true });
  const revoke = async (index: number) => {
    const { rows, columns } = find(list.tree(), DataTable)!.props;
    (columns.at(-1).cell(rows[index]) as ReactElement<Props>).props.onClick();
    expect(find(list.tree(), ConfirmDialog)!.props).toMatchObject({ open: true, destructive: true, target: { id: rows[index].id } });
    find(list.tree(), ConfirmDialog)!.props.onConfirm();
    await settle();
  };
  const send = writes().mockResolvedValueOnce(Response.json({}, { status: 404 }));
  await revoke(0);
  expect(send.mock.calls.map(call => call[0])).toEqual([`${path}/${uuid(20)}`]);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  list.refreshed({ rows: [listed(21, null)] });
  expect(list.html()).toContain('This binding was already revoked.');
  expect(list.html()).toContain('<p>Priya Nair to the agents of Platform</p>');
  expect(list.html()).not.toContain('role="dialog"');
  send.mockResolvedValueOnce(new Response(null, { status: 204 }));
  await revoke(0);
  list.refreshed({ rows: [] });
  expect(list.html()).toContain('Binding revoked.');
  expect(list.html()).toContain(`<p>${person} to the agents of Platform</p>`);
  expect(list.html()).toContain('No bindings yet');
});

test('two of the same name can be told apart', async () => {
  const [one, two, three, first, second] = [30, 31, 32, 33, 34].map(uuid);
  api({ [users]: { items: [{ principal_id: one, display_name: 'Sam Lee', user_name: 'sam@example.com' }, { principal_id: two, display_name: 'Sam Lee' },
    { principal_id: three, display_name: 'Ops', user_name: 'ops@example.com' }], next_cursor: null },
  [groups]: { items: [{ principal_id: first, display_name: 'Ops' }, { principal_id: second, display_name: 'Ops' }], next_cursor: null } });
  const html = await page();
  expect(html).toContain(`<option value="principal:${one}">Sam Lee, sam@example.com (person)</option>`);
  // IDs made close together start alike, so the end of the ID is shown.
  expect(html).toContain(`<option value="principal:${two}">Sam Lee, ID ending 00000031 (person)</option>`);
  expect(html).toContain(`<option value="principal:${three}">Ops (person)</option>`);
  expect(html).toContain(`<option value="group:${first}">Ops, ID ending 00000033 (group)</option>`);
  expect(html).toContain(`<option value="${second}">Ops, ID ending 00000034</option>`);
});

test('nothing is chosen for the person and both choices are asked for at once', async () => {
  const form = mounted(BindingForm, { subjects: [{ value: `principal:${person}`, label: 'Priya Nair (person)' }], groups: [{ value: payments, label: 'Payments' }] });
  expect(form.html().match(/<option value="">Choose…<\/option><option/g)).toHaveLength(2);
  const send = writes();
  const submit = async (values: Record<string, string>) => {
    vi.stubGlobal('FormData', class { get(name: string) { return values[name] ?? null; } });
    const preventDefault = vi.fn();
    find(form.tree(), Form)!.props.onSubmit({ preventDefault, currentTarget: {} });
    expect(preventDefault).toHaveBeenCalledTimes(1);
    await settle();
  };
  await submit({ subject: '', owner_group: '' });
  expect(form.html()).toContain('2 fields need attention.');
  await submit({ subject: `principal:${person}`, owner_group: '' });
  expect(form.html()).toContain('1 field needs attention.');
  expect(send).not.toHaveBeenCalled();
  send.mockResolvedValueOnce(Response.json({}, { status: 201 }));
  await submit({ subject: `principal:${person}`, owner_group: payments });
  expect(send).toHaveBeenCalledTimes(1);
  expect(form.html()).not.toContain('attention');
});

test('the form says when the directory is cut short or not read', async () => {
  const CUT = 'Only the first 200 people and the first 200 groups of your directory can be chosen here.';
  api();
  expect(await page()).not.toContain(CUT);
  api({ [groups]: { items: [{ principal_id: platform, display_name: 'Platform' }], next_cursor: uuid(40) } });
  expect(await page()).toContain(CUT);
  api({ [users]: 503 });
  const groupsOnly = await page();
  expect(groupsOnly).toContain('The people could not be read, so only groups can be chosen here.');
  expect(groupsOnly).toContain('aria-label="Add a binding"');
});
