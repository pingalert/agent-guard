import { readFileSync } from 'node:fs';
import { type ComponentProps, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import EventSubscriptionPage from '../../app/(console)/setup/events/[id]/page';
import NewSubscriptionPage from '../../app/(console)/setup/events/new/page';
import EventSubscriptionsPage from '../../app/(console)/setup/events/page';
import { DeleteSubscription } from '../../areas/setup/DeleteSubscription';
import { Deliveries } from '../../areas/setup/Deliveries';
import { TextEntry } from '../../areas/setup/EventFields';
import * as e from '../../areas/setup/events';
import { NewSubscription } from '../../areas/setup/NewSubscription';
import { DELIVERY_REASON_TEXT } from '../../areas/setup/setup-labels';
import { StreamStatus } from '../../areas/setup/StreamStatus';
import { Button, ConfirmDialog, DataTable, Form } from '../../design';
import type { EventDeliveryView, EventStreamView, EventSubscriptionView } from '../../lib/api/calls';

const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0, refresh: vi.fn() }));
vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh }) }));
// With `slots` set, useState keeps its values here in call order, so a test can call a component as a function and drive
// its handlers; `index` restarts at every call (one call is one render).
vi.mock('react', async importOriginal => {
  const actual = await importOriginal<typeof import('react')>();
  const useState = (initial: unknown) => {
    const { slots } = hooks;
    if (!slots) return actual.useState(initial);
    const slot = hooks.index++;
    if (!(slot in slots)) slots[slot] = typeof initial === 'function' ? initial() : initial;
    return [slots[slot], (next: unknown) => { slots[slot] = typeof next === 'function' ? next(slots[slot]) : next; }];
  };
  return { ...actual, useState };
});
afterEach(() => { hooks.slots = null; hooks.refresh.mockClear(); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const at = '2026-12-31T10:00:00Z';
const future = '2099-01-01T00:00:00Z';
const uuid = (n: number) => `01999999-0000-7000-8000-${String(n).padStart(12, '0')}`;
const ID = uuid(1);
const TAYLOR = uuid(2);
const EVENT = uuid(500);
const HOOK = 'https://hooks.example.com/agents';
const LIST = '/v1/event-subscriptions';
const ADMIN = ['entitlement.manage', 'audit.read', 'directory.read'];
const AUDITOR = ['audit.read', 'directory.read'];
// The shape of a real token, put together here so that no scanner takes the test for one.
const PASTED = `ghp_${'0ab1'.repeat(9)}`;
const subscription = (o: Partial<EventSubscriptionView> = {}): EventSubscriptionView => ({ id: ID, event_types: ['platform.kill.engaged', 'agp.approval.requested'], endpoint: HOOK,
  secret_ref: 'tenants/t-1/event-subscriptions/hook-key', format: 'cloudevents', state: 'active', created_by: TAYLOR, created_at: at, ...o });
const audit = (o: Partial<EventSubscriptionView> = {}) => subscription({ event_types: [e.AUDIT_TYPE], format: 'ocsf', ...o });
const delivery = (n: number, o: Partial<EventDeliveryView> = {}): EventDeliveryView => ({ id: uuid(n), subscription_id: ID, event_id: uuid(1000 + n), event_type: 'platform.kill.engaged',
  state: 'delivered', attempts: 1, last_status: 200, reason: '', created_at: at, settled_at: at, ...o });
const stream = (o: Partial<EventStreamView> = {}): EventStreamView => ({ subscription_id: ID, state: 'active', start_sequence: 1200, cursor_sequence: 4500, attempts: 0, last_status: 200,
  reason: '', batches_delivered: 7, events_delivered: 3300, next_attempt_at: at, updated_at: at, ...o });
const HALTED = stream({ state: 'halted', attempts: 12, last_status: 401, reason: 'receiver_rejected', next_event_id: EVENT, oldest_pending_at: at, halted_at: at });
const error = (details: string[] = []) => ({ code: 'X', message: 'internal detail text', request_id: '', details });
const UNLICENSED = { ...error(['feature:siem.sinks']), reason_code: 'enterprise_licence_required' };

type Call = { method: string; path: string; key: string | null; body: string | undefined };
type Answer = [number, unknown] | 'lost';
function api(opts: { capabilities?: string[]; packs?: string[]; features?: string[]; write?: Answer[]; items?: unknown; one?: unknown; deliveries?: unknown; stream?: unknown;
  status?: number; partStatus?: [number, unknown] } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  const answers = [...opts.write ?? []];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, key: new Headers(init.headers).get('Idempotency-Key'), body: init.body as string | undefined });
    if (method !== 'GET') {
      const answer = answers.shift() ?? 'lost';
      if (answer === 'lost') throw new TypeError('network');
      return answer[0] === 204 ? new Response(null, { status: 204 }) : Response.json(answer[1], { status: answer[0] });
    }
    if (pathname === '/auth/session') return Response.json({ principal_id: 'me', tenant_id: 't-1', role: 'admin', display_name: 'Avery Lin',
      capabilities: opts.capabilities ?? ADMIN, idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.core']).map(pack_id => ({ pack_id, enabled: true })) });
    if (pathname === '/v1/edition') return Response.json({ edition: 'enterprise', features: (opts.features ?? ['siem.sinks']).map(id => ({ id, enabled: true })) });
    if (pathname === '/v1/principals') return Response.json({ items: search.includes('kind=group') ? [] : [{ principal_id: TAYLOR, display_name: 'Taylor Reed' }], next_cursor: null });
    if (opts.status) return Response.json(error(), { status: opts.status });
    if (pathname === LIST) return Response.json({ items: opts.items ?? [subscription()] });
    if (pathname === `${LIST}/${ID}`) return Response.json(opts.one ?? subscription());
    if (opts.partStatus) return Response.json(opts.partStatus[1], { status: opts.partStatus[0] });
    if (pathname.endsWith('/deliveries')) return Response.json({ items: opts.deliveries ?? [delivery(11)] });
    return Response.json(opts.stream ?? stream());
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.method === 'GET' && call.path.startsWith(LIST)).map(call => call.path);
const allReads = (calls: Call[]) => calls.filter(call => call.path.startsWith('/v1/')).map(call => call.path);
const writes = (calls: Call[]) => calls.filter(call => call.method !== 'GET');
type Query = Record<string, string | string[]>;
const list = async (query: Query = {}) => render(await EventSubscriptionsPage({ searchParams: Promise.resolve(query) }));
const create = async () => render(await NewSubscriptionPage());
const detailTree = (query: Query = {}, id = ID) => EventSubscriptionPage({ params: Promise.resolve({ id }), searchParams: Promise.resolve(query) });
const detail = async (query: Query = {}, id = ID) => render(await detailTree(query, id));

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  const { rows, columns } = node.props;
  const cells = node.type === DataTable ? rows.flatMap((row: unknown) => columns.map((column: Props) => column.cell(row))) : [];
  return [node, ...elements(cells), ...elements(node.props.children as ReactNode)];
}
const find = (node: ReactNode, type: unknown, match: Props = {}) =>
  elements(node).find(element => element.type === type && Object.entries(match).every(([key, value]) => element.props[key] === value));

/** One mounted component: its state lives in `slots`, and `props` can change as a refresh changes them. */
function mounted<C extends (props: any) => ReactNode>(component: C, first: ComponentProps<C>) {
  const slots: unknown[] = [];
  let props = first;
  const tree = () => {
    hooks.slots = slots;
    hooks.index = 0;
    try { return component(props); } finally { hooks.slots = null; }
  };
  const settle = async () => { for (let turn = 0; turn < 20; turn += 1) await new Promise(resolve => setImmediate(resolve)); };
  const prevent = vi.fn();
  return {
    tree, slots, prevent, html: () => render(tree()), refreshed: (next: Partial<ComponentProps<C>>) => { props = { ...props, ...next }; },
    /** Submits the form with these fields and returns them, as the handler left them. */
    submit: async (values: Record<string, string>) => {
      const fields = Object.fromEntries(Object.entries(values).map(([name, value]) => [name, { value }]));
      find(tree(), Form)!.props.onSubmit({ preventDefault: prevent, currentTarget: { elements: { namedItem: (name: string) => fields[name] ?? null } } });
      await settle();
      return fields;
    },
    format: (value: string) => find(tree(), 'select', { name: 'format' })!.props.onChange({ target: { value } }),
    press: async (label: string) => { find(tree(), Button, { children: label })!.props.onClick(); await settle(); },
    asked: () => { const dialog = find(tree(), ConfirmDialog); return dialog?.props.open ? dialog.props : undefined; },
    confirm: async () => { find(tree(), ConfirmDialog)!.props.onConfirm(); await settle(); },
  };
}
const newForm = (streams = true) => mounted(NewSubscription, { tenantId: 't-1', streams });
const GOOD = { event_types: 'platform.kill.engaged\n\n agp.approval.requested ', endpoint: ` ${HOOK} `, secret_ref: 'hook-key' };
const PAGE = { filters: {}, invalid: false };
const logOf = (o: Partial<ComponentProps<typeof Deliveries>> = {}) => mounted(Deliveries, { id: ID, rows: [delivery(11)], page: PAGE, nextCursor: null, canReplay: true, ...o });
const streamOf = (o: Partial<ComponentProps<typeof StreamStatus>> = {}) => mounted(StreamStatus, { id: ID, format: 'ocsf', stream: HALTED, active: true, canManage: true, ...o });

test('the list shows each subscription and offers New to an admin', async () => {
  const calls = api({ items: [subscription(), audit({ id: uuid(9), format: 'sentinel', endpoint: 'https://logs.example.com' }), subscription({ id: uuid(8), format: 'later' as 'ocsf' })] });
  const html = await list();
  expect(reads(calls)).toEqual([LIST]);
  expect(html).toContain(`<a href="/setup/events/${ID}">${HOOK}</a>`);
  expect(html).toContain('<td class="ag-cell-wrap">platform.kill.engaged, agp.approval.requested</td>');
  expect(html).toContain('<td class="ag-cell-wrap">Microsoft Sentinel audit stream</td><td class="ag-cell-wrap">Every audit event</td>');
  expect(html).toContain('<td class="ag-cell-wrap">later</td>');
  expect(html).toContain('Deleted subscriptions are not listed.');
  expect(html).toContain('href="/setup/events/new">New subscription</a>');
  expect(html).toContain('href="/setup/events/exports">Exports</a>');
  expect(html).not.toContain('style=');
  api({ items: [], features: [] });
  const none = await list();
  expect(none).toContain('No event subscriptions yet');
  expect(none).not.toContain('/setup/events/exports');
  api({ items: Array.from({ length: 20 }, (_, n) => subscription({ id: uuid(100 + n) })) });
  const full = await list();
  expect(full).toContain(e.CAP_TEXT);
  expect(full).not.toContain('New subscription');
  const paged = api();
  for (const query of [{ cursor: 'abc' }, { cursor: ['a', 'b'] }]) expect(await list(query)).toContain('This list address is not valid');
  expect(allReads(paged)).toEqual([]);
});

test('the detail shows each state of a subscription and its deliveries', async () => {
  const rows = [
    delivery(15, { state: 'pending', attempts: 3, last_status: 503, reason: 'receiver_unavailable', next_attempt_at: future, settled_at: undefined }),
    delivery(14, { state: 'pending', attempts: 0, last_status: 0, settled_at: undefined }), delivery(13), delivery(12, { state: 'dead', attempts: 12, last_status: 0, reason: 'secret_unavailable' }),
    delivery(11, { replay_of: uuid(10) }), delivery(10, { state: 'dead', reason: 'later_reason' }),
  ];
  api({ deliveries: rows });
  const html = await detail();
  for (const text of [`<dt>Address</dt><dd>${HOOK}</dd>`, '<dt>Signing secret name</dt><dd>hook-key</dd>', '<dt>Created by</dt><dd>Taylor Reed</dd>', '<dt>Format</dt><dd>CloudEvents</dd>',
    e.NO_EDIT_TEXT, 'platform.kill.engaged (replay)', DELIVERY_REASON_TEXT.receiver_unavailable, DELIVERY_REASON_TEXT.secret_unavailable, '>later_reason</td>', 'HTTP 503', 'Not yet, due <time',
    '>Not yet</td>', e.OVERDUE_TEXT]) expect(html, text).toContain(text);
  for (const [label, count] of [['Waiting', 2], ['Delivered', 2], ['Failed', 2]] as const) expect(html.split(`<span class="ag-badge-label">${label}</span>`).length - 1, label).toBe(count);
  // Waiting ones and replays cannot be the start of a replay.
  expect(html.split('>Replay from here</button>').length - 1).toBe(3);
  expect(html).not.toContain('style=');
  api({ one: subscription({ state: 'deleted', deleted_at: at }) });
  const deleted = await detail();
  expect(deleted).toContain('<span class="ag-badge-label">Deleted</span>');
  expect(deleted).toContain(e.DELETED_SUBSCRIPTION_TEXT);
  for (const text of ['>Replay from here</button>', '>Delete subscription</button>', e.NO_EDIT_TEXT]) expect(deleted).not.toContain(text);
  api({ deliveries: [] });
  expect(await detail()).toContain(e.NO_DELIVERIES_TEXT);
  api({ deliveries: [] });
  expect(await detail({ state: 'dead' })).toContain('No deliveries in this state');
});

test('newest first and the state filter go to the API and stay in the address', async () => {
  const calls = api({ deliveries: Array.from({ length: 100 }, (_, n) => delivery(300 - n, { state: 'dead' })) });
  await detail();
  const html = await detail({ state: 'dead', cursor: uuid(400) });
  expect(reads(calls).filter(path => path.includes('/deliveries'))).toEqual([`${LIST}/${ID}/deliveries?order=desc`, `${LIST}/${ID}/deliveries?order=desc&state=dead&after=${uuid(400)}`]);
  expect(html).toContain(`rel="next" href="/setup/events/${ID}?state=dead&amp;cursor=${uuid(201)}"`);
  expect(html).toContain('<option value="dead" selected="">Failed</option>');
  expect(html).toContain(e.STATE_FILTER_TEXT);
});

test('the next page appears only on a full page', async () => {
  for (const [count, more] of [[99, false], [100, true]] as const) {
    api({ deliveries: Array.from({ length: count }, (_, n) => delivery(300 - n)) });
    expect((await detail()).includes('Next page'), String(count)).toBe(more);
  }
});

test('a wrong address is refused with no read', async () => {
  const calls = api();
  for (const id of ['new-one', ID.toUpperCase().replace('01999999', '0199999A'), '01999999-0000-4000-8000-000000000001', '..']) expect(await detail({}, id), id).toContain('Not found');
  for (const query of [{ state: 'failed' }, { state: ['dead', 'pending'] }, { cursor: 'abc' }, { cursor: [uuid(1), uuid(2)] }] as Query[]) {
    expect(await detail(query), JSON.stringify(query)).toContain('This list address is not valid');
  }
  expect(allReads(calls)).toEqual([]);
});

test('a slow read of one state offers the log without the filter', async () => {
  api({ partStatus: [503, error()] });
  const html = await detail({ state: 'dead' });
  expect(html).toContain(`${e.SLOW_STATE_TEXT} <a href="/setup/events/${ID}">Read every state</a>`);
  expect(html).toContain(`<dt>Address</dt><dd>${HOOK}</dd>`);
  expect(html).toContain('>Delete subscription</button>');
  expect(html).not.toContain('internal detail text');
  api({ partStatus: [503, error()] });
  const all = await detail();
  expect(all).toContain('Something went wrong');
  expect(all).not.toContain(e.SLOW_STATE_TEXT);
});

test('a body that does not read whole gives the retry state', async () => {
  const bad: [Parameters<typeof api>[0], () => Promise<string>][] = [[{ items: [subscription(), { id: ID }] }, list], [{ items: 'x' }, list], [{ one: { id: ID } }, detail],
    [{ deliveries: [delivery(1), { id: uuid(2) }] }, detail], [{ one: audit(), stream: { state: 'active' } }, detail], [{ status: 503 }, list], [{ status: 503 }, detail]];
  for (const [index, [opts, page]] of bad.entries()) {
    api(opts);
    const html = await page();
    expect(html, String(index)).toContain('Something went wrong');
    expect(html, String(index)).toContain('>Try again</a>');
  }
  api({ status: 404 });
  expect(await detail()).toContain('Not found');
});

test('replay names its scope and sends from_cursor and reuses its key', async () => {
  const calls = api({ write: ['lost', 'lost', [202, { replayed: 2 }], [202, { replayed: 1 }], [202, { replayed: 0 }], [202, { replayed: 500 }], [404, error()]] });
  const log = logOf();
  await log.press('Replay from here');
  expect(log.asked()?.title).toContain('Sends this delivery and every later settled one again, up to 500.');
  expect(log.asked()?.target).toEqual({ label: 'From', name: 'platform.kill.engaged', id: uuid(11) });
  expect(writes(calls)).toEqual([]);
  await log.confirm();
  expect(log.html()).toContain(e.RETRY_TEXT);
  expect(hooks.refresh).not.toHaveBeenCalled();
  await log.press('Replay from here');
  await log.confirm();
  expect(log.html()).toContain('Queued 2 deliveries.');
  const sent = writes(calls);
  expect(new Set(sent.map(call => call.path))).toEqual(new Set([`${LIST}/${ID}/replay?from_cursor=${uuid(11)}`]));
  expect(sent[0].key).toMatch(/.{8,}/);
  expect(new Set(sent.map(call => call.key)).size).toBe(1);
  expect(sent.every(call => call.body === undefined)).toBe(true);
  for (const text of ['Queued 1 delivery.', e.REPLAY_NONE_TEXT, 'Queued 500 deliveries, the most one replay takes.', e.GONE_TEXT]) {
    await log.press('Replay from here');
    await log.confirm();
    expect(log.html()).toContain(text);
  }
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(5);
});

test('a halted stream shows its reason', async () => {
  api({ one: audit(), stream: HALTED });
  const html = await detail();
  expect(html).toContain('<h1>Audit stream</h1>');
  expect(html).toContain(`<dt>Why it stopped</dt><dd>${DELIVERY_REASON_TEXT.receiver_rejected}</dd>`);
  for (const text of ['<span class="ag-badge-label">Halted</span>', 'HTTP 401', e.HALTED_TEXT, '3,300 in 7 batches', '4,500, from 1,200', EVENT, '>Resume</button>', '>Rewind</button>']) expect(html, text).toContain(text);
  expect(html).not.toContain('<dt>Next attempt</dt>');
  api({ one: audit() });
  const caughtUp = await detail();
  expect(caughtUp).toContain('None: every event has been sent');
  for (const text of ['Next attempt', e.STREAM_OVERDUE_TEXT, '>Resume</button>']) expect(caughtUp).not.toContain(text);
  api({ one: audit(), stream: stream({ next_event_id: EVENT, oldest_pending_at: at, next_attempt_at: future, attempts: 2, reason: 'receiver_unavailable', last_status: 503 }) });
  const retrying = await detail();
  for (const text of ['<dt>Last problem</dt>', '<dt>Next attempt</dt><dd>Due <time', '<dt>Attempts at its batch</dt><dd>2</dd>', e.STREAM_OVERDUE_TEXT]) expect(retrying, text).toContain(text);
  api({ one: audit({ state: 'deleted', deleted_at: at }), stream: HALTED });
  const deleted = await detail();
  expect(deleted).toContain('<span class="ag-badge-label">Stopped</span>');
  for (const text of ['>Resume</button>', '>Rewind</button>', e.HALTED_TEXT]) expect(deleted).not.toContain(text);
  api({ one: audit(), partStatus: [403, UNLICENSED] });
  const unlicensed = await detail();
  expect(unlicensed).toContain('Not included in your licence');
  expect(unlicensed).toContain('>Delete subscription</button>');
});

test('resume sends no from_event and rewind sends one', async () => {
  const calls = api({ write: ['lost', 'lost', [200, stream()], [200, stream()], [400, error()]] });
  const view = streamOf();
  await view.press('Resume');
  expect(view.asked()?.title).toBe(e.RESUME_TITLE);
  await view.confirm();
  expect(view.html()).toContain(e.RETRY_TEXT);
  await view.press('Resume');
  await view.confirm();
  expect(view.html()).toContain(e.RESUMED_TEXT);
  const resumed = writes(calls);
  expect(new Set(resumed.map(call => call.path))).toEqual(new Set([`${LIST}/${ID}/stream/resume`]));
  expect(new Set(resumed.map(call => call.key)).size).toBe(1);
  await view.submit({ from_event: 'yesterday' });
  expect(view.html()).toContain(e.EVENT_ID_PROBLEM);
  expect(view.asked()).toBeUndefined();
  await view.submit({ from_event: ` ${EVENT} ` });
  expect(view.asked()).toMatchObject({ title: e.REWIND_TITLE, target: { id: EVENT } });
  expect(writes(calls)).toHaveLength(resumed.length);
  await view.confirm();
  expect(view.html()).toContain(e.REWOUND_TEXT);
  expect(writes(calls).at(-1)!.path).toBe(`${LIST}/${ID}/stream/resume?from_event=${EVENT}`);
  await view.submit({ from_event: EVENT });
  await view.confirm();
  expect(view.html()).toContain(e.REWIND_REFUSED_TEXT);
  for (const [format, field] of [['ocsf', 'metadata.uid'], ['sentinel', 'EventUid'], ['secops', 'product_log_id']] as const) expect(streamOf({ format }).html()).toContain(field);
});

test('the format fixes the type and hides without the licence', async () => {
  api({ features: [] });
  const open = await create();
  expect(open).toContain('<option value="cloudevents" selected="">CloudEvents</option>');
  for (const text of ['value="ocsf"', 'value="sentinel"', 'value="secops"']) expect(open).not.toContain(text);
  api();
  expect(await create()).toContain('<option value="sentinel">Microsoft Sentinel audit stream</option>');
  const calls = api({ write: [[201, audit()]] });
  const form = newForm();
  expect(find(form.tree(), TextEntry, { name: 'event_types' })).toBeDefined();
  form.format('nonsense');
  form.format('sentinel');
  expect(find(form.tree(), TextEntry, { name: 'event_types' })).toBeUndefined();
  for (const text of [e.AUDIT_TYPE, 'Credential document name', e.ADDRESS_HINT.sentinel]) expect(form.html()).toContain(text);
  await form.submit({ endpoint: 'https://logs.example.com/', secret_ref: 'azure-doc' });
  expect(form.html()).toContain(e.ADDRESS_PROBLEM_TEXT.origin_path);
  expect(writes(calls)).toEqual([]);
  await form.submit({ endpoint: 'https://logs.example.com', secret_ref: 'azure-doc' });
  expect(JSON.parse(writes(calls)[0].body!)).toEqual({ event_types: [e.AUDIT_TYPE], endpoint: 'https://logs.example.com', secret_ref: 'azure-doc', format: 'sentinel' });
});

test('a create retry reuses its key and the created notice replaces the form', async () => {
  const calls = api({ write: ['lost', 'lost', [201, subscription()]] });
  const form = newForm();
  await form.submit(GOOD);
  expect(form.html()).toContain('No answer came back, so this may or may not have gone through. Try again before you leave this page: the same request then counts only once.');
  expect(form.html()).toContain(e.RETRY_TEXT);
  expect(find(form.tree(), Form)).toBeDefined();
  await form.submit(GOOD);
  const sent = writes(calls);
  expect(sent).toHaveLength(3);
  expect(new Set(sent.map(call => call.key)).size).toBe(1);
  expect(JSON.parse(sent[2].body!)).toEqual({ event_types: ['platform.kill.engaged', 'agp.approval.requested'], endpoint: HOOK, secret_ref: 'hook-key', format: 'cloudevents' });
  form.refreshed({ streams: false });
  const html = form.html();
  for (const text of [e.CREATED_TEXT, e.OPERATOR_TEXT, `<a href="/setup/events/${ID}">Open the subscription</a>`]) expect(html).toContain(text);
  expect(find(form.tree(), Form)).toBeUndefined();
});

test('a pasted secret is refused with no request', async () => {
  const calls = api({ write: [[201, subscription()]] });
  const form = newForm();
  const fields = await form.submit({ ...GOOD, secret_ref: PASTED });
  expect(fields.secret_ref.value).toBe('');
  expect(form.html()).toContain('That looks like a secret value');
  for (const endpoint of [`https://hooks.example.com/${PASTED}`, 'https://hooks.example.com/T0/B0/a1b2c3d4e5f6a7b8c9', 'https://me@hooks.example.com', 'https://hooks.example.com/?key=1', PASTED]) {
    const again = await form.submit({ ...GOOD, endpoint });
    expect(again.endpoint.value, endpoint).toBe('');
    expect(form.html()).toContain('so it was cleared and not sent. An address cannot have');
    expect(form.html() + JSON.stringify(form.slots)).not.toContain(endpoint);
  }
  expect(form.html() + JSON.stringify(form.slots)).not.toContain(PASTED);
  expect(writes(calls)).toEqual([]);
});

test('the address and type checks follow the API', async () => {
  const wrong: [string, e.AddressKind, e.AddressProblem][] = [
    ['', 'public', 'empty'], ['http://hooks.example.com', 'public', 'https'], ['HTTPS://hooks.example.com', 'public', 'https'], ['https://hooks.example.com/a b', 'public', 'characters'],
    ['https://hooks.example.com/#x', 'public', 'characters'], ['https://hooks.example.com/%zz', 'public', 'characters'], ['https://hooks.example.com/é', 'public', 'characters'],
    [`https://hooks.example.com/${'a/'.repeat(1100)}`, 'public', 'too_long'], ['https://', 'public', 'host'], ['https://hooks.example.com:', 'public', 'host'],
    ['https://hooks.example.com:0443', 'public', 'host'], ['https://hooks.example.com:65536', 'public', 'host'], ['https://hooks.example.com.', 'public', 'host'],
    ['https://hooks_1.example.com', 'public', 'host'], ['https://splunk_1:8088', 'public', 'host'],
    ['https://0xab.example.com', 'public', 'host'], [`https://[2606:4700:1]${e.SPLUNK_PATH}`, 'splunk', 'host'], ['https://[2606:4700:1]', 'public', 'host'],
    ['https://[2001::1]', 'public', 'private'], ['https://[2001:1ff::1]', 'public', 'private'], ['https://[2001:db8::1]', 'public', 'private'], ['https://[2002::1]', 'public', 'private'],
    ['https://[3fff::1]', 'public', 'private'], ['https://[3fff:fff::1]', 'origin', 'private'], ['https://[4000::1]', 'public', 'private'], ['https://1.2.3', 'public', 'host'], ['https://localhost', 'public', 'private'], ['https://api.internal/x', 'public', 'private'],
    ['https://10.0.0.4', 'public', 'private'], ['https://172.20.1.1', 'public', 'private'], ['https://169.254.169.254', 'origin', 'private'], ['https://[::1]', 'public', 'private'],
    ['https://[fd00::1]:8443', 'public', 'private'], ['https://logs.example.com/', 'origin', 'origin_path'], ['https://splunk.internal:8088', 'splunk', 'splunk_path'],
    ['https://splunk.internal:8088/services/collector', 'splunk', 'splunk_path'], ['https://hooks.example.com/my-token', 'public', 'credential'],
  ];
  for (const [value, kind, problem] of wrong) expect(e.addressProblem(value, kind), value).toBe(problem);
  for (const [value, kind] of [[HOOK, 'public'], ['https://hooks.example.com:8443/a%20b/v1', 'public'], ['https://172.32.0.1', 'public'], ['https://Logs.Example.com', 'origin'],
    [`https://splunk.internal:8088${e.SPLUNK_PATH}`, 'splunk'], [`https://10.0.0.4${e.SPLUNK_PATH}`, 'splunk'],
    ['https://[2606:4700::1111]', 'public'], ['https://[2001:200::1]:8443', 'public'], ['https://[3fff:1000::1]', 'public'], ['https://0xg.example.com', 'public'],
    [`https://splunk_1:8088${e.SPLUNK_PATH}`, 'splunk'], [`https://[fd00::1]:8088${e.SPLUNK_PATH}`, 'splunk']] as const) expect(e.addressProblem(value, kind), value).toBeNull();
  for (const types of [[], ['agp'], ['agp.run'], ['other.a.b'], ['agp.Run.failed'], ['agp.run-x.failed'], ['agp.a.b', 'agp.a.b'], Array.from({ length: 33 }, (_, n) => `agp.a.b${n}`)]) {
    expect(e.typesProblem(types), types.join()).toBe(e.TYPES_PROBLEM);
  }
  expect(e.typesProblem([e.AUDIT_TYPE])).toBe(e.AUDIT_TYPE_PROBLEM);
  expect(e.typesProblem(['agp.agent.run.failed'])).toBeNull();
  const calls = api();
  const form = newForm();
  await form.submit({ event_types: 'x', endpoint: 'http://a', secret_ref: '' });
  expect(form.html()).toContain('3 fields need attention.');
  expect(form.html()).toContain('aria-describedby="field-endpoint-hint field-endpoint-error"');
  expect(writes(calls)).toEqual([]);
});

test('the endpoint refusal uses fixed copy', async () => {
  const cases: [Answer, string][] = [[[400, error(['endpoint_not_allowed'])], 'Your operator has not allowed this address. Ask them to add its host and port.'], [[400, error()], e.NOT_ACCEPTED_TEXT],
    [[429, error()], e.LIMIT_TEXT], [[403, UNLICENSED], 'Not included in your licence'], [[403, error()], 'entitlement.manage']];
  for (const [answer, text] of cases) {
    api({ write: [answer] });
    const form = newForm();
    await form.submit(GOOD);
    expect(form.html(), text).toContain(text);
    expect(form.html()).not.toContain('internal detail text');
    expect(find(form.tree(), Form)).toBeDefined();
  }
});

test('delete says it is final and needs a click', async () => {
  const calls = api({ write: ['lost', 'lost', [204, null], [404, error()]] });
  const props = { id: ID, address: HOOK, active: true };
  const panel = mounted(DeleteSubscription, props);
  await panel.press('Delete subscription');
  expect(panel.asked()).toMatchObject({ title: 'Delete this subscription? Nothing more is sent to its address, and it cannot be restored.', destructive: true, target: { name: HOOK } });
  expect(writes(calls)).toEqual([]);
  await panel.confirm();
  expect(panel.html()).toContain(e.RETRY_TEXT);
  await panel.press('Delete subscription');
  await panel.confirm();
  expect(new Set(writes(calls).map(call => `${call.method} ${call.path} ${call.key}`)).size).toBe(1);
  expect(writes(calls)[0]).toMatchObject({ method: 'DELETE', path: `${LIST}/${ID}`, body: undefined });
  expect(panel.html()).not.toContain('>Delete subscription</button>');
  const gone = mounted(DeleteSubscription, props);
  await gone.press('Delete subscription');
  await gone.confirm();
  expect(gone.html()).toContain(e.GONE_TEXT);
});

test('a failed delete is not shown once the subscription is deleted', async () => {
  api({ write: ['lost', 'lost', [404, error()]] });
  const panel = mounted(DeleteSubscription, { id: ID, address: HOOK, active: true });
  await panel.press('Delete subscription');
  await panel.confirm();
  expect(panel.html()).toContain(e.RETRY_TEXT);
  panel.refreshed({ active: false });
  expect(panel.html()).toBe('');
  const gone = mounted(DeleteSubscription, { id: ID, address: HOOK, active: true });
  await gone.press('Delete subscription');
  await gone.confirm();
  gone.refreshed({ active: false });
  expect(gone.html()).toContain(e.GONE_TEXT);
});

test('the deleted and replayed and resumed notices survive the refresh', async () => {
  api({ write: [[204, null], [202, { replayed: 3 }], [200, stream()]] });
  const panel = mounted(DeleteSubscription, { id: ID, address: HOOK, active: true });
  await panel.press('Delete subscription');
  await panel.confirm();
  panel.refreshed({ active: false });
  expect(panel.html()).toContain(e.DELETED_TEXT);
  const log = logOf();
  await log.press('Replay from here');
  await log.confirm();
  log.refreshed({ rows: [delivery(12, { state: 'pending', replay_of: uuid(11) }), delivery(11)] });
  expect(log.html()).toContain('Queued 3 deliveries.');
  log.refreshed({ rows: null, children: 'Unread' });
  expect(log.html()).toContain('Queued 3 deliveries.');
  const view = streamOf();
  await view.press('Resume');
  await view.confirm();
  view.refreshed({ stream: stream() });
  expect(view.html()).toContain(e.RESUMED_TEXT);
  expect(hooks.refresh).toHaveBeenCalledTimes(3);
  // A key that changed with the data would drop the notice, and so would leaving a component out once the state changes.
  for (const opts of [{}, { one: subscription({ state: 'deleted', deleted_at: at }) }, { partStatus: [503, error()] as [number, unknown] }]) {
    api(opts);
    const tree = await detailTree();
    for (const component of [Deliveries, DeleteSubscription]) expect(find(tree, component), JSON.stringify(opts)).toMatchObject({ key: null });
  }
  for (const opts of [{ one: audit() }, { one: audit(), partStatus: [503, error()] as [number, unknown] }]) {
    api(opts);
    expect(find(await detailTree(), StreamStatus)).toMatchObject({ key: null });
  }
});

test('an auditor reads and sees no buttons', async () => {
  for (const opts of [{}, { one: audit(), stream: HALTED }]) {
    api({ capabilities: AUDITOR, ...opts });
    const html = await detail();
    expect(html).toContain('<dt>Address</dt>');
    for (const text of ['>Replay from here</button>', '>Resume</button>', '>Rewind</button>', '>Delete subscription</button>']) expect(html, text).not.toContain(text);
  }
  api({ capabilities: AUDITOR });
  const html = await list();
  expect(html).toContain(HOOK);
  expect(html).not.toContain('New subscription');
  const calls = api({ capabilities: AUDITOR });
  expect(await create()).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(allReads(calls)).toEqual([]);
});

test('an operator deep link makes no read', async () => {
  for (const page of [list, detail, create]) {
    const operator = api({ capabilities: ['agent.manage', 'directory.read'] });
    expect(await page()).toContain('<code class="ag-code">entitlement.manage</code>');
    expect(allReads(operator)).toEqual([]);
    const off = api({ packs: ['agp.tools'] });
    expect(await page()).toContain('Not found');
    expect(allReads(off)).toEqual([]);
  }
});

test('every form stops the browser first and keeps values out of the address and storage', async () => {
  api();
  const form = newForm();
  await form.submit(GOOD);
  expect(form.prevent).toHaveBeenCalledTimes(1);
  expect(form.html()).toContain('method="post"');
  expect(form.html().split('autoComplete="off"').length - 1).toBe(3);
  const view = streamOf();
  await view.submit({ from_event: EVENT });
  expect(view.prevent).toHaveBeenCalledTimes(1);
  for (const file of ['events.ts', 'exports.ts', 'EventFields.tsx', 'NewSubscription.tsx', 'DeleteSubscription.tsx', 'Deliveries.tsx', 'StreamStatus.tsx', 'StartExport.tsx']) {
    const source = readFileSync(new URL(`../../areas/setup/${file}`, import.meta.url), 'utf8');
    expect(source, file).not.toMatch(/localStorage|sessionStorage|console\.|method="get"|style=|dangerously|lib\/api\/request|lib\/session\/session/);
  }
});
