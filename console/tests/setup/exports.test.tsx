import { isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ExportsPage from '../../app/(console)/setup/events/exports/page';
import { ADDRESS_PROBLEM_TEXT, NOT_ACCEPTED_TEXT, RETRY_TEXT } from '../../areas/setup/events';
import * as x from '../../areas/setup/exports';
import { EXPORT_FAILURE_TEXT } from '../../areas/setup/setup-labels';
import { TextEntry } from '../../areas/setup/EventFields';
import { StartExport } from '../../areas/setup/StartExport';
import { ConfirmDialog, Form } from '../../design';
import type { AuditExportView } from '../../lib/api/calls';

const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0, refresh: vi.fn() }));
vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh }) }));
// With `slots` set, useState keeps its values here in call order, so a test can call the form as a function and drive it.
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
const DAY = 86_400_000;
const PATH = '/v1/audit/exports';
const SPLUNK = 'https://splunk.internal:8088/services/collector/event';
const ADMIN = ['entitlement.manage', 'audit.read'];
// The shape of a real token, put together here so that no scanner takes the test for one.
const PASTED = `ghp_${'0ab1'.repeat(9)}`;
const row = (o: Partial<AuditExportView> = {}): AuditExportView => ({ id: '01999999-0000-7000-8000-000000000001', state: 'succeeded', kind: 'splunk_hec', endpoint: SPLUNK, index: 'agents_audit',
  hec_token_ref: 'tenants/t-1/siem-export/hec-main', signing_secret_ref: 'tenants/t-1/siem-export/sign-main', from: '2026-12-01T00:00:00Z', to: '2026-12-02T00:00:00Z', head_sequence: 9,
  cursor_sequence: 9, events_exported: 1234, batches_delivered: 2, truncated: false, requested_by: 'me', created_at: at, deadline_at: at, ...o });
const error = (details: string[] = []) => ({ code: 'X', message: 'internal detail text', request_id: '', details });

type Call = { method: string; path: string; key: string | null; body: string | undefined };
type Answer = [number, unknown] | 'lost';
function api(opts: { capabilities?: string[]; packs?: string[]; features?: string[]; write?: Answer[]; items?: unknown; status?: [number, unknown] } = {}) {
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
      return Response.json(answer[1], { status: answer[0] });
    }
    if (pathname === '/auth/session') return Response.json({ principal_id: 'me', tenant_id: 't-1', role: 'admin', display_name: 'Avery Lin',
      capabilities: opts.capabilities ?? ADMIN, idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.core']).map(pack_id => ({ pack_id, enabled: true })) });
    if (pathname === '/v1/edition') return Response.json({ edition: 'enterprise', features: (opts.features ?? ['siem.sinks']).map(id => ({ id, enabled: true })) });
    if (opts.status) return Response.json(opts.status[1], { status: opts.status[0] });
    return Response.json({ items: opts.items ?? [row()] });
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.path.startsWith(PATH)).map(call => call.path);
const writes = (calls: Call[]) => calls.filter(call => call.method !== 'GET');
const pageTree = (query: Record<string, string> = {}) => ExportsPage({ searchParams: Promise.resolve(query) });
const page = async (query: Record<string, string> = {}) => render(await pageTree(query));

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  return [node, ...elements(node.props.children as ReactNode)];
}
const find = (node: ReactNode, type: unknown) => elements(node).find(element => element.type === type);
/** Where a component stands in the tree: React keeps its state through a refresh only while this stays the same. */
function place(node: ReactNode, type: unknown, path: unknown[] = []): unknown[] | null {
  if (Array.isArray(node)) return node.reduce<unknown[] | null>((found, child, n) => found ?? place(child, type, [...path, n]), null);
  if (!isValidElement<Props>(node)) return null;
  const here = [...path, node.type, node.key];
  return node.type === type ? here : place(node.props.children as ReactNode, type, here);
}
const input = (ms: number) => new Date(ms).toISOString().slice(0, 19);
const good = () => ({ endpoint: SPLUNK, index: 'agents_audit', hec_token_secret: 'hec-main', signing_secret: 'sign-main', from: input(Date.now() - DAY), to: input(Date.now()) });
function form() {
  const slots: unknown[] = [];
  let initial = { from: new Date(Date.now() - DAY).toISOString(), to: new Date().toISOString() };
  const tree = () => {
    hooks.slots = slots;
    hooks.index = 0;
    try { return StartExport({ tenantId: 't-1', initial }); } finally { hooks.slots = null; }
  };
  const settle = async () => { for (let turn = 0; turn < 20; turn += 1) await new Promise(resolve => setImmediate(resolve)); };
  const prevent = vi.fn();
  return {
    tree, slots, prevent, html: () => render(tree()), asked: () => find(tree(), ConfirmDialog)?.props, refreshed: (next: Partial<typeof initial> = { to: future }) => { initial = { ...initial, ...next }; },
    /** The two times as the form shows them while nobody has touched them. */
    defaults: () => Object.fromEntries(elements(tree()).filter(element => element.type === TextEntry && element.props.kind === 'time')
      .map(element => [element.props.name, element.props.defaultValue])) as { from: string; to: string },
    submit: async (values: Record<string, string>) => {
      const fields = Object.fromEntries(Object.entries(values).map(([name, value]) => [name, { value }]));
      find(tree(), Form)!.props.onSubmit({ preventDefault: prevent, currentTarget: { elements: { namedItem: (name: string) => fields[name] ?? null } } });
      await settle();
      return fields;
    },
    confirm: async () => { find(tree(), ConfirmDialog)!.props.onConfirm(); await settle(); },
  };
}

test('the exports list shows each state and every failure reason', async () => {
  const calls = api({ items: [row({ state: 'queued', events_exported: 0 }), row({ state: 'running' }), row(), row({ truncated: true, events_exported: 100000 }),
    ...Object.keys(EXPORT_FAILURE_TEXT).map(reason => row({ state: 'failed', failure_reason: reason as 'deadline_exceeded' })), row({ state: 'failed', failure_reason: 'later_reason' as 'deadline_exceeded' })]
    .map((item, n) => ({ ...item, id: `x${n}` })) });
  const html = await page();
  expect(reads(calls)).toEqual([PATH]);
  expect(Object.keys(EXPORT_FAILURE_TEXT)).toHaveLength(5);
  for (const text of [...Object.values(EXPORT_FAILURE_TEXT), 'later_reason', x.TRUNCATED_TEXT, 'Every event recorded in the window when the export was requested was sent.',
    'Exporting the same time again sends the first 100,000 events again.', 'None yet', x.NEWEST_TEXT, 'It works with Splunk only.', '1,234',
    '2026-12-01T00:00:00Z to 2026-12-02T00:00:00Z', 'hec-main (HEC token), sign-main (signing)', 'aria-current="page">Exports</a>']) expect(html, text).toContain(text);
  for (const label of ['Queued', 'Running', 'Finished', 'Failed']) expect(html).toContain(`<span class="ag-badge-label">${label}</span>`);
  expect(html).not.toContain('style=');
  api({ items: [] });
  expect(await page()).toContain('No exports yet');
  for (const opts of [{ items: [row(), { id: 'x' }] }, { status: [503, error()] as [number, unknown] }]) {
    api(opts);
    expect(await page()).toContain('Something went wrong');
  }
  const paged = api();
  expect(await page({ cursor: 'abc' })).toContain('This list address is not valid');
  expect(reads(paged)).toEqual([]);
});

test('exports off is not an error', async () => {
  api({ status: [404, error()] });
  const html = await page();
  expect(html).toContain(x.OFF_TITLE);
  expect(html).toContain(x.OFF_TEXT);
  expect(x.OFF_TEXT).toBe('SIEM exports are turned off. Ask your operator if you need an export.');
  for (const text of ['Not found', 'Something went wrong', 'Start export', 'role="alert"']) expect(html).not.toContain(text);
});

test('exports need the licence and the right people', async () => {
  const unlicensed = api({ features: [] });
  const html = await page();
  expect(html).toContain('Not included in your licence');
  expect(html).not.toContain('Start export');
  expect(reads(unlicensed)).toEqual([]);
  const operator = api({ capabilities: ['agent.manage'] });
  expect(await page()).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(reads(operator)).toEqual([]);
  const off = api({ packs: ['agp.tools'] });
  expect(await page()).toContain('Not found');
  expect(reads(off)).toEqual([]);
  for (const [capabilities, offered] of [[['audit.read'], false], [['entitlement.manage'], false], [ADMIN, true]] as const) {
    api({ capabilities: [...capabilities] });
    const view = await page();
    expect(view).toContain(SPLUNK);
    expect(view.includes('>Start export</button>'), capabilities.join()).toBe(offered);
  }
});

test('a window over 30 days is refused before sending', async () => {
  const now = Date.parse(at);
  const check = (from: number, to: number) => { const span = x.exportWindow(input(from), input(to), now); return span.ok ? 'ok' : `${span.field} ${span.problem}`; };
  expect(check(now - 30 * DAY, now)).toBe('ok');
  expect(check(now - 30 * DAY - 1000, now)).toBe('from too_long');
  expect(check(now, now)).toBe('to order');
  expect(check(now - 366 * DAY, now - 350 * DAY)).toBe('from too_old');
  expect(check(now - DAY, now + 300_000)).toBe('ok');
  expect(check(now - DAY, now + 301_000)).toBe('to future');
  expect(x.exportWindow('', input(now), now)).toMatchObject({ field: 'from', problem: 'time' });
  expect(x.exportWindow(input(now), '2026-02-30T00:00', now)).toMatchObject({ field: 'to', problem: 'time' });
  expect(x.exportWindow('2026-12-30T10:00', '2026-12-31T09:00:30', now)).toEqual({ ok: true, from: '2026-12-30T10:00:00Z', to: '2026-12-31T09:00:30Z' });
  const calls = api({ write: [[202, row()]] });
  const view = form();
  await view.submit({ ...good(), from: input(Date.now() - 31 * DAY) });
  expect(view.html()).toContain(x.WINDOW_PROBLEM_TEXT.too_long);
  expect(view.asked()).toBeUndefined();
  expect(writes(calls)).toEqual([]);
});

test('a pasted token is cleared and never sent', async () => {
  const calls = api({ write: [[202, row()]] });
  const view = form();
  for (const name of ['hec_token_secret', 'signing_secret', 'index'] as const) {
    const fields = await view.submit({ ...good(), [name]: PASTED });
    expect(fields[name].value, name).toBe('');
    expect(view.asked(), name).toBeUndefined();
    expect(view.html()).toContain('so it was cleared and not sent.');
    expect(view.html() + JSON.stringify(view.slots)).not.toContain(PASTED);
  }
  const uuid = await view.submit({ ...good(), index: '0199aaaa-0000-7000-8000-000000000001' });
  expect(uuid.index.value).toBe('');
  await view.submit({ ...good(), index: 'Main Index', endpoint: 'https://splunk.internal:8088' });
  expect(view.html()).toContain(x.INDEX_PROBLEM);
  expect(view.html()).toContain(ADDRESS_PROBLEM_TEXT.splunk_path);
  expect(writes(calls)).toEqual([]);
});

test('an export confirms first and reuses its key and keeps its notice', async () => {
  const calls = api({ write: ['lost', 'lost', [202, row({ state: 'queued' })]] });
  const view = form();
  const values = good();
  await view.submit(values);
  expect(view.prevent).toHaveBeenCalledTimes(1);
  expect(view.asked()?.title).toBe('Start this export? It cannot be cancelled, and what it sends cannot be called back.');
  expect(view.asked()?.target.name).toBe(`${SPLUNK}, events from ${values.from}Z to ${values.to}Z`);
  expect(writes(calls)).toEqual([]);
  const round = find(view.tree(), Form)!.key;
  await view.confirm();
  expect(view.html()).toContain('No answer came back, so this may or may not have gone through. Try again before you leave this page: the same request then counts only once.');
  expect(view.html()).toContain(RETRY_TEXT);
  expect(find(view.tree(), Form)!.key).toBe(round);
  await view.submit(values);
  await view.confirm();
  const sent = writes(calls);
  expect(sent).toHaveLength(3);
  expect(new Set(sent.map(call => call.key)).size).toBe(1);
  expect(sent[2].path).toBe(PATH);
  expect(JSON.parse(sent[2].body!)).toEqual({ kind: 'splunk_hec', endpoint: SPLUNK, index: 'agents_audit', hec_token_secret: 'hec-main', signing_secret: 'sign-main', from: `${values.from}Z`, to: `${values.to}Z` });
  view.refreshed();
  expect(view.html()).toContain(x.STARTED_TEXT);
  expect(find(view.tree(), Form)!.key).not.toBe(round);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  expect(view.html()).toContain('method="post"');
  api();
  expect(find(await pageTree(), StartExport)).toMatchObject({ key: null });
});

test('a retry after a refresh sends the same window with the same key', async () => {
  const calls = api({ write: ['lost', 'lost', [202, row({ state: 'queued' })]] });
  const view = form();
  const opened = view.defaults();
  const values = { ...good(), ...opened };
  await view.submit(values);
  await view.confirm();
  const later = { from: new Date(Date.now() - DAY + 60_000).toISOString(), to: new Date(Date.now() + 60_000).toISOString() };
  view.refreshed(later);
  expect(view.defaults()).toEqual(opened);
  await view.submit({ ...good(), ...view.defaults() });
  await view.confirm();
  const sent = writes(calls);
  expect(sent).toHaveLength(3);
  expect(new Set(sent.map(call => call.body)).size).toBe(1);
  expect(new Set(sent.map(call => call.key)).size).toBe(1);
  // The empty form that follows a started export takes the window of that moment.
  expect(view.defaults()).toEqual({ from: later.from.slice(0, 19), to: later.to.slice(0, 19) });
});

test('the form keeps its place when the list cannot be read', async () => {
  api();
  const read = place(await pageTree(), StartExport);
  expect(read).not.toBeNull();
  for (const opts of [{ status: [503, error()] as [number, unknown] }, { items: [row(), { id: 'x' }] }]) {
    api(opts);
    const tree = await pageTree();
    expect(place(tree, StartExport)).toEqual(read);
    expect(render(tree)).toContain('Something went wrong');
  }
  const unlicensed: [number, unknown] = [403, { ...error(['feature:siem.sinks']), reason_code: 'enterprise_licence_required' }];
  for (const opts of [{ status: [404, error()] as [number, unknown] }, { status: unlicensed }, { features: [] }, { capabilities: ['audit.read'], status: [503, error()] as [number, unknown] }]) {
    api(opts);
    expect(find(await pageTree(), StartExport), JSON.stringify(opts)).toBeUndefined();
  }
});

test('each refusal of an export has its own words', async () => {
  const cases: [Answer, string][] = [[[400, error(['endpoint_not_allowed'])], x.HOST_NOT_ALLOWED_TEXT], [[400, error()], NOT_ACCEPTED_TEXT], [[429, error()], x.EXPORT_LIMIT_TEXT],
    [[412, error()], x.INACTIVE_TEXT], [[404, error()], x.OFF_TEXT], [[403, error()], 'entitlement.manage']];
  for (const [answer, text] of cases) {
    api({ write: [answer] });
    const view = form();
    await view.submit(good());
    await view.confirm();
    expect(view.html(), text).toContain(text);
    expect(view.html()).not.toContain('internal detail text');
  }
  expect(hooks.refresh).not.toHaveBeenCalled();
});
