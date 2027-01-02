import { readFileSync } from 'node:fs';
import { type ComponentProps, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ToolsPage from '../../app/(console)/setup/tools/page';
import NewToolPage from '../../app/(console)/setup/tools/new/page';
import ToolPage from '../../app/(console)/setup/tools/[name]/page';
import NewToolVersionPage from '../../app/(console)/setup/tools/[name]/versions/new/page';
import ToolVersionPage from '../../app/(console)/setup/tools/[name]/versions/[ordinal]/page';
import { ENVIRONMENT_TEXT } from '../../areas/govern/payloads';
import { CheckArguments } from '../../areas/setup/CheckArguments';
import { DeleteTool } from '../../areas/setup/DeleteTool';
import { NewTool } from '../../areas/setup/NewTool';
import { AddNotice, NewToolVersion } from '../../areas/setup/NewToolVersion';
import { RequestClassification } from '../../areas/setup/RequestClassification';
import { ToolAttributes } from '../../areas/setup/ToolAttributes';
import { ToolBinding } from '../../areas/setup/ToolBinding';
import { ChoiceEntry, TextEntry, TickEntry } from '../../areas/setup/ToolFields';
import * as t from '../../areas/setup/tools';
import { Button, ConfirmDialog, Form } from '../../design';
import type { McpDefinitionView, ToolAttributesView, ToolVersionView, ToolView } from '../../lib/api/calls';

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
const NAME = 'crm.export';
const ME = uuid(1);
const TAYLOR = uuid(2);
const REQUEST = uuid(77);
const OWNER = ['agent.manage', 'directory.read', 'tool.register', 'mcp.register'];
const OPERATOR = [...OWNER, 'tool.classify'];
const PACKS = ['agp.core', 'agp.tools', 'agp.identity', 'exec.temporal'];
const DIGEST = `sha256:${'a'.repeat(64)}`;
const tool = (o: Partial<ToolView> = {}): ToolView => ({ tenant_id: 't', name: NAME, description: 'Export a segment', mcp_server_ref: 'crm.connector', version: 3,
  created_at: at, updated_at: at, ...o });
const attributes = (o: Partial<ToolAttributesView> = {}): ToolAttributesView => ({ state: 'approved', output_classification: 'internal', reads_private_data: true,
  ingests_untrusted_content: false, external_egress: false, output_schema: null, revision: 4, change_request_id: uuid(70), approved_by: uuid(3), approved_at: at, ...o });
const UNSET = attributes({ state: 'unset', output_classification: 'secret', ingests_untrusted_content: true, external_egress: true, revision: 0,
  change_request_id: null, approved_by: null, approved_at: null });
const version = (o: Partial<ToolVersionView> = {}): ToolVersionView => ({ tenant_id: 't', name: NAME, ordinal: 2, description: 'Export', json_schema: { type: 'object' },
  base_risk: 'low', reversibility: 'compensable', environments: ['staging', 'hybrid-dp'], classification: 'pending_classification', classified_by: TAYLOR, approved_by: null,
  classification_change_request_id: null, output_attributes: UNSET, mcp_definition: null, created_at: at, ...o });
const pin = (o: Partial<McpDefinitionView> = {}): McpDefinitionView => ({ server: 'crm.connector', name: 'export_segment', digest: DIGEST, quarantine: null,
  definition: { name: 'export_segment', inputSchema: { type: 'object' } }, injection: { score: 0, signals: [], flagged: false, scored_at: at, model: null }, ...o });
const pending = (kind: string, o: Record<string, unknown> = {}) => ({ id: REQUEST, kind, state: 'pending', expires_at: future, payload: { tool_name: NAME, tool_version: 2 }, ...o });
const error = (details: string[] = []) => ({ code: 'X', message: 'internal detail text', request_id: '', details });

type Call = { method: string; path: string; key: string | null; ifMatch: string | null; body: string | undefined };
type Answer = [number, unknown] | 'lost';
function api(opts: { capabilities?: string[]; packs?: string[]; write?: Answer[]; tool?: unknown; tools?: unknown; versions?: unknown; version?: unknown;
  requests?: Record<string, unknown>; status?: number; requestStatus?: number; servers?: unknown } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  const answers = [...opts.write ?? []];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search, searchParams } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    const headers = new Headers(init.headers);
    calls.push({ method, path: pathname + search, key: headers.get('Idempotency-Key'), ifMatch: headers.get('If-Match'), body: init.body as string | undefined });
    if (method !== 'GET') {
      const answer = answers.shift() ?? 'lost';
      if (answer === 'lost') throw new TypeError('network');
      return answer[0] === 204 ? new Response(null, { status: 204 }) : Response.json(answer[1], { status: answer[0] });
    }
    if (pathname === '/auth/session') return Response.json({ principal_id: ME, tenant_id: 't-1', role: 'operator', display_name: 'Olivia Park',
      capabilities: opts.capabilities ?? OPERATOR, idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? PACKS).map(pack_id => ({ pack_id, enabled: true })) });
    if (pathname === '/v1/principals') return Response.json({ items: searchParams.get('kind') === 'group' ? [] : [{ principal_id: TAYLOR, display_name: 'Taylor Reed' }], next_cursor: null });
    if (pathname === '/v1/change-requests') {
      return opts.requestStatus ? Response.json(error(), { status: opts.requestStatus }) : Response.json({ items: opts.requests?.[searchParams.get('kind') ?? ''] ?? [] });
    }
    if (opts.status) return Response.json(error(), { status: opts.status });
    if (pathname === '/v1/mcp-servers') return Response.json({ items: opts.servers ?? [{ tenant_id: 't', name: 'crm.connector', endpoint_ref: 'vault:crm', declared_tools: [], created_at: at }] });
    if (pathname === '/v1/tools') return Response.json({ items: opts.tools ?? [tool()] });
    if (pathname.endsWith('/versions')) return Response.json({ items: opts.versions ?? [version({ ordinal: 1, classification: 'declared' }), version()] });
    if (pathname.includes('/versions/')) return Response.json(opts.version ?? version());
    return Response.json(opts.tool ?? tool());
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.method === 'GET' && call.path.startsWith('/v1/')).map(call => call.path);
const writes = (calls: Call[]) => calls.filter(call => call.method !== 'GET');
const list = async (query: Record<string, string | string[]> = {}) => render(await ToolsPage({ searchParams: Promise.resolve(query) }));
const detailTree = (name = NAME) => ToolPage({ params: Promise.resolve({ name }) });
const detail = async (name = NAME) => render(await detailTree(name));
const versionTree = (ordinal = '2', name = NAME) => ToolVersionPage({ params: Promise.resolve({ name, ordinal }) });
const versionPage = async (ordinal = '2', name = NAME) => render(await versionTree(ordinal, name));
const newVersion = async (name = NAME) => render(await NewToolVersionPage({ params: Promise.resolve({ name }) }));

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  return [node, ...elements(node.props.children as ReactNode)];
}
const find = (node: ReactNode, type: unknown, match: Props = {}) =>
  elements(node).find(element => element.type === type && Object.entries(match).every(([key, value]) => element.props[key] === value));

/** One mounted component: its state lives in `slots`, and `props` can change as a refresh changes them. */
function mounted<C extends (props: any) => ReactNode>(component: C, first: ComponentProps<C>) {
  const slots: unknown[] = [];
  let props = first;
  const once = () => {
    hooks.slots = slots;
    hooks.index = 0;
    try { return component(props); } finally { hooks.slots = null; }
  };
  // A state set while rendering renders again, as React does.
  const tree = () => { once(); return once(); };
  const settle = async () => { for (let turn = 0; turn < 20; turn += 1) await new Promise(resolve => setImmediate(resolve)); };
  const prevent = vi.fn();
  return {
    tree, prevent, html: () => render(tree()), refreshed: (next: Partial<ComponentProps<C>>) => { props = { ...props, ...next }; },
    type: (type: unknown, name: string, value: string) => (find(tree(), type, { name })!.props.onValue ?? find(tree(), type, { name })!.props.onToggle)(value),
    submit: async () => { find(tree(), Form)!.props.onSubmit({ preventDefault: prevent, currentTarget: {} }); await settle(); },
    press: async (label: string) => { find(tree(), Button, { children: label })!.props.onClick(); await settle(); },
    asked: () => { const dialog = find(tree(), ConfirmDialog); return dialog?.props.open ? dialog.props : undefined; },
    confirm: async () => { find(tree(), ConfirmDialog)!.props.onConfirm(); await settle(); },
  };
}
const typed = (values: Record<string, string>) => vi.stubGlobal('FormData', class { get(name: string) { return values[name] ?? null; } });

const classify = (o: Partial<ComponentProps<typeof RequestClassification>> = {}) => mounted(RequestClassification, {
  version: { name: NAME, ordinal: 2, base_risk: 'low', reversibility: 'compensable' }, waiting: true, pinned: false, offered: true, approvalsOn: true, open: null, ...o });

test('the list and the pages show every tool version and class state', async () => {
  const calls = api({ tools: [tool(), tool({ name: 'crm.search', mcp_server_ref: null, description: '' })] });
  const html = await list();
  expect(reads(calls)).toEqual(['/v1/tools']);
  expect(html).toContain('<a href="/setup/tools/crm.export">crm.export</a>');
  expect(html).toContain('<a href="/setup/tools/mcp-servers/crm.connector">crm.connector</a>');
  expect(html).toContain('<td class="ag-cell-wrap">None</td><td>None</td>');
  expect(html).toContain('aria-current="page">Tools</a>');
  expect(html).toContain('href="/setup/tools/new">New tool</a>');
  api({ tools: [] });
  expect(await list()).toContain('No tools yet');
  const paged = api();
  for (const query of [{ cursor: 'abc' }, { cursor: ['a', 'b'] }]) expect(await list(query)).toContain('This list address is not valid');
  expect(reads(paged)).toEqual([]);
  api();
  const one = await detail();
  expect(one.indexOf('>Version 2</a>')).toBeGreaterThan(-1);
  expect(one.indexOf('>Version 2</a>')).toBeLessThan(one.indexOf('>Version 1</a>'));
  expect(one).toContain('Waiting for approval');
  expect(one).toContain('<td class="ag-cell-wrap">Staging, Hybrid data plane</td>');
  api({ versions: [] });
  expect(await detail()).toContain('No agent can call this tool until it has a version.');
  const states: [ToolVersionView['classification'], string, string][] = [
    ['legacy', 'Recorded before class checks', 'It keeps the class it was given.'], ['declared', 'Declared', 'This class needed no approval'],
    ['pending_classification', 'Waiting for approval', 'high risk and irreversible until a second person approves its class.'], ['approved', 'Approved', 'A second person approved this class.'],
  ];
  for (const [classification, badge, text] of states) {
    api({ version: version({ classification, approved_by: classification === 'approved' ? uuid(3) : null, classification_change_request_id: classification === 'approved' ? REQUEST : null }) });
    const page = await versionPage();
    expect(page, classification).toContain(`<span class="ag-badge-label">${badge}</span>`);
    expect(page, classification).toContain(text);
    expect(page, classification).toContain('<dt>Added by</dt><dd>Taylor Reed</dd>');
    expect(page.includes(`/govern/change-requests/${REQUEST}`), classification).toBe(classification === 'approved');
    expect(page.includes('>Request approval</button>'), classification).toBe(classification === 'pending_classification');
    expect(page).not.toContain('style=');
  }
  api({ version: version({ classification: 'later' as 'legacy' }) });
  expect(await versionPage()).toContain('<span class="ag-badge-label">later</span>');
});

test('an unreadable body gives the retry state', async () => {
  const bad: [Parameters<typeof api>[0], () => Promise<string>][] = [
    [{ tools: [tool(), { name: NAME }] }, list], [{ tools: 'x' }, list], [{ tool: { name: NAME } }, detail], [{ versions: [version(), { ordinal: 1 }] }, detail],
    [{ version: { ...version(), json_schema: null } }, versionPage], [{ version: { ...version(), output_attributes: null } }, versionPage],
    [{ version: { ...version(), mcp_definition: { server: 'a.b' } } }, versionPage], [{ tool: {} }, newVersion], [{ status: 503 }, list], [{ status: 503 }, versionPage],
  ];
  for (const [index, [opts, page]] of bad.entries()) {
    api(opts);
    const html = await page();
    expect(html, String(index)).toContain('Something went wrong');
    expect(html, String(index)).toContain('>Try again</a>');
    expect(html, String(index)).not.toContain('internal detail text');
  }
  api({ status: 404 });
  expect(await versionPage()).toContain('Not found');
});

test('an auditor deep link is refused with no read', async () => {
  const pages = [list, detail, versionPage, newVersion, async () => render(await NewToolPage())];
  for (const page of pages) {
    const auditor = api({ capabilities: ['audit.read', 'directory.read'] });
    expect(await page()).toContain('<code class="ag-code">agent.manage</code>');
    expect(reads(auditor)).toEqual([]);
    const off = api({ packs: ['agp.core'] });
    expect(await page()).toContain('Not found');
    expect(reads(off)).toEqual([]);
  }
  for (const page of pages.slice(3)) {
    const reader = api({ capabilities: ['agent.manage'] });
    expect(await page()).toContain('<code class="ag-code">tool.register</code>');
    expect(reads(reader)).toEqual([]);
  }
  const malformed = api();
  for (const name of ['export', 'Crm.export', 'crm..export', '..', `a.${'b'.repeat(127)}`]) for (const page of [detail, newVersion]) expect(await page(name), name).toContain('Not found');
  for (const ordinal of ['0', '01', '-1', '1.5', 'new', '9999999999']) expect(await versionPage(ordinal), ordinal).toContain('Not found');
  expect(reads(malformed)).toEqual([]);
});

test('edits need tool.register', async () => {
  api({ capabilities: ['agent.manage'] });
  expect(await list()).not.toContain('New tool');
  const calls = api({ capabilities: ['agent.manage'] });
  const html = await detail();
  for (const text of ['Add a version', 'Change the MCP server', 'Delete tool']) expect(html).not.toContain(text);
  expect(reads(calls)).not.toContain('/v1/mcp-servers');
  api();
  const mine = await detail();
  for (const text of ['Add a version', 'Change the MCP server', 'Delete tool']) expect(mine).toContain(text);
  api({ servers: 'x' });
  const unread = await detail();
  expect(unread).toContain('The MCP servers could not be read, so the server of this tool cannot be changed now.');
  expect(unread).not.toContain('Change the MCP server');
});

test('the held text shows and Request approval needs tool.classify', async () => {
  const held = 'The gateway treats this version as high risk and irreversible until a second person approves its class.';
  const refused = 'The gateway refuses every call of this version until a second person approves it.';
  api({ capabilities: OWNER });
  const owner = await versionPage();
  expect(owner).toContain(held);
  expect(owner).toContain(t.ASK_TEXT);
  expect(owner).not.toContain('>Request approval</button>');
  expect(owner).not.toContain('Change the attributes');
  api();
  const operator = await versionPage();
  expect(operator).toContain(held);
  expect(operator).toContain('>Request approval</button>');
  expect(operator).toContain('Change the attributes');
  api({ version: version({ mcp_definition: pin() }) });
  const pinned = await versionPage();
  expect(pinned).toContain(refused);
  expect(pinned).not.toContain(held);
  const off = api({ packs: ['agp.core', 'agp.tools', 'agp.identity'] });
  const without = await versionPage();
  expect(without).toContain(held);
  expect(without).toContain(t.APPROVALS_OFF_TEXT);
  for (const text of ['>Request approval</button>', 'Change the attributes']) expect(without).not.toContain(text);
  expect(reads(off).filter(path => path.startsWith('/v1/change-requests'))).toEqual([]);
});

test('a request that is already waiting is linked and not offered again', async () => {
  const calls = api({ requests: { tool_classification: [pending('tool_classification', { id: uuid(5), payload: { tool_name: NAME, tool_version: 1 } }),
    pending('tool_classification', { id: uuid(6), expires_at: at }), pending('tool_classification', { id: uuid(7), payload: { tool_name: 'crm.search', tool_version: 2 } }), pending('tool_classification')], tool_attributes: [pending('tool_attributes', { id: uuid(8) })] } });
  const html = await versionPage();
  expect(reads(calls)).toEqual(expect.arrayContaining(['/v1/change-requests?state=pending&kind=tool_classification', '/v1/change-requests?state=pending&kind=tool_attributes']));
  expect(html).toContain(`${t.OPEN_CLASS_TEXT} <a href="/govern/change-requests/${REQUEST}">`);
  expect(html).not.toContain('>Request approval</button>');
  expect(html).toContain(`<a href="/govern/change-requests/${uuid(8)}">`);
  expect(html).toContain('Change the attributes');
  api({ requestStatus: 503 });
  const unknown = await versionPage();
  expect(unknown).toContain(t.UNCHECKED_TEXT);
  expect(unknown).toContain('>Request approval</button>');
});

test('a classification is sent with the class of the version', async () => {
  const calls = api({ write: [[201, { id: REQUEST }]] });
  const form = classify();
  await form.press('Request approval');
  expect(writes(calls)).toEqual([]);
  expect(form.asked()).toMatchObject({ title: 'Request approval of this class? A request cannot be withdrawn.',
    target: { name: 'low risk and compensable, for crm.export version 2' } });
  await form.confirm();
  expect(writes(calls).map(({ method, path, body }) => [method, path, JSON.parse(body!)])).toEqual([['POST', '/v1/change-requests',
    { kind: 'tool_classification', payload: { tool_name: NAME, tool_version: 2, base_risk: 'low', reversibility: 'compensable' } }]]);
  expect(form.html()).toContain(`<a href="/govern/change-requests/${REQUEST}">View the change request</a>`);
  await form.confirm();
  expect(writes(calls)).toHaveLength(1);
});

test('filing refusals use words for the person who files', async () => {
  const cases: [Answer, string][] = [
    [[412, error(['classification_not_pending'])], t.NOT_PENDING_TEXT], [[403, error(['conflicting_roles'])], t.MAKER_REFUSED_TEXT],
    [[404, error()], t.APPROVALS_OFF_TEXT], [[503, error()], t.RETRY_TEXT], ['lost', t.RETRY_TEXT], [[400, error()], t.NOT_ACCEPTED_TEXT], [[429, error()], t.RATE_TEXT],
    [[403, error()], 'You do not have permission'],
  ];
  for (const [answer, text] of cases) {
    const calls = api({ write: [answer] });
    const form = classify();
    await form.press('Request approval');
    await form.confirm();
    const html = form.html();
    expect(html).toContain(text);
    expect(html).not.toMatch(/Reject it|internal detail text/);
    expect(writes(calls)).toHaveLength(1);
  }
});

test('an unanswered request keeps its key and an answered one does not', async () => {
  const calls = api({ write: ['lost', [403, error(['conflicting_roles'])], [201, { id: REQUEST }]] });
  const form = classify();
  for (let n = 0; n < 3; n += 1) {
    await form.press('Request approval');
    await form.confirm();
  }
  const [first, second, third] = writes(calls).map(call => call.key);
  expect(second).toBe(first);
  expect(third).not.toBe(first);
  const twice = async (form: { submit: () => Promise<void>; confirm: () => Promise<void> } , confirms: boolean) => {
    const sent = api({ write: ['lost', 'lost', 'lost', 'lost'] });
    for (let n = 0; n < 2; n += 1) { await form.submit(); if (confirms) await form.confirm(); }
    expect(writes(sent).length).toBeGreaterThan(1);
    expect(new Set(writes(sent).map(call => call.key)).size).toBe(1);
  };
  const add = mounted(NewToolVersion, { tool: NAME, server: null });
  add.type(TextEntry, 'json_schema', '{"type":"object"}');
  add.type(TickEntry, 'environments', 'ci');
  await twice(add, true);
  await twice(mounted(ToolAttributes, { name: NAME, ordinal: 2, attributes: attributes(), open: null }), true);
  const binding = mounted(ToolBinding, { tool: { name: NAME, version: 3, server: null }, servers: ['crm.connector'] });
  binding.type(ChoiceEntry, 'mcp_server_ref', 'crm.connector');
  await twice(binding, false);
});

test('the sent notice survives the refresh', async () => {
  api({ write: [[201, { id: REQUEST }]] });
  const form = classify();
  await form.press('Request approval');
  await form.confirm();
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  form.refreshed({ open: REQUEST });
  expect(form.html()).toContain(t.SENT_TEXT);
  expect(form.html()).not.toContain(t.OPEN_CLASS_TEXT);
  expect(form.html()).not.toContain('>Request approval</button>');
  form.refreshed({ waiting: false, open: null });
  expect(form.tree()).toBeNull();
  api({ write: [[201, { id: REQUEST }]] });
  const other = mounted(ToolAttributes, { name: NAME, ordinal: 2, attributes: attributes(), open: null });
  other.type(ChoiceEntry, 'output_classification', 'public');
  await other.submit();
  await other.confirm();
  expect(hooks.refresh).toHaveBeenCalledTimes(2);
  other.refreshed({ open: REQUEST });
  expect(other.html()).toContain(t.SENT_TEXT);
  expect(other.html()).not.toContain(t.OPEN_ATTRIBUTES_TEXT);
  // The page renders both whatever the state, so React keeps them mounted.
  for (const classification of ['pending_classification', 'approved'] as const) {
    api({ version: version({ classification }) });
    const page = await versionTree();
    expect(find(page, RequestClassification)?.key, classification).toBeNull();
    expect(find(page, ToolAttributes)?.key, classification).toBeNull();
  }
});

test('attributes keep the base revision they were opened with after a refresh', async () => {
  const calls = api({ write: [[412, error(['tool_attributes_not_applicable'])]] });
  const form = mounted(ToolAttributes, { name: NAME, ordinal: 2, attributes: attributes(), open: null });
  form.type(ChoiceEntry, 'output_classification', 'public');
  form.type(TickEntry, 'attributes', 'external_egress');
  form.refreshed({ attributes: attributes({ revision: 5, output_classification: 'secret' }) });
  expect(form.html()).toContain(t.ATTRIBUTES_MOVED_TEXT);
  expect(find(form.tree(), ChoiceEntry)!.props.value).toBe('public');
  await form.submit();
  expect(form.asked()).toMatchObject({ title: 'Send these attributes for approval? A request cannot be withdrawn.', target: { name: 'crm.export version 2' } });
  await form.confirm();
  expect(writes(calls).map(call => JSON.parse(call.body!))).toEqual([{ kind: 'tool_attributes', payload: { tool_name: NAME, tool_version: 2, output_classification: 'public',
    reads_private_data: true, ingests_untrusted_content: false, external_egress: true, output_schema: null, base_revision: 4 } }]);
  expect(form.html()).toContain(t.ATTRIBUTES_CHANGED_TEXT);
  expect(form.html()).not.toContain('Reject it');
  await form.press('Reload');
  expect(find(form.tree(), ChoiceEntry)!.props.value).toBe('secret');
  expect(form.html()).not.toContain('>Reload</button>');
  const clean = mounted(ToolAttributes, { name: NAME, ordinal: 2, attributes: attributes(), open: null });
  clean.tree();
  clean.refreshed({ attributes: attributes({ revision: 5, output_classification: 'secret' }) });
  expect(find(clean.tree(), ChoiceEntry)!.props.value).toBe('secret');
  expect(clean.html()).not.toContain(t.ATTRIBUTES_MOVED_TEXT);
});

test('a stale binding offers Reload and does not resend', async () => {
  const calls = api({ write: [[409, error()], [409, error()]] });
  const opened = { name: NAME, version: 3, server: null };
  const form = mounted(ToolBinding, { tool: opened, servers: ['crm.connector', 'git.hub'] });
  await form.submit();
  expect(writes(calls)).toEqual([]);
  expect(form.html()).toContain(t.SAME_TEXT);
  form.type(ChoiceEntry, 'mcp_server_ref', 'crm.connector');
  await form.submit();
  expect(writes(calls)).toMatchObject([{ method: 'PATCH', path: '/v1/tools/crm.export', ifMatch: '"3"', body: '{"mcp_server_ref":"crm.connector"}' }]);
  expect(form.html()).toContain(t.TOOL_CHANGED_TEXT);
  expect(form.html()).toContain('>Reload</button>');
  expect(hooks.refresh).not.toHaveBeenCalled();
  form.refreshed({ tool: { name: NAME, version: 4, server: 'git.hub' } });
  expect(find(form.tree(), ChoiceEntry)!.props.value).toBe('crm.connector');
  await form.submit();
  expect(writes(calls).map(call => call.ifMatch)).toEqual(['"3"', '"3"']);
  await form.press('Reload');
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  expect(find(form.tree(), ChoiceEntry)!.props.value).toBe('git.hub');
  expect(form.html()).not.toContain('>Reload</button>');
  expect(writes(calls)).toHaveLength(2);
});

test('a refresh starts an untouched binding again and marks a changed one', () => {
  const next = { name: NAME, version: 4, server: 'git.hub' };
  const form = mounted(ToolBinding, { tool: { name: NAME, version: 3, server: null }, servers: ['crm.connector', 'git.hub'] });
  form.tree();
  form.refreshed({ tool: next });
  expect(find(form.tree(), ChoiceEntry)!.props.value).toBe('git.hub');
  expect(form.html()).not.toContain(t.TOOL_MOVED_TEXT);
  form.type(ChoiceEntry, 'mcp_server_ref', '');
  form.refreshed({ tool: { ...next, version: 5 } });
  expect(form.html()).toContain(t.TOOL_MOVED_TEXT);
  expect(find(form.tree(), ChoiceEntry)!.props.value).toBe('');
});

test('a saved binding keeps its notice through the refresh', async () => {
  const calls = api({ write: [[200, tool({ version: 4, mcp_server_ref: null })], [200, tool({ version: 5 })]] });
  const form = mounted(ToolBinding, { tool: { name: NAME, version: 3, server: 'crm.connector' }, servers: ['crm.connector'] });
  form.type(ChoiceEntry, 'mcp_server_ref', '');
  await form.submit();
  expect(writes(calls).map(call => call.body)).toEqual(['{"mcp_server_ref":null}']);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  expect(form.html()).toContain(t.BOUND_TEXT);
  form.refreshed({ tool: { name: NAME, version: 4, server: null } });
  expect(form.html()).toContain(t.BOUND_TEXT);
  expect(form.html()).not.toContain('>Reload</button>');
  form.type(ChoiceEntry, 'mcp_server_ref', 'crm.connector');
  await form.submit();
  expect(writes(calls).map(call => call.ifMatch)).toEqual(['"3"', '"4"']);
  api();
  expect(find(await detailTree(), ToolBinding)?.key).toBeNull();
});

test('delete says the name is gone for good', async () => {
  const calls = api({ write: [[409, error()], 'lost', 'lost', [204, null]] });
  const form = mounted(DeleteTool, { name: NAME, version: 3 });
  expect(form.html()).toContain('its name can never be used again');
  await form.press('Delete tool');
  expect(form.asked()).toMatchObject({ title: 'Delete this tool? Its name can never be used again.', destructive: true, target: { name: NAME } });
  // The refresh brings version 4 while the dialog is open.
  form.refreshed({ version: 4 });
  await form.confirm();
  expect(writes(calls)).toMatchObject([{ method: 'DELETE', path: '/v1/tools/crm.export', ifMatch: '"3"' }]);
  expect(form.html()).toContain(t.DELETE_CHANGED_TEXT);
  await form.press('Reload');
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  await form.press('Delete tool');
  await form.confirm();
  expect(form.html()).toContain(t.RETRY_TEXT);
  await form.press('Delete tool');
  await form.confirm();
  expect(writes(calls).map(call => call.ifMatch)).toEqual(['"3"', '"4"', '"4"', '"4"']);
  expect(new Set(writes(calls).slice(1).map(call => call.key)).size).toBe(1);
  form.refreshed({ version: 5 });
  expect(form.html()).toContain('Tool deleted. Its name can never be used again.');
  expect(form.html()).toContain('<a href="/setup/tools">All tools</a>');
  expect(form.html()).not.toContain('Delete tool</button>');
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
});

test('a create retry reuses its key', async () => {
  const calls = api({ write: ['lost', 'lost', [201, tool()]] });
  typed({ name: ` ${NAME} `, description: ' Export ', mcp_server_ref: 'crm.connector' });
  const form = mounted(NewTool, { servers: ['crm.connector'] });
  await form.submit();
  expect(form.asked()).toMatchObject({ title: 'Register this tool? Its name and description can never be changed.', target: { name: NAME } });
  expect(writes(calls)).toEqual([]);
  await form.confirm();
  expect(form.html()).toContain(t.RETRY_TEXT);
  await form.submit();
  await form.confirm();
  expect(writes(calls)).toHaveLength(3);
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(1);
  expect(writes(calls)[0]!.key).toMatch(/^[0-9a-f-]{36}$/);
  expect(JSON.parse(writes(calls)[2]!.body!)).toEqual({ name: NAME, description: 'Export', mcp_server_ref: 'crm.connector' });
  form.refreshed({ servers: ['crm.connector', 'git.hub'] });
  expect(form.html()).toContain(t.REGISTERED_TEXT);
  expect(form.html()).toContain('href="/setup/tools/crm.export/versions/new"');
  expect(form.html()).not.toContain('<form');
});

test('a new tool is checked first and its refusals are plain', async () => {
  const calls = api({ write: [[409, error()], [404, error()]] });
  const wrong: Record<string, string>[] = [{ name: 'export' }, { name: 'Crm.export' }, { name: '' }, { name: NAME, description: 'x'.repeat(1025) }, { name: NAME, mcp_server_ref: 'x' }];
  for (const values of wrong) {
    typed(values);
    const form = mounted(NewTool, { servers: [] });
    await form.submit();
    expect(form.asked(), JSON.stringify(values).slice(0, 60)).toBeUndefined();
    expect(form.html()).toContain('1 field needs attention.');
    if (values.name !== NAME) expect(form.html()).toContain('aria-invalid="true" aria-describedby="field-name-hint field-name-error"');
  }
  expect(writes(calls)).toEqual([]);
  typed({ name: NAME });
  const form = mounted(NewTool, { servers: null });
  expect(form.html()).toContain('The MCP servers could not be read.');
  for (const text of [t.NAME_TAKEN_TEXT, t.NO_SERVER_TEXT]) {
    await form.submit();
    await form.confirm();
    expect(form.html()).toContain(text);
  }
  expect(writes(calls).map(call => call.body)).toEqual(Array(2).fill(JSON.stringify({ name: NAME, description: '' })));
});

test('the JSON checks follow the API limits', () => {
  const object = (o: object = {}) => JSON.stringify({ type: 'object', ...o });
  const padded = (size: number) => object({ title: 'x'.repeat(size - object({ title: '' }).length) });
  const schemas: [string, string | null][] = [['', 'empty'], ['{', 'json'], ['[]', 'not_object'], ['null', 'not_object'], ['{}', 'not_schema'], [object(), null], [` ${object()}\n`, null],
    [object({ $schema: 'https://json-schema.org/draft/2020-12/schema' }), null], [object({ $schema: 'http://json-schema.org/draft-07/schema#' }), 'draft'],
    [padded(65536), null], [padded(65537), 'too_large'], [padded(65537).replace('x', 'é'), 'too_large']];
  for (const [text, want] of schemas) expect(t.schemaProblem(text), text.slice(0, 60)).toBe(want);
  const definition = (o: object = {}) => JSON.stringify({ name: 'export', inputSchema: { type: 'object' }, ...o });
  const definitions: [string, string | null][] = [[definition(), null], [definition({ _meta: {} }), null], [JSON.stringify({ tools: [JSON.parse(definition())] }), 'upstream_name'],
    [definition({ name: 'a b' }), 'upstream_name'], [definition({ name: 'a'.repeat(129) }), 'upstream_name'], [definition({ inputSchema: undefined }), 'input_schema'],
    [definition({ inputSchema: { type: 'array' } }), 'input_schema'],
    [definition({ inputSchema: { type: 'object', $schema: 'http://json-schema.org/draft-07/schema#' } }), 'upstream_draft'],
    [definition({ outputSchema: { type: 'object', $schema: 'http://json-schema.org/draft-07/schema#' } }), 'upstream_draft'],
    [definition({ description: 'é'.repeat(1024) }), null], [definition({ description: 'x'.repeat(1025) }), 'upstream_description'],
    [definition({ icons: [{ src: 'x'.repeat(200000) }] }), null], [definition({ title: 'x'.repeat(200000) }), 'too_large'], ['', 'empty']];
  for (const [text, want] of definitions) expect(t.definitionProblem(text), text.slice(0, 60)).toBe(want);
  expect(t.outputSchemaProblem('  ')).toBeNull();
  expect(t.outputSchemaProblem(padded(8192))).toBeNull();
  expect(t.outputSchemaProblem(padded(8193))).toBe('too_large');
  expect(t.outputSchemaProblem(padded(8000).replace('x'.repeat(100), '<'.repeat(100)))).toBe('too_large');
  expect(t.argumentsProblem('{"a":1}')).toBeNull();
  expect(t.argumentsProblem('[1]')).toBe('not_object');
  expect(Object.keys(t.TOOL_ENVIRONMENT_TEXT)).toEqual(['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp']);
  for (const [key, text] of Object.entries(ENVIRONMENT_TEXT)) expect(t.environmentsText([key])).toBe(text);
  expect(new Set(Object.values(t.TOOL_ENVIRONMENT_TEXT)).size).toBe(7);
  const input: t.VersionInput = { source: 'schema', schema: object(), definition: '', description: '', baseRisk: 'low', reversibility: 'reversible', environments: ['ci'] };
  expect(t.versionProblems(input)).toEqual({});
  expect(Object.keys(t.versionProblems({ ...input, schema: '{', description: 'x'.repeat(1025), baseRisk: 'none', reversibility: '', environments: [] })))
    .toEqual(['json_schema', 'description', 'base_risk', 'reversibility', 'environments']);
  expect(Object.keys(t.versionProblems({ ...input, environments: ['airgap'] }))).toEqual(['environments']);
  expect(Object.keys(t.versionProblems({ ...input, source: 'definition' }))).toEqual(['mcp_definition']);
});

test('a pasted document is sent exactly as typed', async () => {
  const definition = '{"name":"export_segment","inputSchema":{"type":"object","properties":{"n":{"maximum":1.0,"minimum":-12345678901234567890}}}}';
  const calls = api({ write: [[201, version({ ordinal: 3, mcp_definition: pin() })], [201, version({ ordinal: 4, classification: 'declared' })], [200, { valid: true }]] });
  const form = mounted(NewToolVersion, { tool: NAME, server: 'crm.connector' });
  expect(find(form.tree(), TextEntry, { name: 'json_schema' })).toBeUndefined();
  expect(find(form.tree(), TextEntry, { name: 'description' })).toBeUndefined();
  form.type(TextEntry, 'mcp_definition', ` ${definition}\n`);
  form.type(TickEntry, 'environments', 'hybrid-dp');
  form.type(TickEntry, 'environments', 'local');
  form.type(ChoiceEntry, 'base_risk', 'low');
  await form.submit();
  expect(form.asked()).toMatchObject({ title: 'Add this version? It cannot be changed or removed.', target: { name: NAME } });
  await form.confirm();
  expect(writes(calls)[0]).toMatchObject({ method: 'POST', path: '/v1/tools/crm.export/versions',
    body: `{"base_risk":"low","reversibility":"irreversible","environments":["local","hybrid-dp"],"mcp_definition":${definition}}` });
  form.refreshed({ server: null });
  const added = form.html();
  expect(added).not.toContain('<form');
  expect(added).toContain('Version 3 added.');
  expect(added).toContain('The gateway refuses every call of this version until a second person approves it.');
  expect(added).toContain('href="/setup/tools/crm.export/versions/3"');
  const plain = mounted(NewToolVersion, { tool: NAME, server: null });
  expect(find(plain.tree(), TickEntry, { name: 'source' })).toBeUndefined();
  plain.type(TextEntry, 'json_schema', '{"type":"object","maxProperties":2.0}');
  plain.type(TextEntry, 'description', ' Exports ');
  plain.type(TickEntry, 'environments', 'ci');
  await plain.submit();
  await plain.confirm();
  expect(writes(calls)[1]!.body).toBe('{"base_risk":"high","reversibility":"irreversible","environments":["ci"],"description":"Exports","json_schema":{"type":"object","maxProperties":2.0}}');
  expect(plain.html()).toContain('Its class needs no approval.');
  expect(await t.checkArguments(NAME, 2, ' {"n":1.0} ', 'k-1')).toEqual({ kind: 'accepted' });
  expect(writes(calls)[2]).toMatchObject({ path: '/v1/tools/crm.export/versions/2/validate-args', key: 'k-1', body: '{"args":{"n":1.0}}' });
});

test('the pending request is linked on classification_pending', async () => {
  const calls = api({ write: [[412, error(['classification_pending', `change_request_id=${REQUEST}`])], [400, error()], [404, error()]] });
  const form = mounted(NewToolVersion, { tool: NAME, server: null });
  await form.submit();
  expect(form.html()).toContain('2 fields need attention.');
  expect(writes(calls)).toEqual([]);
  form.type(TextEntry, 'json_schema', '{"type":"object"}');
  form.type(TickEntry, 'environments', 'ci');
  await form.submit();
  await form.confirm();
  const html = form.html();
  expect(html).toContain('Another version of this tool is waiting for its class to be approved.');
  expect(html).toContain(`<a href="/govern/change-requests/${REQUEST}">View the change request</a>`);
  expect(find(form.tree(), TextEntry, { name: 'json_schema' })!.props.value).toBe('{"type":"object"}');
  expect(render(<AddNotice tool={NAME} result={{ kind: 'waiting', requestId: null }} />)).not.toContain('<a');
  for (const text of [t.ADD_REFUSED_TEXT, t.GONE_TEXT]) {
    await form.submit();
    await form.confirm();
    expect(form.html()).toContain(text);
  }
});

test('a pinned definition renders as text and is cut', async () => {
  const long = pin({ definition: { name: 'export_segment', description: `${'y'.repeat(70000)}THE-END`, inputSchema: { type: 'object' } },
    quarantine: { observed_digest: null, quarantined_at: at }, injection: { score: 91, signals: ['ignore_instructions'], flagged: true, scored_at: at,
      model: { status: 'scored', classifier: 'modelgw:m@1', score: 88 } } });
  api({ version: version({ classification: 'approved', mcp_definition: long }), versions: [version({ classification: 'approved', mcp_definition: long })] });
  const html = await versionPage();
  expect(html).toContain('Only the first 65,536 characters are shown.');
  expect(html).not.toContain('THE-END');
  for (const text of [DIGEST, '91 of 100', '>Flagged</span>', '<code class="ag-code">ignore_instructions</code>', '88 of 100, by modelgw:m@1', 'export_segment',
    'refuses every call of this version for good', 'None: the server did not list the tool exactly once', t.FLAGGED_TEXT]) expect(html).toContain(text);
  expect(await detail()).toContain('Definition changed');
  api({ version: version({ mcp_definition: pin() }) });
  const calm = await versionPage();
  expect(calm).toContain('>Not flagged</span>');
  for (const text of [t.FLAGGED_TEXT, t.QUARANTINED_TEXT]) expect(calm).not.toContain(text);
  for (const [status, text] of [['unusable', 'The model gave no usable score'], ['unavailable', 'The model failed or did not answer in time'],
    ['not_entitled', 'Model checks are turned off for this organisation']] as const) expect(t.modelText({ status, classifier: null, score: null })).toBe(text);
  expect(t.modelText(null)).toBe('No model was set up when this version was added');
});

test('a definition with markup in its description stays text', async () => {
  const markup = '<img src=x onerror=alert(1)>';
  api({ version: version({ description: markup, mcp_definition: pin({ name: 'x', definition: { description: markup }, injection: { score: 1, signals: [markup], flagged: false, scored_at: null, model: null } }) }),
    tool: tool({ description: markup }), tools: [tool({ description: markup })] });
  for (const page of [versionPage, detail, list]) {
    const html = await page();
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).not.toContain('<img');
  }
});

test('checked arguments show accepted or refused and are stored nowhere', async () => {
  const calls = api({ write: [[200, { valid: true }], [400, error()], [404, error()]] });
  const form = mounted(CheckArguments, { name: NAME, ordinal: 2 });
  await form.submit();
  expect(form.html()).toContain('Paste the JSON here.');
  expect(writes(calls)).toEqual([]);
  for (const text of [t.ACCEPTED_TEXT, t.REFUSED_TEXT, t.GONE_TEXT]) {
    form.type(TextEntry, 'args', '{"owner":"acme-private"}');
    await form.submit();
    expect(form.html()).toContain(text);
  }
  expect(calls.map(call => call.path).join(' ')).not.toContain('acme-private');
  expect(hooks.refresh).not.toHaveBeenCalled();
});

test('every form stops the browser first and keeps values out of the address and storage', async () => {
  api();
  typed({});
  const forms = [mounted(NewTool, { servers: [] }), mounted(NewToolVersion, { tool: NAME, server: null }), mounted(CheckArguments, { name: NAME, ordinal: 2 }),
    mounted(ToolBinding, { tool: { name: NAME, version: 3, server: null }, servers: [] }), mounted(ToolAttributes, { name: NAME, ordinal: 2, attributes: UNSET, open: null })];
  for (const form of forms) {
    expect(form.html()).toContain('method="post"');
    await form.submit();
    expect(form.prevent).toHaveBeenCalledTimes(1);
  }
  for (const file of ['tools.ts', 'mcp-servers.ts', 'ToolFields.tsx', 'NewTool.tsx', 'ToolBinding.tsx', 'DeleteTool.tsx', 'NewToolVersion.tsx', 'RequestClassification.tsx',
    'ToolAttributes.tsx', 'CheckArguments.tsx', 'NewMcpServer.tsx']) {
    const source = readFileSync(new URL(`../../areas/setup/${file}`, import.meta.url), 'utf8');
    expect(source, file).not.toMatch(/localStorage|sessionStorage|console\.\w|method="get"|lib\/api\/request|lib\/session\/session|change-requests'/);
  }
});

test('a full list of pending requests says it could not check', async () => {
  const others = (kind: string, count: number) => Array.from({ length: count }, () => pending(kind, { payload: { tool_name: NAME, tool_version: 1 } }));
  api({ requests: { tool_classification: others('tool_classification', 200) } });
  const full = await versionPage();
  expect(full).toContain(t.UNCHECKED_TEXT);
  expect(full).toContain('>Request approval</button>');
  api({ requests: { tool_classification: others('tool_classification', 199) } });
  expect(await versionPage()).not.toContain(t.UNCHECKED_TEXT);
  api({ requests: { tool_classification: [...others('tool_classification', 199), pending('tool_classification')] } });
  const found = await versionPage();
  expect(found).toContain(t.OPEN_CLASS_TEXT);
  expect(found).not.toContain(t.UNCHECKED_TEXT);
});

test('tick boxes tie their problem to the group', () => {
  const group = (problems: t.Problems) => render(<TickEntry label="Environments" name="environments" problems={problems} chosen={[]} onToggle={() => {}}
    options={[{ value: 'ci', label: 'CI' }]} />);
  const wrong = group({ environments: t.ENVIRONMENT_PROBLEM });
  expect(wrong).toContain('role="group" aria-label="Environments" aria-describedby="field-environments-error"');
  expect(wrong).toContain('id="field-environments-error"');
  expect(group({})).not.toContain('aria-describedby');
});

test('a failed answer gives way to a waiting request', async () => {
  api({ write: ['lost'] });
  const form = classify();
  await form.press('Request approval');
  await form.confirm();
  expect(form.html()).toContain(t.RETRY_TEXT);
  form.refreshed({ open: REQUEST });
  expect(form.html()).toContain(t.OPEN_CLASS_TEXT);
  expect(form.html()).not.toContain(t.RETRY_TEXT);
});

test('a lost argument check asks only to try again', async () => {
  // A lost answer is retried once with the same key, so each submit takes two answers.
  api({ write: ['lost', 'lost', [429, error()], [429, error()]] });
  const form = mounted(CheckArguments, { name: NAME, ordinal: 2 });
  form.type(TextEntry, 'args', '{}');
  await form.submit();
  expect(form.html()).toContain('No answer came back. Try again.');
  expect(form.html()).not.toContain('recorded');
  await form.submit();
  expect(form.html()).toContain(t.RATE_TEXT);
});

test('the hints say what a waiting version and a large number do', () => {
  expect(t.CLASS_HINT).toContain('A version added while the one before it waits is compared with high and irreversible.');
  expect(t.OUTPUT_SCHEMA_HINT.endsWith('Leave it empty for none. Very large numbers may be rounded.')).toBe(true);
});

test('a version without a definition says the MCP server is not called', () => {
  const sentence = 'The gateway does not call the MCP server for a version without the server&#x27;s definition.';
  const bound = mounted(NewToolVersion, { tool: NAME, server: 'crm.connector' });
  expect(bound.html()).not.toContain(sentence);
  bound.type(TickEntry, 'source', 'definition');
  expect(bound.html()).toContain(sentence);
  expect(mounted(NewToolVersion, { tool: NAME, server: null }).html()).not.toContain(sentence);
});
