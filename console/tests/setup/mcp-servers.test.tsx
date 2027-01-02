import { isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import McpServersPage from '../../app/(console)/setup/tools/mcp-servers/page';
import McpServerPage from '../../app/(console)/setup/tools/mcp-servers/[name]/page';
import * as m from '../../areas/setup/mcp-servers';
import { NewMcpServer } from '../../areas/setup/NewMcpServer';
import { RETRY_TEXT } from '../../areas/setup/tools';
import { ConfirmDialog, Form } from '../../design';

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
const NAME = 'crm.connector';
// The shape of a real token, put together here so that no scanner takes the test for one.
const PASTED = `ghp_${'0ab1'.repeat(9)}`;
const server = (o: object = {}) => ({ tenant_id: 't', name: NAME, endpoint_ref: 'vault:mcp-crm-connector', declared_tools: ['crm.export', 'crm.contacts.search'], created_at: at, ...o });
const error = { code: 'X', message: 'internal detail text', request_id: '', details: [] };
type Call = { method: string; path: string; key: string | null; body: string | undefined };
function api(opts: { capabilities?: string[]; packs?: string[]; write?: ([number, unknown] | 'lost')[]; items?: unknown; one?: unknown; status?: number } = {}) {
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
    if (pathname === '/auth/session') return Response.json({ principal_id: 'me', tenant_id: 't-1', role: 'operator', display_name: 'Olivia Park',
      capabilities: opts.capabilities ?? ['agent.manage', 'mcp.register'], idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.tools']).map(pack_id => ({ pack_id, enabled: true })) });
    if (opts.status) return Response.json(error, { status: opts.status });
    return Response.json(pathname === '/v1/mcp-servers' ? { items: opts.items ?? [server()] } : opts.one ?? server());
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.method === 'GET' && call.path.startsWith('/v1/')).map(call => call.path);
const writes = (calls: Call[]) => calls.filter(call => call.method !== 'GET');
const listTree = (query: Record<string, string> = {}) => McpServersPage({ searchParams: Promise.resolve(query) });
const list = async (query: Record<string, string> = {}) => render(await listTree(query));
const detail = async (name = NAME) => render(await McpServerPage({ params: Promise.resolve({ name }) }));

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  return [node, ...elements(node.props.children as ReactNode)];
}
const find = (node: ReactNode, type: unknown) => elements(node).find(element => element.type === type);
function form() {
  const slots: unknown[] = [];
  const tree = () => {
    hooks.slots = slots;
    hooks.index = 0;
    try { return NewMcpServer(); } finally { hooks.slots = null; }
  };
  const settle = async () => { for (let turn = 0; turn < 20; turn += 1) await new Promise(resolve => setImmediate(resolve)); };
  const prevent = vi.fn();
  return {
    tree, slots, prevent, html: () => render(tree()), asked: () => find(tree(), ConfirmDialog)?.props,
    submit: async (values: Record<string, string>) => {
      const input = { value: values.endpoint_ref ?? '' };
      vi.stubGlobal('FormData', class { get(name: string) { return name === 'endpoint_ref' ? input.value : values[name] ?? null; } });
      find(tree(), Form)!.props.onSubmit({ preventDefault: prevent, currentTarget: { elements: { namedItem: (name: string) => (name === 'endpoint_ref' ? input : null) } } });
      await settle();
      return input;
    },
    confirm: async () => { find(tree(), ConfirmDialog)!.props.onConfirm(); await settle(); },
  };
}

test('an MCP server page says it cannot be changed', async () => {
  const calls = api();
  const html = await detail();
  expect(reads(calls)).toEqual(['/v1/mcp-servers/crm.connector']);
  expect(html).toContain('An MCP server cannot be changed or removed once it is registered.');
  expect(html).toContain('vault:mcp-crm-connector');
  expect(html).toContain('<li>crm.contacts.search</li>');
  expect(html).toContain('<code class="ag-code">toolgw/mcp/t-1/crm.connector/url</code>');
  expect(html).toContain('<code class="ag-code">toolgw/mcp/t-1/crm.connector/access-token</code>');
  expect(html).toContain(m.OPERATOR_TEXT);
  expect(html).not.toMatch(/<form|Delete|Save/);
  api({ one: server({ declared_tools: [] }) });
  expect(await detail()).toContain('None listed');
});

test('the MCP servers tab lists servers and offers Register to mcp.register', async () => {
  const calls = api();
  const html = await list();
  expect(reads(calls)).toEqual(['/v1/mcp-servers']);
  expect(html).toContain('<a href="/setup/tools/mcp-servers/crm.connector">crm.connector</a>');
  expect(html).toContain('<td class="ag-table-numeric">2</td>');
  expect(html).toContain('aria-current="page">MCP servers</a>');
  expect(html).toContain(m.PERMANENT_TEXT);
  expect(html).toContain('aria-label="Register an MCP server"');
  api({ capabilities: ['agent.manage'], items: [] });
  const reader = await list();
  expect(reader).toContain('No MCP servers yet');
  expect(reader).not.toContain('Register an MCP server');
});

test('an MCP server deep link follows the gate and a bad body gives retry', async () => {
  for (const page of [list, detail]) {
    const auditor = api({ capabilities: ['audit.read'] });
    expect(await page()).toContain('<code class="ag-code">agent.manage</code>');
    expect(reads(auditor)).toEqual([]);
    const off = api({ packs: [] });
    expect(await page()).toContain('Not found');
    expect(reads(off)).toEqual([]);
    api({ items: [server(), { name: NAME }], one: { name: NAME } });
    expect(await page()).toContain('Something went wrong');
  }
  const malformed = api();
  expect(await detail('connector')).toContain('Not found');
  expect(await list({ cursor: 'abc' })).toContain('This list address is not valid');
  expect(reads(malformed)).toEqual([]);
});

test('a refused reference is cleared and never shown or sent', async () => {
  const calls = api();
  for (const typed of ['https://user:pass@crm.example/mcp', `vault:${PASTED}`, 'vault:a..b', PASTED, 'Vault:crm', 'crm', `mcp:${'0a1b'.repeat(8)}`]) {
    const shown = form();
    const input = await shown.submit({ name: NAME, endpoint_ref: typed });
    expect(shown.prevent).toHaveBeenCalledTimes(1);
    expect(input.value, typed).toBe('');
    expect(shown.html()).toContain(m.REFERENCE_PROBLEM);
    expect(shown.html()).not.toContain(typed);
    expect(JSON.stringify(shown.slots)).not.toContain(typed);
    expect(shown.asked()).toBeUndefined();
  }
  expect(writes(calls)).toEqual([]);
  for (const good of ['vault:mcp-crm-connector', 'mcp:github-cloud', 'env:a']) expect(m.isReference(good), good).toBe(true);
  const names = (count: number) => Array.from({ length: count }, (_, index) => `a.b${index}`);
  const problems = (declared_tools: string[]) => Object.keys(m.serverProblems({ name: NAME, endpoint_ref: 'mcp:a', declared_tools }));
  expect(problems(names(256))).toEqual([]);
  for (const bad of [names(257), ['a.b', 'a.b'], ['export'], ['Crm.export']]) expect(problems(bad)).toEqual(['declared_tools']);
  expect(m.linesOf(' a.b \n\nc.d\r\n')).toEqual(['a.b', 'c.d']);
});

test('a registration confirms first and reuses its key and keeps its notice', async () => {
  const calls = api({ write: ['lost', 'lost', [201, server()]] });
  const values = { name: ` ${NAME} `, endpoint_ref: 'vault:crm', declared_tools: 'crm.export\n crm.search ' };
  const shown = form();
  const key = find(shown.tree(), Form)!.key;
  await shown.submit(values);
  expect(shown.asked()).toMatchObject({ title: 'Register this MCP server? It cannot be changed or removed.', target: { name: NAME } });
  expect(writes(calls)).toEqual([]);
  await shown.confirm();
  expect(shown.html()).toContain(RETRY_TEXT);
  expect(find(shown.tree(), Form)!.key).toBe(key);
  await shown.submit(values);
  await shown.confirm();
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(1);
  expect(JSON.parse(writes(calls)[2]!.body!)).toEqual({ name: NAME, endpoint_ref: 'vault:crm', declared_tools: ['crm.export', 'crm.search'] });
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  expect(find(shown.tree(), Form)!.key).not.toBe(key);
  expect(shown.html()).toContain(m.SERVER_REGISTERED_TEXT);
  expect(shown.html()).toContain('<a href="/setup/tools/mcp-servers/crm.connector">');
  // The refreshed page renders the same unkeyed form, so React keeps it and its notice.
  api({ items: [server(), server({ name: 'git.hub' })] });
  expect(find(await listTree(), NewMcpServer)?.key).toBeNull();
  api({ write: [[409, error]] });
  await shown.submit(values);
  await shown.confirm();
  expect(shown.html()).toContain(m.SERVER_TAKEN_TEXT);
  expect(shown.html()).not.toContain('internal detail text');
});
