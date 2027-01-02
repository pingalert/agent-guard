import { readFileSync } from 'node:fs';
import { type ComponentProps, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ConnectorPage from '../../app/(console)/setup/connectors/[id]/page';
import NewConnectorPage from '../../app/(console)/setup/connectors/new/page';
import ConnectorsPage from '../../app/(console)/setup/connectors/page';
import { ConnectorSettings, DeleteConnector, SyncConnector } from '../../areas/setup/ConnectorActions';
import { TextEntry } from '../../areas/setup/ConnectorFields';
import * as c from '../../areas/setup/connectors';
import { NewConnector } from '../../areas/setup/NewConnector';
import { QUARANTINE_REASON_TEXT } from '../../areas/setup/setup-labels';
import { Button, ConfirmDialog, Form } from '../../design';
import type { ConnectorConfigView, ConnectorKind } from '../../lib/api/calls';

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
const later = '2026-12-31T11:00:00Z';
const future = '2099-01-01T00:00:00Z';
const uuid = (n: number) => `01999999-0000-7000-8000-${String(n).padStart(12, '0')}`;
const ID = uuid(1);
const TAYLOR = uuid(2);
const FEED = 'https://inventory.example.com/agents';
const LIST = '/v1/shadow/connector-configs';
const SYNC = `/v1/shadow/connectors/${ID}/sync`;
const ADMIN = ['agent.manage', 'directory.read', 'entitlement.manage'];
const OPERATOR = ['agent.manage', 'directory.read'];
const BOTH = ['agp.shadow', 'agp.shadow.saas_inventory'];
// The shape of a real token, put together here so that no scanner takes the test for one.
const PASTED = `ghp_${'0ab1'.repeat(9)}`;
const connector = (o: Partial<ConnectorConfigView> = {}): ConnectorConfigView => ({ id: ID, kind: 'http_inventory', name: 'Team inventory', enabled: true, config: { endpoint: FEED },
  auth_ref: 'tenants/t-1/shadow-connectors/inventory-key', created_by: TAYLOR, created_at: at, updated_by: TAYLOR, updated_at: at, ...o } as ConnectorConfigView);
const aws = (o: Partial<ConnectorConfigView> = {}) => connector({ id: uuid(11), kind: 'aws_agent_registry', name: 'AWS', enabled: false,
  config: { endpoint: 'https://agent-registry-control.eu-west-1.api.aws', region: 'eu-west-1' }, ...o });
const google = (o: Partial<ConnectorConfigView> = {}) => connector({ id: uuid(12), kind: 'google_agent_registry', name: 'Google',
  config: { endpoint: 'https://agentregistry.googleapis.com', project: 'my-project-1', location: 'global' }, ...o });
const COUNTS = { observed: 3, created: 1, existing: 2, quarantined: 0, quarantine_reasons: {} };
const error = (details: string[] = []) => ({ code: 'X', message: 'internal detail text', request_id: '', details });
// The API sends a reason as the first detail.
const refused = (reason: string, details: string[] = []) => error([reason, ...details]);

type Call = { method: string; path: string; key: string | null; body: string | undefined };
type Answer = [number, unknown] | 'lost';
function api(opts: { capabilities?: string[]; packs?: string[]; features?: string[]; write?: Answer[]; list?: unknown; one?: unknown; status?: number } = {}) {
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
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? BOTH).map(pack_id => ({ pack_id, enabled: true })) });
    if (pathname === '/v1/edition') return Response.json({ edition: 'enterprise', features: (opts.features ?? [c.VENDOR_FEATURE]).map(id => ({ id, enabled: true })) });
    if (pathname === '/v1/principals') return Response.json({ items: search.includes('kind=group') ? [] : [{ principal_id: TAYLOR, display_name: 'Taylor Reed' }], next_cursor: null });
    if (opts.status) return Response.json(error(), { status: opts.status });
    if (pathname === LIST) return Response.json(opts.list ?? { items: [connector()], next_cursor: null });
    return Response.json(opts.one ?? connector());
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.method === 'GET' && call.path.startsWith('/v1/shadow')).map(call => call.path);
const writes = (calls: Call[]) => calls.filter(call => call.method !== 'GET');
const list = async (query: Record<string, string | string[]> = {}) => render(await ConnectorsPage({ searchParams: Promise.resolve(query) }));
const create = async () => render(await NewConnectorPage());
const detail = async (id = ID) => render(await ConnectorPage({ params: Promise.resolve({ id }) }));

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
  const tree = () => {
    hooks.slots = slots;
    // A state set while rendering renders again, as React does.
    for (let turn = 0; ; turn += 1) {
      hooks.index = 0;
      const seen = JSON.stringify(slots);
      try {
        const node = component(props);
        if (turn > 0 && JSON.stringify(slots) === seen) return node;
      } finally { if (turn > 4) hooks.slots = null; }
      if (turn > 4) throw new Error('renders without end');
    }
  };
  const drawn = () => { try { return tree(); } finally { hooks.slots = null; } };
  const settle = async () => { for (let turn = 0; turn < 20; turn += 1) await new Promise(resolve => setImmediate(resolve)); };
  const prevent = vi.fn();
  return {
    tree: drawn, slots, prevent, html: () => render(drawn()), refreshed: (next: Partial<ComponentProps<C>>) => { props = { ...props, ...next }; },
    /** Submits the form with these fields and returns them, as the handler left them. */
    submit: async (values: Record<string, string>, checked: string[] = []) => {
      const fields: Record<string, { value: string; checked: boolean }> = Object.fromEntries(Object.entries(values).map(([name, value]) => [name, { value, checked: false }]));
      for (const name of checked) fields[name] = { value: 'on', checked: true };
      find(drawn(), Form)!.props.onSubmit({ preventDefault: prevent, currentTarget: { elements: { namedItem: (name: string) => fields[name] ?? null } } });
      await settle();
      return fields;
    },
    kind: (value: string) => find(drawn(), 'select', { name: 'kind' })!.props.onChange({ target: { value } }),
    type: (name: string, value: string) => find(drawn(), TextEntry, { name })!.props.onValue(value),
    press: async (label: string) => { find(drawn(), Button, { children: label })!.props.onClick(); await settle(); },
    confirm: async () => { find(drawn(), ConfirmDialog)!.props.onConfirm(); await settle(); },
  };
}
const ALL: [ConnectorKind, ...ConnectorKind[]] = ['http_inventory', 'aws_agent_registry', 'google_agent_registry'];
const newForm = (kinds = ALL) => mounted(NewConnector, { tenantId: 't-1', kinds });
const FACTS = { id: ID, kind: 'http_inventory', name: 'Team inventory', enabled: true, deleted: false, updatedAt: at };
const syncOf = (o: Partial<typeof FACTS> = {}) => mounted(SyncConnector, { connector: { ...FACTS, ...o } });
const settingsOf = (o: Partial<typeof FACTS> = {}) => mounted(ConnectorSettings, { connector: { ...FACTS, ...o } });
const deleteOf = () => mounted(DeleteConnector, { connector: FACTS });
const GOOD = { name: ' Team inventory ', endpoint: ` ${FEED} `, auth_ref: 'inventory-key' };

test('the list shows each connector and offers New to an administrator', async () => {
  const calls = api({ list: { items: [connector(), aws(), google(), connector({ id: uuid(13), kind: 'later' as ConnectorKind })], next_cursor: uuid(13) } });
  const html = await list();
  expect(reads(calls)).toEqual([`${LIST}?limit=20`]);
  expect(html).toContain(`<a href="/setup/connectors/${ID}">Team inventory</a>`);
  expect(html).toContain(`<td class="ag-cell-wrap">HTTP inventory</td><td class="ag-cell-wrap">${FEED}</td>`);
  expect(html).toContain('<td class="ag-cell-wrap">AWS agent registry</td><td class="ag-cell-wrap">eu-west-1</td>');
  expect(html).toContain('<td class="ag-cell-wrap">my-project-1, global</td>');
  expect(html).toContain('<td class="ag-cell-wrap">later</td>');
  expect(html).toContain('<span class="ag-badge-label">On</span>');
  expect(html).toContain('<span class="ag-badge-label">Off</span>');
  expect(html).toContain(`href="/setup/connectors?cursor=${uuid(13)}"`);
  expect(html).toContain('href="/setup/connectors/new">New connector</a>');
  expect(html).toContain('Deleted connectors are not listed.');
  expect(html).not.toContain('inventory-key');
  expect(html).not.toContain('style=');
  api({ list: { items: [], next_cursor: null } });
  expect(await list()).toContain('No connectors yet');
  const next = api({ list: { items: [], next_cursor: null } });
  expect(await list({ cursor: uuid(13) })).toContain('No more connectors');
  expect(reads(next)).toEqual([`${LIST}?limit=20&cursor=${uuid(13)}`]);
});

test('a wrong address is refused with no read', async () => {
  for (const query of [{ cursor: 'x' }, { cursor: '0189abcd-0000-4000-8000-000000000001' }, { cursor: [uuid(1), uuid(2)] }]) {
    const calls = api();
    expect(await list(query)).toContain('This list address is not valid');
    expect(reads(calls)).toEqual([]);
  }
  for (const id of ['x', '..', '0189abcd-0000-4000-8000-000000000001']) {
    const calls = api();
    expect(await detail(id)).toContain('Not found');
    expect(reads(calls)).toEqual([]);
  }
});

test('a pack that is off or a missing permission reads nothing', async () => {
  for (const page of [list, create, detail] as (() => Promise<string>)[]) {
    const off = api({ packs: ['agp.core'] });
    expect(await page()).toContain('Not found');
    const denied = api({ capabilities: ['audit.read', 'directory.read'] });
    expect(await page()).toContain('<code class="ag-code">agent.manage</code>');
    expect([...reads(off), ...reads(denied)]).toEqual([]);
  }
});

test('a body that does not read whole gives the retry state', async () => {
  for (const body of [{}, { items: [connector(), { id: 'x' }], next_cursor: null }, { items: [connector()], next_cursor: 'x' }, { items: [connector()] }]) {
    api({ list: body });
    expect(await list()).toContain('Something went wrong');
  }
  for (const one of [{}, { ...connector(), config: null }, { ...connector(), enabled: 'yes' }, { ...connector(), updated_at: 'x' }]) {
    api({ one });
    const html = await detail();
    expect(html).toContain('Something went wrong');
    expect(html).toContain(`href="/setup/connectors/${ID}">Try again</a>`);
  }
  for (const page of [list, detail] as (() => Promise<string>)[]) {
    api({ status: 503 });
    expect(await page()).toContain('Try again</a>');
  }
  api({ status: 404 });
  expect(await detail()).toContain('Not found');
});

test('kinds follow the pack and licence', async () => {
  const option = (kind: string) => `<option value="${kind}"`;
  api();
  const all = await create();
  for (const kind of ALL) expect(all).toContain(option(kind));
  expect(all).not.toContain('is not offered');
  expect(all).not.toContain('are not offered');
  expect(all).toContain('<p>After you add it, only the name and whether it is on can change.</p>');
  expect(all).not.toContain('delete this one');
  api({ features: [] });
  const feedOnly = await create();
  expect(feedOnly).toContain(option('http_inventory'));
  expect(feedOnly).not.toContain(option('aws_agent_registry'));
  expect(feedOnly).toContain(c.NO_VENDOR_TEXT);
  api({ packs: ['agp.shadow'] });
  const vendors = await create();
  expect(vendors).not.toContain(option('http_inventory'));
  expect(vendors).toContain(option('google_agent_registry'));
  expect(vendors).toContain(c.NO_INVENTORY_TEXT);
  expect(vendors).toContain('name="region"');
  api({ packs: ['agp.shadow'], features: [] });
  const none = await create();
  expect(none).toContain(c.NO_KIND_TITLE);
  expect(none).toContain(c.NO_VENDOR_TEXT);
  expect(none).toContain(c.NO_INVENTORY_TEXT);
  expect(none).not.toContain('<form');
});

test('the AWS address follows the region', async () => {
  const form = newForm();
  form.kind('aws_agent_registry');
  expect(form.html()).toContain('Address: follows from the region.');
  expect(form.html()).not.toContain('name="endpoint"');
  form.type('region', 'eu-west-1');
  expect(form.html()).toContain('<code class="ag-code">https://agent-registry-control.eu-west-1.api.aws</code>');
  form.type('region', 'us-gov-east-1');
  expect(form.html()).toContain('https://agent-registry-control.us-gov-east-1.api.aws');
  form.type('region', 'eu-west-1.evil.example');
  expect(form.html()).not.toContain('evil.example.api.aws');
  const calls = api({ write: [[201, aws()]] });
  await form.submit({ name: 'AWS', region: 'eu-west-1.evil.example', auth_ref: 'aws-key' });
  expect(calls).toEqual([]);
  expect(form.html()).toContain(c.REGION_PROBLEM);
  await form.submit({ name: 'AWS', region: ' eu-west-1 ', auth_ref: 'aws-key' });
  expect(JSON.parse(writes(calls)[0]!.body!)).toEqual({ kind: 'aws_agent_registry', name: 'AWS', enabled: false, auth_ref: 'aws-key',
    config: { endpoint: 'https://agent-registry-control.eu-west-1.api.aws', region: 'eu-west-1' } });
});

test('the Google address is fixed and its project and location are checked', async () => {
  const form = newForm();
  form.kind('google_agent_registry');
  expect(form.html()).toContain('<code class="ag-code">https://agentregistry.googleapis.com</code>');
  const calls = api({ write: [[201, google()]] });
  await form.submit({ name: 'Google', project: 'My_Project', location: 'Europe', auth_ref: 'google-key' });
  expect(calls).toEqual([]);
  expect(form.html()).toContain(c.PROJECT_PROBLEM);
  expect(form.html()).toContain(c.LOCATION_PROBLEM);
  expect(form.html()).toContain('2 fields need attention.');
  await form.submit({ name: 'Google', project: 'my-project-1', location: 'global', auth_ref: 'google-key' }, ['enabled']);
  expect(JSON.parse(writes(calls)[0]!.body!)).toEqual({ kind: 'google_agent_registry', name: 'Google', enabled: true, auth_ref: 'google-key',
    config: { endpoint: 'https://agentregistry.googleapis.com', project: 'my-project-1', location: 'global' } });
});

test('a pasted credential is refused with no request', async () => {
  const calls = api({ write: [[201, connector()]] });
  const form = newForm();
  const kept = (await form.submit({ ...GOOD, auth_ref: PASTED })).auth_ref!;
  expect(kept.value).toBe('');
  expect(form.html()).toContain('That looks like a secret value, so it was cleared and not sent.');
  for (const endpoint of [`https://user@inventory.example.com/`, `${FEED}?key=1`, `https://inventory.example.com/${'0ab1'.repeat(5)}`, `https://inventory.example.com/${PASTED}`]) {
    const fields = await form.submit({ ...GOOD, endpoint });
    expect(fields.endpoint!.value, endpoint).toBe('');
    expect(form.html()).toContain(c.ADDRESS_PROBLEM_TEXT.credential);
  }
  expect(calls).toEqual([]);
  expect(JSON.stringify(form.slots)).not.toContain('0ab1');
  expect(form.html()).not.toContain('0ab1');
});

test('the address and name checks follow the API', () => {
  for (const good of [FEED, 'https://inventory.example.com:8443/v1/agents', 'https://a1b2c3d4e5f6a7b8c9d0.example.com/x']) expect(c.addressProblem(good), good).toBeNull();
  for (const [value, problem] of [['', 'empty'], ['http://inventory.example.com', 'https'], ['https://a.example/x y', 'characters'], ['https://a.example/#x', 'characters'],
    ['https://a.example/%2e', 'characters'], ['https://a.example/é', 'characters'], ['https://é.example/', 'characters'], ['https://a.example/\u007f', 'characters'],
    [`https://a.example/${'x/'.repeat(1015)}`, null], [`https://a.example/${'x/'.repeat(1015)}x`, 'too_long'],
    ['https://a.example/token', 'credential']] as const) expect(c.addressProblem(value), value.slice(0, 40)).toBe(problem);
  expect(c.ADDRESS_PROBLEM_TEXT.characters).toBe('The address cannot have a space, a #, a %, a backslash or a letter with an accent.');
  expect(c.nameProblem('é'.repeat(128))).toBeNull();
  for (const wrong of ['', 'x'.repeat(129), 'two\nlines']) expect(c.nameProblem(wrong)).toBe(c.NAME_PROBLEM);
});

test('a create retry reuses its key and the created notice replaces the form', async () => {
  const calls = api({ write: ['lost', 'lost', [201, connector({ enabled: false })]] });
  const form = newForm();
  await form.submit(GOOD);
  expect(form.html()).toContain(c.RETRY_TEXT);
  expect(form.html()).toContain('>Add connector</button>');
  await form.submit(GOOD);
  const sent = writes(calls);
  expect(sent).toHaveLength(3);
  expect(sent[0]!.key).toBeTruthy();
  expect(new Set(sent.map(call => call.key)).size).toBe(1);
  expect(sent.map(call => [call.method, call.path])).toEqual(Array(3).fill(['POST', LIST]));
  expect(JSON.parse(sent[2]!.body!)).toEqual({ kind: 'http_inventory', name: 'Team inventory', enabled: false, config: { endpoint: FEED }, auth_ref: 'inventory-key' });
  const done = form.html();
  expect(done).toContain(c.CREATED_TEXT);
  expect(done).toContain(c.OPERATOR_TEXT);
  expect(done).toContain('It is off: turn it on before you sync it.');
  expect(done).toContain(`<a href="/setup/connectors/${ID}">Open the connector</a>`);
  expect(done).not.toContain('<form');
});

test('an unanswered create says to check the list before a change and stays when the kind changes', async () => {
  const CHECK = '<p>If you change anything first, check the list: the first one may exist.</p>';
  api({ write: ['lost', 'lost', [429, error()]] });
  const form = newForm();
  expect(form.html()).not.toContain('aria-describedby="field-kind-error"');
  await form.submit(GOOD);
  expect(form.html()).toContain(c.RETRY_TEXT);
  expect(form.html()).toContain(CHECK);
  form.kind('google_agent_registry');
  expect(form.html()).toContain(CHECK);
  // A mistake in what was changed does not take the warning away: nothing was sent.
  await form.submit({ name: '' });
  expect(form.html()).toContain(c.NAME_PROBLEM);
  expect(form.html()).toContain(CHECK);
  form.kind('http_inventory');
  await form.submit(GOOD);
  expect(form.html()).toContain(c.LIMIT_TEXT);
  expect(form.html()).not.toContain(CHECK);
  // An answered refusal is about the kind it was sent for, so it goes.
  form.kind('aws_agent_registry');
  expect(form.html()).not.toContain(c.LIMIT_TEXT);
});

test('the AWS credential names the fields the secret holds', () => {
  const form = newForm();
  form.kind('aws_agent_registry');
  expect(form.html()).toContain('The credential is JSON with only these fields: access_key_id and secret_access_key, and session_token for a temporary key. The AWS key must be allowed to list the agent registry.');
});

test('each refusal of a new connector has its own words and place', async () => {
  const calls = api({ write: [[400, refused('endpoint_not_allowed', ['field:config.endpoint'])], [400, error(['field:config.endpoint', 'field:auth_ref'])],
    [400, error(['field:kind'])], [400, error()], [429, error()], [403, error()]] });
  const form = newForm();
  await form.submit(GOOD);
  expect(form.html()).toContain('Your operator has not allowed this address. If it is a public one, ask them to add inventory.example.com:443. A private address can never be allowed.');
  await form.submit(GOOD);
  expect(form.html()).not.toContain('Your operator has not allowed');
  expect(form.html()).toContain('The API did not accept this address. Check the host and the port.');
  expect(form.html()).toContain('2 fields need attention.');
  await form.submit(GOOD);
  expect(form.html()).toContain(c.KIND_REFUSED_TEXT);
  expect(form.html()).toMatch(/<select[^>]* id="field-kind"[^>]* aria-invalid="true" aria-describedby="field-kind-error"/);
  expect(form.html()).toContain('<p class="ag-field-error" id="field-kind-error" role="alert">');
  await form.submit(GOOD);
  expect(form.html()).toContain(c.NOT_ACCEPTED_TEXT);
  await form.submit(GOOD);
  expect(form.html()).toContain(c.LIMIT_TEXT);
  await form.submit(GOOD);
  expect(form.html()).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(form.html()).not.toContain('internal detail text');
  // Each answered refusal is followed by a new request, not a replay.
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(6);
  expect(c.notAllowedText('https://a.example:8443/x')).toContain('ask them to add a.example:8443.');
  // The operator's list refuses an upper-case host, so the text never asks for one.
  expect(c.notAllowedText('https://Inventory.Example.com/')).toContain('ask them to add inventory.example.com:443.');
});

test('the detail shows the settings and what can change', async () => {
  const calls = api({ one: google({ id: ID }) });
  const html = await detail();
  expect(reads(calls)).toEqual([`${LIST}/${ID}`]);
  for (const text of ['<dt>Kind</dt><dd>Google agent registry</dd>', '<dt>Project</dt><dd>my-project-1</dd>', '<dt>Location</dt><dd>global</dd>',
    '<dt>Credential name</dt><dd>inventory-key</dd>', '<dt>Added by</dt><dd>Taylor Reed</dd>', c.FIXED_TEXT, '>Sync now</button>', '>Turn off</button>', '>Save name</button>',
    '>Delete connector</button>']) expect(html).toContain(text);
  expect(html).not.toContain('tenants/t-1');
  api({ one: connector({ enabled: false }) });
  const off = await detail();
  expect(off).toContain(c.SYNC_OFF_TEXT);
  expect(off).not.toContain('>Sync now</button>');
  expect(off).toContain('>Turn on</button>');
  api({ one: connector({ enabled: false, deleted_at: later }) });
  const deleted = await detail();
  expect(deleted).toContain(c.DELETED_CONNECTOR_TEXT);
  expect(deleted).toContain('<span class="ag-badge-label">Deleted</span>');
  expect(deleted).not.toMatch(/>(Sync now|Turn on|Save name|Delete connector)<\/button>/);
});

test('an operator can sync and cannot edit', async () => {
  api({ capabilities: OPERATOR });
  expect(await list()).not.toContain('New connector');
  const html = await detail();
  expect(html).toContain('>Sync now</button>');
  expect(html).not.toMatch(/>(Turn off|Save name|Delete connector)<\/button>/);
  const denied = await create();
  expect(denied).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(denied).not.toContain('<form');
});

test('update sends only what changed', async () => {
  const calls = api({ write: [[200, connector({ name: 'Renamed', updated_at: later })], [200, connector({ enabled: false })], [200, connector()], [200, connector({ enabled: false })], [200, connector({ enabled: false })]] });
  const settings = settingsOf();
  await settings.submit({ name: 'Team inventory' });
  expect(settings.html()).toContain(c.SAME_NAME_TEXT);
  await settings.submit({ name: '' });
  expect(settings.html()).toContain(c.NAME_PROBLEM);
  expect(calls).toEqual([]);
  await settings.submit({ name: ' Renamed ' });
  expect(settings.html()).toContain(c.RENAMED_TEXT);
  settings.refreshed({ connector: { ...FACTS, name: 'Renamed', updatedAt: later } });
  await settings.press('Turn off');
  expect(settings.html()).toContain(c.TURNED_OFF_TEXT);
  settings.refreshed({ connector: { ...FACTS, name: 'Renamed', enabled: false, updatedAt: later } });
  expect(settings.html()).toContain(c.TURNED_OFF_TEXT);
  await settings.press('Turn on');
  expect(settings.html()).toContain(c.TURNED_ON_TEXT);
  settings.refreshed({ connector: { ...FACTS, name: 'Renamed', updatedAt: later } });
  await settings.press('Turn off');
  // Someone else turned it on again, so the same change is made twice in a row.
  await settings.press('Turn off');
  const sent = writes(calls);
  expect(sent.map(call => call.body)).toEqual(['{"name":"Renamed"}', '{"enabled":false}', '{"enabled":true}', '{"enabled":false}', '{"enabled":false}']);
  expect(sent.every(call => call.method === 'PATCH' && call.path === `${LIST}/${ID}`)).toBe(true);
  // Each is a new request: under the key of the one before the API would answer it and change nothing.
  expect(new Set(sent.map(call => call.key)).size).toBe(5);
  expect(hooks.refresh).toHaveBeenCalledTimes(5);
});

test('a second press of Save name while the first runs sends nothing and the button stays', async () => {
  const calls = api({ write: [[200, connector({ name: 'Renamed', updated_at: later })]] });
  const settings = settingsOf();
  const first = settings.submit({ name: 'Renamed' });
  expect(settings.html()).toContain('<button type="submit" class="ag-button ag-button-primary" aria-disabled="true">Save name</button>');
  await Promise.all([first, settings.submit({ name: 'Renamed' })]);
  expect(writes(calls)).toHaveLength(1);
  expect(settings.html()).toContain(c.RENAMED_TEXT);
  expect(settings.html()).toContain('<button type="submit" class="ag-button ag-button-primary">Save name</button>');
});

test('an unanswered change keeps its key and a deleted connector says so', async () => {
  const calls = api({ write: ['lost', 'lost', [200, connector({ enabled: false })], [404, error()]] });
  const settings = settingsOf();
  await settings.press('Turn off');
  expect(settings.html()).toContain(c.RETRY_TEXT);
  expect(hooks.refresh).not.toHaveBeenCalled();
  await settings.press('Turn off');
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(1);
  await settings.press('Turn off');
  expect(settings.html()).toContain(c.GONE_TEXT);
  settings.refreshed({ connector: { ...FACTS, enabled: false, deleted: true } });
  expect(settings.html()).toContain(c.GONE_TEXT);
  expect(settings.html()).not.toContain('<form');
});

test('a rename whose answer was lost reads as saved once the refresh shows it', async () => {
  const calls = api({ write: ['lost', 'lost', [200, connector({ name: 'Third', updated_at: future })]] });
  const settings = settingsOf();
  settings.type('name', ' Renamed ');
  await settings.submit({ name: ' Renamed ' });
  expect(settings.html()).toContain(c.RETRY_TEXT);
  settings.refreshed({ connector: { ...FACTS, name: 'Renamed', updatedAt: later } });
  expect(settings.html()).toContain(c.RENAMED_TEXT);
  expect(settings.html()).not.toContain(c.RETRY_TEXT);
  expect(settings.html()).not.toContain(c.NAME_MOVED_TEXT);
  expect(find(settings.tree(), TextEntry)!.props.value).toBe('Renamed');
  await settings.submit({ name: 'Third' });
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(2);
});

test('someone else renaming after an unanswered rename still offers Reload', async () => {
  api({ write: ['lost', 'lost'] });
  const settings = settingsOf();
  settings.type('name', 'Mine');
  await settings.submit({ name: 'Mine' });
  settings.refreshed({ connector: { ...FACTS, name: 'Theirs', updatedAt: later } });
  expect(settings.html()).toContain(c.NAME_MOVED_TEXT);
  expect(settings.html()).toContain(c.RETRY_TEXT);
  expect(settings.html()).not.toContain(c.RENAMED_TEXT);
  expect(find(settings.tree(), TextEntry)!.props.value).toBe('Mine');
});

test('turning on or off with a lost answer reads as done once the refresh shows it', async () => {
  const calls = api();
  const settings = settingsOf();
  await settings.press('Turn off');
  settings.refreshed({ connector: { ...FACTS, updatedAt: later } });
  expect(settings.html()).toContain(c.RETRY_TEXT);
  settings.refreshed({ connector: { ...FACTS, enabled: false, updatedAt: later } });
  expect(settings.html()).toContain(c.TURNED_OFF_TEXT);
  expect(settings.html()).not.toContain(c.RETRY_TEXT);
  // Someone else turned it on again. The same change is then a new request: the key of the lost one would change nothing.
  settings.refreshed({ connector: { ...FACTS, updatedAt: future } });
  await settings.press('Turn off');
  const keys = writes(calls).map(call => call.key);
  expect(keys[2]).not.toBe(keys[0]);
  settings.refreshed({ connector: { ...FACTS, enabled: false, updatedAt: future } });
  await settings.press('Turn on');
  settings.refreshed({ connector: { ...FACTS, updatedAt: future } });
  expect(settings.html()).toContain(c.TURNED_ON_TEXT);
  await settings.press('Turn off');
  // A deleted connector is off too, and that is not this change; there is no button left to try again with.
  settings.refreshed({ connector: { ...FACTS, enabled: false, deleted: true } });
  expect(settings.html()).toBe('');
});

test('a delete whose answer was lost reads as deleted once the refresh shows it', async () => {
  api({ write: ['lost', 'lost'] });
  const control = deleteOf();
  await control.press('Delete connector');
  await control.confirm();
  expect(control.html()).toContain(c.RETRY_TEXT);
  control.refreshed({ connector: { ...FACTS, deleted: true } });
  expect(control.html()).toContain(c.DELETED_TEXT);
  expect(control.html()).not.toContain(c.RETRY_TEXT);
});

test('the name field keeps the saved name until the refresh arrives', async () => {
  api({ write: [[200, connector({ name: 'Renamed', updated_at: later })]] });
  const settings = settingsOf();
  settings.type('name', 'Renamed');
  await settings.submit({ name: 'Renamed' });
  // The page still holds the old name and the old time.
  expect(find(settings.tree(), TextEntry)!.props.value).toBe('Renamed');
  expect(settings.html()).toContain(c.RENAMED_TEXT);
});

test('a rename by someone else keeps the text and offers Reload', async () => {
  const settings = settingsOf();
  const field = () => find(settings.tree(), TextEntry)!.props.value;
  settings.refreshed({ connector: { ...FACTS, name: 'Theirs', updatedAt: later } });
  expect(field()).toBe('Theirs');
  expect(settings.html()).not.toContain(c.NAME_MOVED_TEXT);
  settings.type('name', 'Mine');
  expect(settings.html()).not.toContain(c.NAME_MOVED_TEXT);
  settings.refreshed({ connector: { ...FACTS, name: 'Theirs again', updatedAt: future } });
  expect(field()).toBe('Mine');
  expect(settings.html()).toContain(c.NAME_MOVED_TEXT);
  await settings.press('Reload');
  expect(field()).toBe('Theirs again');
  expect(settings.html()).not.toContain(c.NAME_MOVED_TEXT);
});

test('delete says it is final and its notice stays', async () => {
  const calls = api({ write: ['lost', 'lost', [204, null]] });
  const control = deleteOf();
  await control.press('Delete connector');
  expect(calls).toEqual([]);
  const dialog = find(control.tree(), ConfirmDialog)!.props;
  expect(dialog).toMatchObject({ open: true, destructive: true, title: c.DELETE_TITLE, target: { name: 'Team inventory', id: ID } });
  expect(c.DELETE_TITLE).toContain('cannot be restored');
  await control.confirm();
  expect(control.html()).toContain(c.RETRY_TEXT);
  await control.press('Delete connector');
  await control.confirm();
  expect(writes(calls).map(call => [call.method, call.path])).toEqual(Array(3).fill(['DELETE', `${LIST}/${ID}`]));
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(1);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  control.refreshed({ connector: { ...FACTS, deleted: true } });
  expect(control.html()).toContain(c.DELETED_TEXT);
  expect(control.html()).toContain('<a href="/setup/connectors">All connectors</a>');
  expect(control.html()).not.toContain('<button');
});

test('a sync result shows counts and quarantine text and survives the refresh', async () => {
  const calls = api({ write: [[200, { observed: 3, created: 1, existing: 2, quarantined: 4, quarantine_reasons: { missing_field: 3, later_reason: 1 } }], [200, { ...COUNTS, observed: 0, created: 0, existing: 0 }],
    [200, { ...COUNTS, observed: 1, existing: 0 }]] });
  const sync = syncOf();
  await sync.press('Sync now');
  expect(writes(calls)[0]).toMatchObject({ method: 'POST', path: SYNC, body: undefined });
  for (const connector of [FACTS, { ...FACTS, enabled: false }, { ...FACTS, enabled: false, deleted: true }]) {
    sync.refreshed({ connector });
    const html = sync.html();
    expect(html).toContain('Sync finished. 3 agents were found: 1 new, 2 already known.');
    expect(html).toContain('4 entries were set aside and not added:');
    expect(html).toContain(`<li>${QUARANTINE_REASON_TEXT.missing_field}: 3</li>`);
    expect(html).toContain('<li>later_reason: 1</li>');
    expect(html).toContain('<a href="/operate/agents?view=discovered">See the discovered agents</a>');
  }
  sync.refreshed({ connector: FACTS });
  await sync.press('Sync now');
  expect(sync.html()).toContain('Sync finished. No agents were found.');
  expect(sync.html()).not.toContain('set aside');
  await sync.press('Sync now');
  expect(sync.html()).toContain('1 agent was found: 1 new, 0 already known.');
  // Each new sync is a new request: under an old key the API would answer with the old counts.
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(3);
});

test('the page never gives the actions a key that a refresh changes', async () => {
  const keysOf = async (one: ConnectorConfigView) => {
    api({ one });
    const tree = await ConnectorPage({ params: Promise.resolve({ id: ID }) });
    return elements(tree).filter(item => [SyncConnector, ConnectorSettings, DeleteConnector].includes(item.type as typeof SyncConnector)).map(item => item.key);
  };
  expect(await keysOf(connector())).toEqual([null, null, null]);
  expect(await keysOf(connector({ enabled: false, deleted_at: later }))).toEqual([null, null, null]);
});

const refusal = async (kind: string, answer: Answer) => {
  const calls = api({ write: [answer, answer] });
  const sync = syncOf({ kind });
  await sync.press('Sync now');
  expect(writes(calls).length).toBeGreaterThan(0);
  expect(sync.html()).not.toContain('internal detail text');
  return sync.html();
};

test('a sync refused for its credential names the credential', async () => {
  expect(await refusal('aws_agent_registry', [412, refused('connector_authentication_required')])).toContain('The credential is missing or was not accepted');
});

test('a sync of a feed that does not read says nothing was added', async () => {
  expect(await refusal('http_inventory', [412, refused('connector_feed_invalid')])).toContain('a feed that could not be read, so nothing was added.');
});

test('a sync that tried to do more than read says it was stopped', async () => {
  expect(await refusal('http_inventory', [412, refused('connector_observe_only')])).toContain('The connector tried to do more than read, so the sync was stopped and nothing was added.');
});

test('a sync refused with no reason names the hosts to allow', async () => {
  const google = await refusal('google_agent_registry', [400, error()]);
  expect(google).toContain('agentregistry.googleapis.com:443 and oauth2.googleapis.com:443');
  const other = await refusal('http_inventory', [400, error()]);
  expect(other).toContain('Ask your operator to check that the address of this connector is still allowed.');
  expect(other).not.toContain('googleapis');
  expect(await refusal('http_inventory', [412, refused('something_new')])).toContain('the API does not say why');
});

test('a sync answered Not found says what may be off', async () => {
  expect(await refusal('http_inventory', [404, error()])).toContain('or the pack agp.shadow.saas_inventory may be off.');
  expect(await refusal('aws_agent_registry', [404, error()])).toContain('or your licence may no longer include cross-vendor agent inventory.');
});

test('a sync with no answer can be repeated under its key', async () => {
  const calls = api({ write: ['lost', 'lost', [200, COUNTS]] });
  const sync = syncOf();
  await sync.press('Sync now');
  expect(sync.html()).toContain(c.NO_ANSWER_TEXT);
  await sync.press('Sync now');
  expect(sync.html()).toContain('3 agents were found');
  expect(new Set(writes(calls).map(call => call.key)).size).toBe(1);
  expect(await refusal('http_inventory', [503, error()])).toContain(c.NO_ANSWER_TEXT);
  expect(await refusal('http_inventory', [200, { observed: 'x' }])).toContain(c.NO_ANSWER_TEXT);
});

test('every form stops the browser first and the client files import nothing server only', async () => {
  const form = newForm();
  await form.submit({ name: '' });
  expect(form.prevent).toHaveBeenCalledTimes(1);
  const settings = settingsOf();
  await settings.submit({ name: '' });
  expect(settings.prevent).toHaveBeenCalledTimes(1);
  expect(form.html()).toContain('method="post"');
  for (const name of ['connectors.ts', 'ConnectorFields.tsx', 'NewConnector.tsx', 'ConnectorActions.tsx']) {
    const source = readFileSync(new URL(`../../areas/setup/${name}`, import.meta.url), 'utf8');
    expect(source, name).not.toMatch(/api\/request|session\/session|next\/headers|localStorage|sessionStorage|style=/);
  }
});
