import { type ComponentProps, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import DataPlanesPage from '../../app/(console)/setup/data-planes/page';
import { DataPlaneTable } from '../../areas/setup/DataPlaneTable';
import * as d from '../../areas/setup/dataplanes';
import { CREDENTIAL_PROBLEM, RATE_TEXT, RETRY_TEXT } from '../../areas/setup/issuers';
import { RegisterDataPlane } from '../../areas/setup/RegisterDataPlane';
import { Button, ConfirmDialog, DataTable, Form } from '../../design';
import type { DataPlaneView } from '../../lib/api/calls';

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
const TENANT = uuid(1);
const LIST = '/v1/hybrid/dataplanes';
const CURRENT = '/v1/policy/versions/current';
const DIGEST = 'a1'.repeat(32);
// The shapes of real tokens, put together here so that no scanner takes the test for one.
const PASTED = `ghp_${'0ab1'.repeat(9)}`;
const WEB_TOKEN = [`eyJ${'ab'.repeat(12)}`, `eyJ${'cd'.repeat(12)}`, 'ef'.repeat(16)].join('.');
const LIVE_KEY = ['sk', 'live', 'abcd'].join('_');
const ADMIN = ['agent.manage', 'audit.read', 'entitlement.manage', 'directory.read', 'policy.draft'];
const OPERATOR = ['agent.manage', 'directory.read', 'tool.register', 'tool.classify'];
const PACKS = ['agp.core', 'agp.hybrid', 'agp.policy', 'agp.evidence'];
const FEATURE = { id: 'hybrid.data_planes', enabled: true };
const plane = (o: Partial<DataPlaneView> = {}): DataPlaneView => ({ dataplane_id: 'eu-west-1', display_name: 'Europe', state: 'active', stale: false, last_heartbeat_at: at,
  bundle_digest: DIGEST, kill_snapshot_digest: null, ...o }) as DataPlaneView;
const error = (details: string[] = []) => ({ code: 'X', message: 'internal detail text', request_id: '', details });

type Call = { method: string; path: string; key: string | null; body: string | undefined };
type Answer = [number, unknown] | 'lost';
function api(opts: { capabilities?: string[]; packs?: string[]; edition?: unknown; write?: Answer[]; body?: unknown; status?: number; policy?: unknown; policyStatus?: number } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  const answers = [...opts.write ?? []];
  const answer = (status: number | undefined, body: unknown) => (status ? Response.json(error(), { status }) : Response.json(body));
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, key: new Headers(init.headers).get('Idempotency-Key'), body: init.body as string | undefined });
    if (method !== 'GET') {
      const next = answers.shift() ?? 'lost';
      if (next === 'lost') throw new TypeError('network');
      return Response.json(next[1], { status: next[0] });
    }
    if (pathname === '/auth/session') return Response.json({ principal_id: uuid(2), tenant_id: TENANT, role: 'admin', display_name: 'Avery Lin',
      capabilities: opts.capabilities ?? ADMIN, idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? PACKS).map(pack_id => ({ pack_id, enabled: true })) });
    if (pathname === '/v1/edition') return opts.edition === null ? Response.json(error(), { status: 503 })
      : Response.json(opts.edition ?? { edition: 'enterprise', features: [FEATURE] });
    if (pathname === CURRENT) return answer(opts.policyStatus, opts.policy ?? { source: 'tenant', version: { version: 7 } });
    return answer(opts.status, opts.body ?? { items: [plane()], next_cursor: '' });
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.method === 'GET' && call.path.startsWith('/v1/') && call.path !== '/v1/edition').map(call => call.path);
const writes = (calls: Call[]) => calls.filter(call => call.method !== 'GET');
const show = async (query: Record<string, string | string[]> = {}) => render(await DataPlanesPage({ searchParams: Promise.resolve(query) }));

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  const cells = node.type === DataTable ? node.props.rows.flatMap((row: unknown) => node.props.columns.flatMap((column: Props) => elements(column.cell(row)))) : [];
  return [node, ...cells, ...elements(node.props.children as ReactNode)];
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
  const view = {
    tree, prevent, html: () => render(tree()), refreshed: (next: Partial<ComponentProps<C>>) => { props = { ...props, ...next }; },
    problems: () => find(tree(), Form)!.props.fields as Record<string, string>,
    submit: async () => {
      find(tree(), Form)!.props.onSubmit({ preventDefault: prevent, currentTarget: { elements: { namedItem: (name: string) => fields[name] ?? null } } });
      await settle();
    },
    press: async (label: string) => { find(tree(), Button, { children: label })!.props.onClick(); await settle(); },
    asked: () => { const dialog = find(tree(), ConfirmDialog); return dialog?.props.open ? dialog.props : undefined; },
    confirm: async () => { find(tree(), ConfirmDialog)!.props.onConfirm(); await settle(); },
    /** Two clicks before the answer: React renders between two clicks, so the second meets the state the first one left. */
    confirmTwice: async (between: () => void) => {
      find(tree(), ConfirmDialog)!.props.onConfirm();
      between();
      find(tree(), ConfirmDialog)!.props.onConfirm();
      await settle();
    },
  };
  return view;
}
/** What the form holds when it is sent: its fields are not controlled, so the component reads them from the form. */
let fields: Record<string, { value: string }> = {};
const typed = (dataplane_id: string, display_name: string) => {
  fields = { dataplane_id: { value: dataplane_id }, display_name: { value: display_name } };
  vi.stubGlobal('FormData', class { get(name: string) { return fields[name]?.value ?? null; } });
};
const register = () => mounted(RegisterDataPlane, { tenantId: TENANT, rows: [] });
const table = (rows: readonly DataPlaneView[] | null = [plane()]) => mounted(DataPlaneTable, { rows, page: { filters: {}, invalid: false }, nextCursor: null, children: 'unread' });
const round = (form: ReturnType<typeof register>) => find(form.tree(), Form)!.key;

test('data planes show active and retired and stale and never seen', async () => {
  const calls = api({ body: { next_cursor: '', items: [plane(), plane({ dataplane_id: 'quiet', stale: true }), plane({ dataplane_id: 'fresh', stale: true, last_heartbeat_at: null, bundle_digest: null }),
    plane({ dataplane_id: 'old', state: 'retired', stale: true }), plane({ dataplane_id: 'unused', state: 'retired', stale: true, last_heartbeat_at: null, bundle_digest: null })] } });
  const html = await show();
  expect(reads(calls)).toEqual([LIST, CURRENT]);
  const row = (id: string) => html.split('<tr').find(part => part.includes(`>${id}<`))!;
  for (const [id, state, quiet, never, retire] of [['eu-west-1', 'Active', false, 0, true], ['quiet', 'Active', true, 0, true], ['fresh', 'Active', false, 3, true],
    ['old', 'Retired', false, 0, false], ['unused', 'Retired', false, 0, false]] as const) {
    expect(row(id), id).toContain(state);
    expect(row(id).includes('No recent heartbeat'), id).toBe(quiet);
    if (retire) expect(row(id).split('None yet').length - 1, id).toBe(never || 1);
    else expect(row(id), id).not.toContain('None yet');
    expect(row(id).includes('>Retire</button>'), id).toBe(retire);
  }
  expect(html).toContain('<dt>Policy in force</dt><dd>Version 7</dd>');
  expect(html).toContain('<a href="/audit/keys">Verdict keys</a>');
  expect(html).not.toContain('style=');
  for (const [opts, text] of [[{ policy: { source: 'platform_default', version: null } }, 'None: the platform&#x27;s own policy applies'], [{ policyStatus: 503 }, 'Could not be read'],
    [{ packs: ['agp.core', 'agp.hybrid'] }, 'Policies are turned off here']] as const) {
    api({ ...opts, packs: 'packs' in opts ? [...opts.packs] : undefined });
    expect(await show()).toContain(`<dt>Policy in force</dt><dd>${text}</dd>`);
  }
});

test('an empty next_cursor ends the list', async () => {
  api();
  expect(await show()).not.toContain('cursor=');
  const calls = api({ body: { items: [plane()], next_cursor: 'eu-west-1' } });
  expect(await show({ cursor: 'a.b_c-1' })).toContain('cursor=eu-west-1');
  expect(reads(calls)[0]).toBe(`${LIST}?cursor=a.b_c-1`);
  api({ body: { items: [], next_cursor: '' } });
  expect(await show()).toContain('No data planes yet');
  expect(await show({ cursor: 'eu-west-1' })).toContain('No more data planes');
  const bad = api();
  for (const cursor of ['..', 'a b', 'a'.repeat(129)]) expect(await show({ cursor }), cursor).toContain('This list address is not valid');
  expect(reads(bad)).toEqual([]);
});

test('register shows the certificate step after the refresh', async () => {
  const calls = api({ write: [[201, plane({ last_heartbeat_at: null })]] });
  const form = register();
  typed(' eu-west-1 ', ' Europe ');
  await form.submit();
  expect(form.prevent).toHaveBeenCalledTimes(1);
  expect(writes(calls)).toEqual([]);
  expect(form.asked()).toMatchObject({ title: 'Register this data plane? Its ID and name cannot be changed, and its ID can never be used again.', target: { name: 'Europe', id: 'eu-west-1' } });
  const first = round(form);
  await form.confirm();
  expect(writes(calls)).toHaveLength(1);
  expect(writes(calls)[0]).toMatchObject({ method: 'POST', path: LIST, body: '{"dataplane_id":"eu-west-1","display_name":"Europe"}' });
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  // Another key is another, empty form.
  expect(round(form)).not.toBe(first);
  for (const rows of [[plane()], null]) {
    form.refreshed({ rows });
    const html = form.html();
    expect(html).toContain('Data plane registered. It needs a certificate before it can connect.');
    expect(html).toContain('The certificate must name exactly this organisation and this data plane:');
    expect(html).toContain(TENANT);
    expect(html).toContain('>eu-west-1<');
  }
});

test('retire names the plane and cannot be undone', async () => {
  const calls = api({ write: [[200, plane({ state: 'retired' })]] });
  const view = table([plane(), plane({ dataplane_id: 'old', state: 'retired' })]);
  await view.press('Retire');
  expect(writes(calls)).toEqual([]);
  expect(view.asked()).toMatchObject({ title: 'Retire this data plane? Its heartbeats and its requests for work are refused from then on. A retired ID cannot come back.',
    destructive: true, target: { name: 'Europe', id: 'eu-west-1' } });
  await view.confirm();
  expect(writes(calls)).toHaveLength(1);
  expect(writes(calls)[0]).toMatchObject({ method: 'POST', path: `${LIST}/eu-west-1/retire`, body: undefined });
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  for (const rows of [[plane({ state: 'retired' })], null]) {
    view.refreshed({ rows });
    expect(view.html()).toContain('Data plane retired. Its heartbeats and its requests for work are refused.');
    expect(view.html()).toContain('Its certificate still works for reading policy bundles and kill snapshots.');
    expect(view.html()).not.toContain('>Retire</button>');
  }
  expect(view.html()).toContain('unread');
});

test('a refused ID or name is not sent and a refusal says why', async () => {
  const calls = api();
  for (const [id, name, field] of [['', 'x', 'dataplane_id'], ['.', 'x', 'dataplane_id'], ['..', 'x', 'dataplane_id'], ['a b', 'x', 'dataplane_id'], ['a'.repeat(129), 'x', 'dataplane_id'],
    ['a', '', 'display_name'], ['a', 'x\ty', 'display_name'], ['a', 'x\u0085y', 'display_name'], ['a', '😀'.repeat(129), 'display_name']]) {
    const form = register();
    typed(id, name);
    await form.submit();
    expect(Object.keys(form.problems()), `${id}|${name}`).toEqual([field]);
    expect(form.asked()).toBeUndefined();
    // Only a token or a key is cleared: these can be put right.
    expect([fields.dataplane_id.value, fields.display_name.value]).toEqual([id, name]);
  }
  const longest = register();
  typed('A._-'.repeat(32), '😀'.repeat(128));
  await longest.submit();
  expect(longest.asked()).toBeDefined();
  expect(writes(calls)).toEqual([]);
  for (const [answer, text] of [[[409, error()], 'This ID is already registered. It may belong to a retired data plane, whose ID can never be used again. Choose another.'],
    [[429, error()], RATE_TEXT], [[400, error()], 'The API did not accept these values.'], [[201, {}], RETRY_TEXT],
    [[403, { ...error(['feature:hybrid.data_planes']), reason_code: 'enterprise_licence_required' }], 'Not included in your licence']] as [Answer, string][]) {
    api({ write: [answer] });
    const form = register();
    typed('eu-west-1', 'Europe');
    const before = round(form);
    await form.submit();
    await form.confirm();
    expect(form.html()).toContain(text);
    expect(form.html()).not.toMatch(/internal detail text|Data plane registered/);
    expect(round(form)).toBe(before);
  }
  api({ write: [[404, error()]] });
  const view = table();
  await view.press('Retire');
  await view.confirm();
  expect(view.html()).toContain('The data plane was not found, so nothing was done.');
});

test('a pasted token is cleared from the ID and the name and never sent', async () => {
  const calls = api();
  for (const field of ['dataplane_id', 'display_name']) {
    const other = field === 'dataplane_id' ? 'display_name' : 'dataplane_id';
    for (const value of [PASTED, WEB_TOKEN, ` ${PASTED} `, `${WEB_TOKEN}${'ef'.repeat(64)}`, LIVE_KEY, `eu-${LIVE_KEY}`, `eu/${LIVE_KEY}`, `eu-${WEB_TOKEN}`]) {
      const form = register();
      typed(field === 'dataplane_id' ? value : 'eu-west-1', field === 'display_name' ? value : 'Europe');
      const kept = fields[other].value;
      await form.submit();
      expect(form.problems(), `${field}: ${value}`).toEqual({ [field]: CREDENTIAL_PROBLEM });
      expect(form.asked(), `${field}: ${value}`).toBeUndefined();
      expect(fields[field].value, `${field}: ${value}`).toBe('');
      expect(fields[other].value).toBe(kept);
      expect(form.html(), `${field}: ${value}`).toContain('That looks like a token or a key, so it was cleared and not sent.');
      expect(form.html(), `${field}: ${value}`).not.toContain(value.trim());
      expect(find(form.tree(), ConfirmDialog)).toBeUndefined();
    }
  }
  // Letters inside a word are no key.
  for (const word of ['helpdesk-live', 'slovakiaoperations']) {
    const form = register();
    typed(word, word);
    await form.submit();
    expect(form.asked(), word).toMatchObject({ target: { name: word, id: word } });
  }
  expect(writes(calls)).toEqual([]);
});

test('a name with hidden or direction characters is refused and the message says so', async () => {
  const calls = api();
  for (const name of ['\u200b\u200b', 'Eu\u200brope', 'Eu\u202erope', 'Eu\u2066rope', 'Eu\u2028rope', 'Eu\u2029rope', '\u{1f469}\u200d\u{1f4bb}']) {
    const form = register();
    typed('eu-west-1', name);
    await form.submit();
    expect(form.problems(), JSON.stringify(name)).toEqual({
      display_name: 'This name has a hidden character, such as a zero-width space, a joined emoji or a mark that changes the direction of the text. Type it again without one.' });
    expect(form.asked()).toBeUndefined();
  }
  for (const name of ['Zürich \u{1f600}', 'أوروبا']) {
    const form = register();
    typed('eu-west-1', name);
    await form.submit();
    expect(form.asked(), name).toMatchObject({ target: { name } });
  }
  expect(writes(calls)).toEqual([]);
});

for (const act of ['register', 'retire'] as const) {
  test(`two clicks before the answer send one request to ${act} a data plane`, async () => {
    const answer: Answer = act === 'register' ? [201, plane({ last_heartbeat_at: null })] : [200, plane({ state: 'retired' })];
    const calls = api({ write: [answer, answer] });
    typed('eu-west-1', 'Europe');
    const view = act === 'register' ? register() : table();
    await (act === 'register' ? view.submit() : view.press('Retire'));
    await view.confirmTwice(() => {
      expect(view.asked()!.busy).toBe(true);
      if (act === 'retire') expect(find(view.tree(), Button, { children: 'Retire' })!.props.disabled).toBe(true);
      else expect(find(view.tree(), Form)!.props.busy).toBe(true);
    });
    expect(writes(calls)).toHaveLength(1);
    expect(view.html()).toContain(act === 'register' ? d.REGISTERED_TEXT : d.RETIRED_TEXT);
  });
}

test('a second try after no answer sends the same key', async () => {
  for (const act of ['register', 'retire']) {
    const done = act === 'register' ? 201 : 200;
    const calls = api({ write: ['lost', 'lost', [429, error()], [done, plane({ state: act === 'register' ? 'active' : 'retired' })], [409, error()]] });
    typed('eu-west-1', 'Europe');
    const view = act === 'register' ? register() : table();
    const send = async () => {
      await (act === 'register' ? view.submit() : view.press('Retire'));
      await view.confirm();
    };
    await send();
    expect(view.html(), act).toContain(RETRY_TEXT);
    await send();
    await send();
    await send();
    const keys = writes(calls).map(call => call.key);
    expect(keys, act).toHaveLength(5);
    expect(new Set(keys.slice(0, 4)).size, act).toBe(1);
    expect(keys[4], act).not.toBe(keys[0]);
  }
});

test('a lost answer gives way once a refresh shows that the write went through', async () => {
  const written = plane({ last_heartbeat_at: null });
  api();
  typed('eu-west-1', 'Europe');
  const form = register();
  await form.submit();
  await form.confirm();
  // The same ID under another name or already retired is somebody else's.
  for (const rows of [null, [], [plane({ display_name: 'Other' })], [plane({ state: 'retired' })], [plane({ dataplane_id: 'other' })]]) {
    form.refreshed({ rows });
    expect(form.html()).toContain(RETRY_TEXT);
  }
  const before = round(form);
  form.refreshed({ rows: [written] });
  expect(form.html()).toContain(d.REGISTERED_TEXT);
  expect(form.html()).not.toContain(RETRY_TEXT);
  expect(round(form)).not.toBe(before);
  const view = table();
  await view.press('Retire');
  await view.confirm();
  for (const rows of [null, [plane()], [plane(), plane({ dataplane_id: 'old', state: 'retired' })]]) {
    view.refreshed({ rows });
    expect(view.html()).toContain(RETRY_TEXT);
  }
  view.refreshed({ rows: [plane({ state: 'retired' })] });
  expect(view.html()).toContain(d.RETIRED_TEXT);
  expect(view.html()).not.toContain(RETRY_TEXT);
});

test('without the licence no data plane read is made', async () => {
  const calls = api({ edition: { edition: 'oss', features: [{ ...FEATURE, enabled: false }] } });
  const html = await show();
  expect(html).toContain('Not included in your licence');
  expect(html).toContain('href="/setup/edition"');
  expect(html).not.toMatch(/<form|>Retire</);
  expect(reads(calls)).toEqual([]);
  // The edition did not read: that says nothing about the licence.
  const unread = api({ edition: null });
  const page = await show();
  expect(page).toContain('Something went wrong');
  expect(page).not.toContain('Not included in your licence');
  expect(reads(unread)).not.toContain(LIST);
});

test('an operator is refused on data planes with no read', async () => {
  const operator = api({ capabilities: OPERATOR });
  expect(await show()).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(reads(operator)).toEqual([]);
  const off = api({ packs: ['agp.core'] });
  expect(await show()).toContain('Not found');
  expect(reads(off)).toEqual([]);
});

test('a list that does not read keeps both parts of the page in place', async () => {
  const at = async () => {
    const page = await DataPlanesPage({ searchParams: Promise.resolve({}) });
    return (page!.props.children as ReactNode[]).map(child => (isValidElement<Props>(child) ? `${(child.type as { name?: string }).name ?? child.type}/${child.key}` : String(child)));
  };
  api();
  const good = await at();
  expect(good).toContain('DataPlaneTable/null');
  for (const opts of [{ status: 503 }, { edition: null }, { body: { items: [plane(), { ...plane(), stale: 'no' }], next_cursor: '' } }, { body: { items: [] } }, { body: { items: 'x', next_cursor: '' } },
    { body: { items: [plane({ last_heartbeat_at: 'x' })], next_cursor: '' } }]) {
    api(opts);
    expect(await at(), JSON.stringify(opts)).toEqual(good);
    const html = await show();
    expect(html, JSON.stringify(opts)).toContain('Something went wrong');
    expect(html).toContain('Register data plane');
    expect(html).not.toMatch(/internal detail text|<table/);
  }
});

// Written out in full: the other tests compare with the constants or a part, so a wrong sentence would pass them.
test('the words say what registering and retiring do', () => {
  const words: [string, string][] = [
    [d.DATA_PLANES_TEXT, 'A data plane is an installation your organisation runs in its own cluster. It reports here with a certificate, never with a password or a token.'],
    [d.REPORTED_TEXT, 'The policy bundle and the kill snapshot are the digests a data plane sent with its last heartbeat. The console cannot tell which policy version a bundle holds.'],
    [d.REGISTER_TEXT, 'Registering only records an ID and a name. Nothing is installed, and no secret is made.'],
    [d.ID_HINT, 'Up to 128 letters, digits, full stops, underscores and hyphens, such as eu-west-1. It must be the ID the data plane is installed with.'],
    [d.CERTIFICATE_TEXT, 'Ask your operator to issue its client certificate and to install the data plane with it. The certificate must name exactly this organisation and this data plane:'],
    [d.GUIDE_TEXT, 'The operator guide has the steps in "Hybrid Split: Attach, Rotate, Disconnect", under "Attach cluster". Until the first heartbeat arrives, the table says None yet.'],
    [d.CERTIFICATE_LEFT_TEXT, 'Its certificate still works for reading policy bundles and kill snapshots. Ask your operator to revoke the certificate and uninstall the data plane.'],
  ];
  for (const [shown, meant] of words) expect(shown).toBe(meant);
});
