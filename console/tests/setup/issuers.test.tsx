import { readFileSync } from 'node:fs';
import { type ComponentProps, isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import TrustedIssuerPage from '../../app/(console)/setup/trusted-issuers/[name]/page';
import NewTrustedIssuerPage from '../../app/(console)/setup/trusted-issuers/new/page';
import TrustedIssuersPage from '../../app/(console)/setup/trusted-issuers/page';
import { ChoiceEntry, TextEntry } from '../../areas/setup/IssuerFields';
import { IssuerForm } from '../../areas/setup/IssuerForm';
import * as i from '../../areas/setup/issuers';
import { RemoveIssuer } from '../../areas/setup/RemoveIssuer';
import { Button, ConfirmDialog, Form } from '../../design';
import type { TrustedIssuerView } from '../../lib/api/calls';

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
const DEPLOYER = uuid(21);
const TRIAGE = uuid(22);
const GONE = uuid(29);
const REQUEST = uuid(77);
const LIST = '/v1/trusted-issuers';
const GITHUB = 'https://token.actions.githubusercontent.com';
const MAIN = 'repo:acme/payments:ref:refs/heads/main';
const ADMIN = ['agent.manage', 'audit.read', 'entitlement.manage', 'directory.read'];
const OPERATOR = ['agent.manage', 'directory.read', 'tool.register', 'tool.classify'];
const PACKS = ['agp.core', 'agp.identity', 'exec.temporal'];
// The shape of a real token, put together here so that no scanner takes the test for one.
const PASTED = `ghp_${'0ab1'.repeat(9)}`;
const WEB_TOKEN = [`eyJ${'ab'.repeat(12)}`, `eyJ${'cd'.repeat(12)}`, 'ef'.repeat(16)].join('.');
const LIVE_KEY = ['sk', 'live', 'abcd'].join('-');
const AGENTS = [{ id: DEPLOYER, name: 'deployer' }, { id: TRIAGE, name: 'triage' }];
const issuer = (o: Partial<TrustedIssuerView> = {}): TrustedIssuerView => ({ id: uuid(5), name: 'github-ci', issuer: GITHUB, audience: `tool-gw:${TENANT}`,
  jwks_uri: `${GITHUB}/.well-known/jwks`, agent_claim: 'sub', max_lifetime_seconds: 900, subjects: { [MAIN]: DEPLOYER }, revision: 4, change_request_id: uuid(70),
  created_at: at, updated_at: at, ...o });
const waiting = (o: Record<string, unknown> = {}) => ({ id: REQUEST, kind: 'trusted_issuer', state: 'pending', expires_at: future, payload: { action: 'put', name: 'github-ci' }, ...o });
const error = (details: string[] = []) => ({ code: 'X', message: 'internal detail text', request_id: '', details });

type Call = { method: string; path: string; key: string | null; body: string | undefined };
type Answer = [number, unknown] | 'lost';
function api(opts: { capabilities?: string[]; packs?: string[]; write?: Answer[]; items?: unknown; one?: unknown; agents?: unknown; requests?: unknown; status?: number;
  agentStatus?: number; requestStatus?: number } = {}) {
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
    if (pathname === '/v1/agents') return answer(opts.agentStatus, { items: opts.agents ?? AGENTS });
    if (pathname === '/v1/change-requests') return answer(opts.requestStatus, { items: opts.requests ?? [] });
    if (pathname === LIST) return answer(opts.status, { items: opts.items ?? [issuer()] });
    return answer(opts.status, opts.one ?? issuer());
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.method === 'GET' && call.path.startsWith('/v1/')).map(call => call.path);
const writes = (calls: Call[]) => calls.filter(call => call.method !== 'GET');
const list = async (query: Record<string, string | string[]> = {}) => render(await TrustedIssuersPage({ searchParams: Promise.resolve(query) }));
const create = async () => render(await NewTrustedIssuerPage());
const detail = async (name = 'github-ci') => render(await TrustedIssuerPage({ params: Promise.resolve({ name }) }));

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
  const view = {
    tree, prevent, html: () => render(tree()), refreshed: (next: Partial<ComponentProps<C>>) => { props = { ...props, ...next }; },
    type: (name: string, value: string) => (find(tree(), TextEntry, { name }) ?? find(tree(), ChoiceEntry, { name }))!.props.onValue(value),
    fill: (values: Record<string, string>) => { for (const [name, value] of Object.entries(values)) view.type(name, value); },
    problems: () => find(tree(), Form)!.props.fields as Record<string, string>,
    submit: async () => { find(tree(), Form)!.props.onSubmit({ preventDefault: prevent }); await settle(); },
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
const NONE: i.Waiting = { ids: [], whole: true };
type FormProps = ComponentProps<typeof IssuerForm>;
const newForm = (o: Partial<FormProps> = {}) => mounted(IssuerForm, { tenantId: TENANT, name: null, issuer: null, taken: ['okta'], agents: AGENTS, waiting: null, blocked: null, ...o });
const editForm = (o: Partial<FormProps> = {}) => mounted(IssuerForm, { tenantId: TENANT, name: 'github-ci', issuer: issuer(), taken: [], agents: AGENTS, waiting: NONE, blocked: null, ...o });
const removal = () => mounted(RemoveIssuer, { name: 'github-ci', issuer: issuer(), waiting: NONE, blocked: null });
const GOOD = { name: ' github-ci ', issuer: ` ${GITHUB} `, audience: 'app-1', jwks_uri: `${GITHUB}/.well-known/jwks`, max_lifetime_seconds: '600', 'subject-0': MAIN, 'agent-0': DEPLOYER };
const bodies = (calls: Call[]) => writes(calls).map(call => JSON.parse(call.body!));

test('the list shows each issuer with its agents and the request that changed it', async () => {
  const calls = api({ items: [issuer({ subjects: { [MAIN]: DEPLOYER, 'repo:acme/web:x': DEPLOYER, other: GONE } }), issuer({ id: uuid(6), name: 'new' })] });
  const html = await list();
  expect(reads(calls)).toEqual([LIST, '/v1/agents']);
  expect(html).toContain('<a href="/setup/trusted-issuers/github-ci">github-ci</a>');
  // That address is the form for another issuer, so a name of new has no link to it.
  expect(html).toContain('<td>new</td>');
  expect(html).toContain(`<span class="ag-issuer-text">deployer, ${GONE}</span>`);
  expect(html).toContain(`<a href="/govern/change-requests/${uuid(70)}">View the change request</a>`);
  expect(html).toContain('href="/setup/trusted-issuers/new">New trusted issuer</a>');
  expect(html).toContain('href="/govern/change-requests?state=pending&amp;kind=trusted_issuer"');
  expect(html).toContain('within about 30 seconds of it being applied, and only if your operator has turned trusted issuers on there.');
  expect(html).not.toContain('style=');
  api({ items: [] });
  expect(await list()).toContain('No trusted issuers yet');
  api({ items: Array.from({ length: 10 }, (_, n) => issuer({ id: uuid(100 + n), name: `idp-${n}` })) });
  const full = await list();
  expect(full).toContain(i.FULL_TEXT);
  expect(full).not.toContain('New trusted issuer');
  const paged = api();
  for (const query of [{ cursor: 'abc' }, { cursor: ['a', 'b'] }]) expect(await list(query)).toContain('This list address is not valid');
  expect(reads(paged)).toEqual([]);
});

test('subjects show agent names and the ID when a name is unknown', async () => {
  const calls = api({ one: issuer({ subjects: { [MAIN]: DEPLOYER, '<b>x</b>': GONE } }) });
  const html = await detail();
  expect(reads(calls)).toEqual([`${LIST}/github-ci`, '/v1/agents', '/v1/change-requests?state=pending&kind=trusted_issuer']);
  expect(html).toContain(`<code class="ag-code ag-issuer-text">${MAIN}</code></td><td class="ag-cell-wrap">deployer</td>`);
  expect(html).toContain(`&lt;b&gt;x&lt;/b&gt;</code></td><td class="ag-cell-wrap">${GONE}. ${i.NO_AGENT_TEXT}</td>`);
  expect(html).toContain('<dt>Longest token lifetime</dt><dd>900 seconds</dd>');
  expect(html).toContain('<dt>Revision</dt><dd>4</dd>');
  api({ agentStatus: 503 });
  const unread = await detail();
  expect(unread).toContain(`<td class="ag-cell-wrap">${DEPLOYER}</td>`);
  expect(unread).toContain(i.IDS_TEXT);
  expect(unread).toContain(i.AGENTS_UNREAD_TEXT);
  expect(unread).not.toContain('Send for approval');
  expect(unread).toContain('Request removal');
  expect(i.agentOptions([...AGENTS, { id: GONE, name: 'triage' }])!.map(agent => agent.name)).toEqual(['deployer', `triage (${TRIAGE})`, `triage (${GONE})`]);
});

test('a new issuer sends base revision 0', async () => {
  const calls = api({ write: [[201, { id: REQUEST }]] });
  const form = newForm();
  form.fill(GOOD);
  await form.press("Use this organisation's audience");
  await form.press('Add a subject');
  form.fill({ 'subject-1': '__proto__', 'agent-1': TRIAGE });
  await form.submit();
  expect(writes(calls)).toEqual([]);
  expect(form.asked()).toMatchObject({ title: 'Send this issuer for approval? A request cannot be withdrawn.', target: { name: 'github-ci' } });
  await form.confirm();
  expect(writes(calls)).toHaveLength(1);
  expect(writes(calls)[0]).toMatchObject({ method: 'POST', path: '/v1/change-requests' });
  expect(writes(calls)[0].body).toBe(`{"kind":"trusted_issuer","payload":{"action":"put","name":"github-ci","issuer":"${GITHUB}","audience":"tool-gw:${TENANT}",`
    + `"jwks_uri":"${GITHUB}/.well-known/jwks","agent_claim":"sub","max_lifetime_seconds":600,"subjects":{"${MAIN}":"${DEPLOYER}","__proto__":"${TRIAGE}"},"base_revision":0}}`);
});

test('edit keeps the revision it opened with after a change by someone else and offers Reload on 412', async () => {
  const calls = api({ write: [[412, error(['trusted_issuer_not_applicable'])]] });
  const form = editForm();
  form.type('max_lifetime_seconds', '300');
  form.refreshed({ issuer: issuer({ revision: 5, max_lifetime_seconds: 1200 }) });
  expect(form.html()).toContain(i.MOVED_TEXT);
  expect(form.html()).toContain('value="300"');
  await form.submit();
  expect(form.asked()!.title).toBe(i.CHANGE_TITLE);
  await form.confirm();
  expect(bodies(calls)[0].payload).toMatchObject({ action: 'put', name: 'github-ci', max_lifetime_seconds: 300, base_revision: 4 });
  expect(form.html()).toContain(i.CHANGE_REFUSED_TEXT);
  expect(form.html()).toContain('value="300"');
  expect(form.html()).not.toContain(i.MOVED_TEXT);
  expect(hooks.refresh).not.toHaveBeenCalled();
  expect(form.html()).toContain('>Reload</button>');
  await form.press('Reload');
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  expect(form.html()).toContain('value="1200"');
  expect(form.html()).not.toContain('>Reload</button>');
  expect(writes(calls)).toHaveLength(1);
  // A new issuer has nothing to load over what was entered.
  api({ write: [[412, error(['trusted_issuer_not_applicable'])]] });
  const added = newForm();
  added.fill(GOOD);
  await added.submit();
  await added.confirm();
  expect(added.html()).toContain(i.ADD_REFUSED_TEXT);
  await added.press('Reload');
  added.refreshed({ taken: ['github-ci'] });
  expect(added.html()).toContain('value="app-1"');
  await added.submit();
  expect(added.problems()).toEqual({ name: i.TAKEN_PROBLEM });
});

test('an untouched form starts again when the issuer changes', async () => {
  const calls = api({ write: [[201, { id: REQUEST }]] });
  const form = editForm();
  await form.submit();
  expect(form.asked()).toBeUndefined();
  expect(form.html()).toContain(i.SAME_TEXT);
  form.refreshed({ issuer: issuer({ revision: 5, audience: 'app-9' }) });
  expect(form.html()).toContain('value="app-9"');
  expect(form.html()).not.toContain(i.MOVED_TEXT);
  form.type('audience', 'app-10');
  await form.submit();
  await form.confirm();
  expect(bodies(calls)[0].payload).toMatchObject({ audience: 'app-10', base_revision: 5 });
});

test('a registration made again under the same revision is never sent', async () => {
  const calls = api({ write: [[201, { id: REQUEST }]] });
  const again = issuer({ id: uuid(6), audience: 'app-9' });
  const form = editForm();
  form.type('max_lifetime_seconds', '300');
  form.refreshed({ issuer: again });
  await form.submit();
  await form.confirm();
  expect(form.html()).toContain(i.CHANGE_REFUSED_TEXT);
  const gone = removal();
  await gone.press('Request removal');
  gone.refreshed({ issuer: again });
  await gone.confirm();
  expect(gone.html()).toContain(i.REMOVE_REFUSED_TEXT);
  expect(gone.html()).toContain('>Reload</button>');
  expect(writes(calls)).toEqual([]);
});

test('remove sends its base revision', async () => {
  const calls = api({ write: [[412, error(['trusted_issuer_not_applicable'])], [201, { id: REQUEST }]] });
  const form = removal();
  await form.press('Request removal');
  expect(writes(calls)).toEqual([]);
  expect(form.asked()).toMatchObject({ title: 'Ask for this issuer to be removed? A request cannot be withdrawn.', destructive: true, target: { name: 'github-ci' } });
  await form.confirm();
  expect(form.html()).toContain(i.REMOVE_REFUSED_TEXT);
  await form.press('Reload');
  expect(form.html()).not.toContain(i.REMOVE_REFUSED_TEXT);
  form.refreshed({ issuer: issuer({ revision: 5 }) });
  await form.press('Request removal');
  await form.confirm();
  expect(bodies(calls)).toEqual([4, 5].map(base_revision => ({ kind: 'trusted_issuer', payload: { action: 'remove', name: 'github-ci', base_revision } })));
});

test('the notice says sent for approval and links the request and survives the refresh', async () => {
  for (const [form, act] of [[newForm(), 'add'], [editForm(), 'change'], [removal(), 'remove']] as const) {
    api({ write: [[201, { id: REQUEST }]] });
    if (act === 'remove') await form.press('Request removal');
    else {
      form.fill(act === 'add' ? GOOD : { audience: 'app-1' });
      await form.submit();
    }
    await form.confirm();
    const sent = () => {
      expect(form.html(), act).toContain('Sent for approval. Nothing changes until a change approver approves it.');
      expect(form.html(), act).toContain(`<a href="/govern/change-requests/${REQUEST}">View the change request</a>`);
      expect(form.html(), act).not.toMatch(/saved|<form/i);
    };
    sent();
    expect(hooks.refresh, act).toHaveBeenCalledTimes(1);
    form.refreshed({ blocked: i.FULL_TEXT });
    sent();
    if (act !== 'add') form.refreshed({ blocked: null, issuer: issuer({ revision: 5 }) });
    sent();
    hooks.refresh.mockClear();
  }
  // The page gives neither a key, so a refresh keeps both mounted.
  api();
  const page = await TrustedIssuerPage({ params: Promise.resolve({ name: 'github-ci' }) });
  for (const type of [IssuerForm, RemoveIssuer]) expect(find(page, type)!.key).toBeNull();
});

test('a failed read on a refresh keeps the form and its entries and its answer', async () => {
  const detailTree = async () => TrustedIssuerPage({ params: Promise.resolve({ name: 'github-ci' }) });
  // React keeps a component only in the same place under the same parents, so the way down to it must not change.
  const way = (node: ReactNode, type: unknown): string | null => {
    for (const [at, child] of (Array.isArray(node) ? node : [node]).entries()) {
      if (!isValidElement<Props>(child)) continue;
      const name = `${at}/${typeof child.type === 'string' ? child.type : (child.type as { name?: string }).name ?? 'fragment'}/${child.key}`;
      if (child.type === type) return name;
      const below = way(child.props.children as ReactNode, type);
      if (below !== null) return `${name} ${below}`;
    }
    return null;
  };
  api();
  const good = await detailTree();
  for (const opts of [{ status: 503 }, { status: 403 }, { agentStatus: 503 }, { requestStatus: 503 }, { one: 'x' }]) {
    api(opts);
    const bad = await detailTree();
    for (const type of [IssuerForm, RemoveIssuer]) {
      expect(way(good, type)).not.toBeNull();
      expect(way(bad, type), JSON.stringify(opts)).toBe(way(good, type));
    }
  }
  const calls = api({ write: ['lost', [201, { id: REQUEST }]] });
  const form = editForm();
  form.type('audience', 'app-1');
  await form.submit();
  await form.confirm();
  form.refreshed({ issuer: null, waiting: null, blocked: i.UNREAD_TEXT });
  expect(form.html()).toContain('This issuer could not be read, so it cannot be changed or removed right now.');
  expect(form.html()).toContain(i.RETRY_TEXT);
  expect(form.html()).not.toContain('<form');
  form.refreshed({ issuer: issuer(), waiting: NONE, blocked: null });
  expect(form.html()).toContain('value="app-1"');
  await form.submit();
  await form.confirm();
  expect(writes(calls)[1].key).toBe(writes(calls)[0].key);
  // A page that opened while the issuer could not be read fills the form when it can.
  const late = editForm({ issuer: null, blocked: i.UNREAD_TEXT });
  late.html();
  late.refreshed({ issuer: issuer(), blocked: null });
  expect(late.html()).toContain(`value="tool-gw:${TENANT}"`);
  expect(late.html()).not.toContain(i.MOVED_TEXT);
});

test('a lost answer gives way to the request once a refresh shows it', async () => {
  for (const act of ['change', 'remove']) {
    const calls = api({ write: ['lost', [201, { id: REQUEST }]] });
    const form = act === 'change' ? editForm() : removal();
    const send = async () => {
      await (act === 'change' ? form.submit() : form.press('Request removal'));
      await form.confirm();
    };
    form.refreshed({ waiting: { ids: [uuid(7)], whole: true } });
    if (act === 'change') form.type('audience', 'app-1');
    await send();
    for (const waiting of [{ ids: [uuid(7)], whole: true }, null]) {
      form.refreshed({ waiting });
      expect(form.html(), act).toContain(i.RETRY_TEXT);
    }
    form.refreshed({ waiting: { ids: [uuid(7), REQUEST], whole: true } });
    expect(form.html(), act).toContain('This may not have gone through, but a new request about this issuer is now waiting for approval. Open it to check that it is yours before you send another.');
    expect(form.html(), act).toContain(`<a href="/govern/change-requests/${REQUEST}">`);
    expect(form.html(), act).not.toContain(i.RETRY_TEXT);
    await send();
    expect(writes(calls)[1].key, act).toBe(writes(calls)[0].key);
    expect(form.html(), act).toContain(i.SENT_TEXT);
  }
  // Too many requests and a service that is away are answers too, so the words must not say that none came.
  for (const status of [429, 503]) {
    api({ write: [[status, error()]] });
    const form = removal();
    await form.press('Request removal');
    await form.confirm();
    form.refreshed({ waiting: { ids: [REQUEST], whole: true } });
    expect(form.html(), String(status)).toContain('This may not have gone through, but a new request about this issuer is now waiting for approval.');
    expect(form.html(), String(status)).toContain(`<a href="/govern/change-requests/${REQUEST}">`);
  }
  // What was waiting before is not known, so nothing can be called new.
  for (const before of [null, { ids: [], whole: false }]) {
    api();
    const form = removal();
    form.refreshed({ waiting: before });
    await form.press('Request removal');
    await form.confirm();
    form.refreshed({ waiting: { ids: [REQUEST], whole: true } });
    expect(form.html()).toContain(i.RETRY_TEXT);
  }
  // The registration a lost removal named is gone, so trying again would be another request.
  api();
  const moved = removal();
  await moved.press('Request removal');
  await moved.confirm();
  moved.refreshed({ issuer: issuer({ revision: 5 }) });
  expect(moved.html()).not.toContain(i.RETRY_TEXT);
});

test('bad addresses and audiences and lifetimes are refused before sending', async () => {
  const calls = api();
  const cases: [string, string[], string[]][] = [
    ['issuer', ['', 'http://idp.example.com', 'HTTPS://idp.example.com', 'https://', 'https:///x', 'https://idp.example.com?a=1', 'https://idp.example.com#a', 'https://me@idp.example.com',
      'https://idp.example.com\\a', 'https://idp .example.com', 'https://idp.example.com/é', 'https://idp.example.com/%zz', 'https://idp.example.com:99999', `https://idp.example.com/${'a'.repeat(489)}`],
    ['https://idp.example.com', 'https://idp.example.com:8443/a/', 'https://10.0.0.1', `https://idp.example.com/${'a'.repeat(488)}`]],
    ['jwks_uri', ['', 'http://idp.example.com/keys', 'https://10.0.0.1/keys', 'https://[::1]/keys', 'https://localhost/keys', 'https://a.localhost:8443/keys', `https://idp.example.com/${'a'.repeat(2025)}`],
      ['https://idp.example.com/keys', 'https://idp.example.com:8443/keys', `https://idp.example.com/${'a'.repeat(2024)}`]],
    ['audience', ['', 'two words', 'é', 'a'.repeat(257), 'tool-gw:', `tool-gw:${uuid(9)}`], ['a', 'a'.repeat(256), `tool-gw:${TENANT}`, 'api://agents?x']],
    ['max_lifetime_seconds', ['', '59', '7201', '60.5', '1e3', '-60', '060', 'ten'], ['60', ' 7200 ']],
    ['name', ['', 'GitHub', '-a', 'a_b', 'a'.repeat(64), 'new', 'okta'], ['a', '0-a', 'a'.repeat(63)]],
  ];
  for (const [field, bad, good] of cases) {
    for (const value of bad) {
      const form = newForm();
      form.fill({ ...GOOD, [field]: value });
      await form.submit();
      expect(Object.keys(form.problems()), `${field}: ${value}`).toEqual([field]);
      expect(form.asked(), `${field}: ${value}`).toBeUndefined();
      expect(form.html()).toContain(`aria-describedby="field-${field}-hint field-${field}-error"`);
    }
    for (const value of good) {
      const form = newForm();
      form.fill({ ...GOOD, [field]: value });
      await form.submit();
      expect(form.problems(), `${field}: ${value}`).toEqual({});
      expect(form.asked(), `${field}: ${value}`).toBeDefined();
    }
  }
  expect(writes(calls)).toEqual([]);
});

test('subjects are checked one by one and a pasted token is cleared', async () => {
  const calls = api();
  const form = newForm();
  form.fill(GOOD);
  await form.press('Add a subject');
  for (const [subject, problem] of [['', i.SUBJECT_PROBLEM], [' a', i.SUBJECT_PROBLEM], ['a\u200bb', i.SUBJECT_PROBLEM], ['é'.repeat(129), i.SUBJECT_PROBLEM], [MAIN, i.REPEATED_PROBLEM]] as const) {
    form.fill({ 'subject-1': subject, 'agent-1': TRIAGE });
    await form.submit();
    expect(form.problems()['subject-1'], subject).toBe(problem);
  }
  form.fill({ 'subject-0': MAIN, 'subject-1': 'é'.repeat(128), 'agent-1': GONE });
  await form.submit();
  expect(form.problems()).toEqual({ 'agent-1': i.AGENT_PROBLEM });
  expect(form.html()).toContain(`Deleted agent ${GONE}`);
  await form.press('Remove subject 2');
  await form.submit();
  expect(form.problems()).toEqual({});
  await form.asked()!.onCancel();
  for (const field of ['name', 'issuer', 'audience', 'jwks_uri', 'max_lifetime_seconds', 'subject-0']) {
    for (const value of [PASTED, WEB_TOKEN]) {
      form.fill({ ...GOOD, [field]: value });
      await form.submit();
      expect(form.problems(), field).toEqual({ [field]: i.CREDENTIAL_PROBLEM });
      expect(form.asked(), field).toBeUndefined();
      expect(form.html(), field).not.toContain(value);
      expect(form.html(), field).toMatch(new RegExp(`name="${field}"[^>]* value=""`));
    }
  }
  expect(writes(calls)).toEqual([]);
  expect(form.html()).toContain('aria-label="Token subjects and their agents" aria-describedby="field-subjects-hint"');
  expect(form.html()).toContain('id="field-subjects-hint">The sub claim');
  const full = editForm({ issuer: issuer({ subjects: Object.fromEntries(Array.from({ length: 32 }, (_, n) => [`s-${n}`, DEPLOYER])) }) });
  expect(full.html()).not.toContain('Add a subject');
});

test('a word that only ends or starts like a key is accepted where the API takes it', async () => {
  const calls = api({ write: [[201, { id: REQUEST }]] });
  const cases: [string, string[], string[]][] = [
    ['name', ['helpdesk-live', 'slovakiaoperations'], [LIVE_KEY, `ci-${LIVE_KEY}`]],
    ['issuer', ['https://login.helpdesk-live.example.com', 'https://slovakiaoperations.example.com', 'https://heyjournalistic.example.com'],
      [LIVE_KEY, `https://${LIVE_KEY}.example.com`, `https://idp.example.com/${LIVE_KEY}`, `https://idp.example.com/a-${LIVE_KEY}`, `https://idp.example.com/${WEB_TOKEN}`]],
    ['jwks_uri', ['https://login.helpdesk-live.example.com/keys'], [LIVE_KEY, `https://idp.example.com/${LIVE_KEY}`, `https://idp.example.com/a-${LIVE_KEY}`]],
    // The API refuses these two wherever the letters stand, so the form does too.
    ['audience', ['app-1'], ['helpdesk-live', LIVE_KEY]],
    ['subject-0', [MAIN], ['repo:acme/helpdesk-live:x', LIVE_KEY]],
  ];
  for (const [field, good, bad] of cases) {
    for (const value of good) {
      const form = newForm();
      form.fill({ ...GOOD, [field]: value });
      await form.submit();
      expect(form.problems(), `${field}: ${value}`).toEqual({});
      expect(form.asked(), `${field}: ${value}`).toBeDefined();
    }
    for (const value of bad) {
      const form = newForm();
      form.fill({ ...GOOD, [field]: value });
      await form.submit();
      expect(form.problems(), `${field}: ${value}`).toEqual({ [field]: 'That looks like a token or a key, so it was cleared and not sent.' });
      expect(form.asked(), `${field}: ${value}`).toBeUndefined();
      expect(form.html(), `${field}: ${value}`).not.toContain(value);
    }
  }
  expect(writes(calls)).toEqual([]);
  // A change cannot touch the name, so it neither refuses nor clears one that was registered elsewhere.
  const kept = editForm({ issuer: issuer({ name: `ci-${LIVE_KEY}` }) });
  kept.type('max_lifetime_seconds', '300');
  await kept.submit();
  expect(kept.problems()).toEqual({});
  // Cancelled and sent again: a name that the first try cleared would be missing now.
  kept.asked()!.onCancel();
  await kept.submit();
  await kept.confirm();
  expect(bodies(calls)[0].payload).toMatchObject({ name: `ci-${LIVE_KEY}`, max_lifetime_seconds: 300 });
});

test('removing a subject takes its problems with it', async () => {
  api();
  const form = newForm();
  form.fill({ ...GOOD, 'agent-0': '' });
  await form.press('Add a subject');
  await form.submit();
  expect(form.problems()).toEqual({ 'agent-0': i.AGENT_PROBLEM, 'subject-1': i.SUBJECT_PROBLEM, 'agent-1': i.AGENT_PROBLEM });
  await form.press('Remove subject 2');
  expect(form.problems()).toEqual({ 'agent-0': i.AGENT_PROBLEM });
  expect(form.html()).toContain('1 field needs attention.');
  // The next row stands where the removed one stood.
  await form.press('Add a subject');
  expect(form.problems()).toEqual({ 'agent-0': i.AGENT_PROBLEM });
});

for (const act of ['add', 'change', 'remove'] as const) {
  test(`two clicks before the answer send one request to ${act} an issuer`, async () => {
    const calls = api({ write: [[201, { id: REQUEST }], [201, { id: uuid(78) }]] });
    const form = act === 'add' ? newForm() : act === 'change' ? editForm() : removal();
    if (act === 'remove') await form.press('Request removal');
    else {
      form.fill(act === 'add' ? GOOD : { audience: 'app-1' });
      await form.submit();
    }
    await form.confirmTwice(() => {
      expect(form.asked()!.busy).toBe(true);
      if (act === 'remove') expect(find(form.tree(), Button, { children: 'Request removal' })!.props.disabled).toBe(true);
      else expect(find(form.tree(), Form)!.props.busy).toBe(true);
    });
    expect(writes(calls)).toHaveLength(1);
    expect(form.html()).toContain(`<a href="/govern/change-requests/${REQUEST}">`);
  });
}

test('without any agent the forms say to add one first and removal stays', async () => {
  const text = 'There are no agents yet. Add an agent first.';
  for (const page of [create, detail]) {
    api({ agents: [] });
    const html = await page();
    expect(html).toContain(text);
    expect(html).not.toMatch(/<form|Send for approval/);
    expect(html.includes('>Request removal</button>')).toBe(page === detail);
    // What stops every change is said first.
    api({ agents: [], packs: ['agp.core', 'agp.identity'] });
    expect(await page()).not.toContain(text);
  }
  api({ agents: [], items: Array.from({ length: 10 }, (_, n) => issuer({ id: uuid(100 + n), name: `idp-${n}` })) });
  expect(await create()).toContain(i.FULL_TEXT);
});

test('a GitHub subject that names no repository shows a warning', () => {
  api();
  const form = newForm();
  form.fill({ ...GOOD, 'subject-0': 'environment:prod' });
  expect(form.html()).toContain('can match a workflow that is not yours.');
  for (const subject of ['repo:acme', 'repo:acme/pay', 'x-repo:acme/pay:ref']) { form.type('subject-0', subject); expect(form.html(), subject).toContain('is not yours.'); }
  form.type('subject-0', MAIN);
  expect(form.html()).not.toContain('is not yours.');
  form.fill({ issuer: 'https://idp.example.com', 'subject-0': 'environment:prod' });
  expect(form.html()).not.toContain('is not yours.');
  expect(form.html()).toContain('can call tools as the agent beside it, without a platform certificate.');
});

test('without exec.temporal the page says approvals are off', async () => {
  for (const page of [list, create, detail]) {
    const calls = api({ packs: ['agp.core', 'agp.identity'] });
    const html = await page();
    expect(html).toContain('Approvals are turned off here');
    for (const text of ['New trusted issuer</a>', 'Send for approval', 'Request removal', 'href="/govern/']) expect(html, text).not.toContain(text);
    expect(reads(calls).filter(path => path.startsWith('/v1/change-requests'))).toEqual([]);
  }
});

test('an operator is refused on every issuer page with no read', async () => {
  for (const page of [list, create, detail]) {
    const operator = api({ capabilities: OPERATOR });
    expect(await page()).toContain('<code class="ag-code">entitlement.manage</code>');
    expect(reads(operator)).toEqual([]);
    const off = api({ packs: ['agp.core', 'exec.temporal'] });
    expect(await page()).toContain('Not found');
    expect(reads(off)).toEqual([]);
  }
  const malformed = api();
  for (const name of ['GitHub', '..', 'a b', 'a'.repeat(64)]) expect(await detail(name), name).toContain('Not found');
  expect(reads(malformed)).toEqual([]);
});

test('filing refusals use words for the person who files', async () => {
  const cases: [Answer, string][] = [
    [[403, error(['conflicting_roles'])], i.MAKER_REFUSED_TEXT], [[404, error()], 'Approvals are turned off here'], [[503, error()], i.RETRY_TEXT], ['lost', i.RETRY_TEXT],
    [[400, error()], i.NOT_ACCEPTED_TEXT], [[429, error()], i.RATE_TEXT], [[403, error()], 'You do not have permission'], [[201, {}], i.RETRY_TEXT],
  ];
  for (const [answer, text] of cases) {
    api({ write: [answer] });
    const form = removal();
    await form.press('Request removal');
    await form.confirm();
    expect(form.html(), text).toContain(text);
    expect(form.html()).not.toMatch(/internal detail text|Reject it|Sent for approval/);
  }
  expect(hooks.refresh).not.toHaveBeenCalled();
});

test('a second try after no answer sends the same key and an answered one does not', async () => {
  for (const act of ['change', 'remove']) {
    const calls = api({ write: ['lost', [400, error()], [201, { id: REQUEST }]] });
    const form = act === 'change' ? editForm() : removal();
    if (act === 'change') form.type('audience', 'app-1');
    for (let turn = 0; turn < 3; turn += 1) {
      await (act === 'change' ? form.submit() : form.press('Request removal'));
      await form.confirm();
      expect(writes(calls), act).toHaveLength(turn + 1);
    }
    const [first, second, third] = writes(calls);
    expect(second.key, act).toBe(first.key);
    expect(second.body, act).toBe(first.body);
    expect(third.key, act).not.toBe(first.key);
    expect(first.key).not.toContain('github');
  }
});

test('an issuer that does not read whole gives the retry state', async () => {
  const bad: [Parameters<typeof api>[0], () => Promise<string>][] = [
    [{ items: [issuer(), { name: 'x' }] }, list], [{ items: 'x' }, list], [{ status: 503 }, list], [{ one: { ...issuer(), subjects: { a: 1 } } }, detail],
    [{ one: { ...issuer(), revision: 0 } }, detail], [{ status: 503 }, detail],
  ];
  for (const [index, [opts, page]] of bad.entries()) {
    api(opts);
    const html = await page();
    expect(html, String(index)).toContain('Something went wrong');
    expect(html, String(index)).toContain('>Try again</a>');
    expect(html, String(index)).not.toContain('internal detail text');
  }
  api({ status: 404 });
  expect(await detail()).toContain('Not found');
  // The form for a new issuer needs the agents, and only checks names against the issuers.
  api({ status: 503 });
  expect(await create()).toContain('Send for approval');
  api({ agentStatus: 503 });
  expect(await create()).toContain(i.AGENTS_UNREAD_TEXT);
});

test('a change that is already waiting is linked', async () => {
  api({ requests: [waiting({ id: uuid(6), payload: { name: 'okta' } }), waiting({ id: uuid(7), expires_at: at }), waiting()] });
  const html = await detail();
  expect(html).toContain(`${i.WAITING_TEXT} <a href="/govern/change-requests/${REQUEST}">`);
  expect(html).toContain('Send for approval');
  // 200 is the most the API gives, so a full list without one about this issuer settles nothing.
  const full = Array.from({ length: 200 }, (_, n) => waiting({ id: uuid(300 + n), payload: { name: 'okta' } }));
  for (const opts of [{ requestStatus: 503 }, { requests: 'x' }, { requests: full }]) {
    api(opts);
    expect(await detail()).toContain('The console could not check whether a change is already waiting.');
  }
  api({ requests: full.slice(1) });
  expect(await detail()).not.toContain(i.UNCHECKED_TEXT);
  api();
  const none = await detail();
  for (const text of [i.WAITING_TEXT, i.UNCHECKED_TEXT]) expect(none).not.toContain(text);
});

test('the issuer form stops the browser first and keeps values out of the address and storage', async () => {
  api();
  const form = newForm();
  await form.submit();
  expect(form.prevent).toHaveBeenCalledTimes(1);
  expect(form.html()).toContain('method="post"');
  for (const file of ['issuers.ts', 'IssuerFields.tsx', 'IssuerForm.tsx', 'RemoveIssuer.tsx', 'dataplanes.ts', 'RegisterDataPlane.tsx', 'DataPlaneTable.tsx']) {
    const source = readFileSync(new URL(`../../areas/setup/${file}`, import.meta.url), 'utf8');
    expect(source, file).not.toMatch(/localStorage|sessionStorage|console\.|dangerouslySetInnerHTML|method="get"|style=/);
  }
});

// Written out in full: the other tests compare with the constants, so a wrong sentence would pass them.
test('the words say what each step does and what a refusal means', () => {
  const words: [string, string][] = [
    [i.GATEWAY_TEXT, 'The gateway picks up a change within about 30 seconds of it being applied, and only if your operator has turned trusted issuers on there. The console cannot tell whether they have.'],
    [i.TWO_PEOPLE_TEXT, 'An issuer is added, changed or removed only after a change approver approves the request.'],
    [i.APPROVALS_OFF_TEXT, 'Approvals are turned off here, so issuers cannot be added, changed or removed: they need the packs agp.identity and exec.temporal. Ask your operator to turn them on.'],
    [i.FULL_TEXT, 'Your organisation has 10 trusted issuers, the most it can have. Remove one to make room for another.'],
    [i.AGENTS_UNREAD_TEXT, 'The agents could not be read, so there is nobody to map a subject to. Reload the page to try again.'],
    [i.NO_AGENT_TEXT, 'No agent has this ID now, so the gateway refuses this subject.'],
    [i.WAITING_TEXT, 'A change to this issuer is already waiting for approval. Once it is applied, another change based on what is shown here can no longer apply.'],
    [i.POWER_TEXT, 'Once this is approved, anyone who holds a token of this issuer with one of these subjects can call tools as the agent beside it, without a platform certificate.'],
    [i.AUDIENCE_HINT, "The one audience its tokens carry. Where you choose the audience, as with GitHub Actions, use this organisation's own. Otherwise enter the one your identity provider sets, such as an Entra application ID."],
    [i.KEYS_HINT, 'The https address of its public signing keys (JWKS), on a public host. The gateway reaches port 443 only, unless your operator has opened another.'],
    [i.LIFETIME_HINT, '60 to 7,200 seconds. The gateway refuses a token that lives longer. Keep it short: a stolen token can be used until it expires, unless your operator has set the gateway to take each token only once.'],
    [i.GITHUB_TEXT, 'GitHub signs tokens for every GitHub customer. A subject that does not start with repo:<owner>/<repository>: can match a workflow that is not yours.'],
    [i.ADD_TITLE, 'Send this issuer for approval? A request cannot be withdrawn.'],
    [i.CHANGE_TITLE, 'Send this change for approval? It replaces the whole registration, and a request cannot be withdrawn.'],
    [i.REMOVE_TITLE, 'Ask for this issuer to be removed? A request cannot be withdrawn.'],
    [i.REMOVE_TEXT, 'Once the removal is approved and applied, the gateway stops taking its tokens within about 30 seconds. Until then nothing changes.'],
    [i.SENT_TEXT, 'Sent for approval. Nothing changes until a change approver approves it.'],
    [i.ADD_REFUSED_TEXT, 'Nothing was sent, and the API does not say why. The name may have been registered since you opened this page, the issuer and audience may already be registered, here or by another organisation, an agent may have been deleted, or your organisation may already have 10 issuers. Reload to check against the latest. What you entered stays.'],
    [i.CHANGE_REFUSED_TEXT, 'Nothing was sent, and the API does not say why. Someone may have changed or removed this issuer since you opened this form, its issuer and audience may already be registered, here or by another organisation, or an agent may have been deleted. Reload to see it as it is now; your changes here will be lost.'],
    [i.MOVED_TEXT, 'Someone else changed this issuer while you were editing. Reload to see it as it is now; your changes here will be lost.'],
    [i.REMOVE_REFUSED_TEXT, 'Nothing was sent: someone changed or removed this issuer since you opened this page. Reload to see it as it is now.'],
    [i.MAKER_REFUSED_TEXT, 'The approval rules of your organisation do not let your role request this change.'],
    [i.RETRY_TEXT, 'No answer came back, so this may or may not have gone through. Try again before you leave this page: the same request then counts only once.'],
    [i.RESERVED_PROBLEM, 'Choose another name: the console uses the word new for this page.'],
    [i.CREDENTIAL_PROBLEM, 'That looks like a token or a key, so it was cleared and not sent.'],
  ];
  for (const [shown, meant] of words) expect(shown).toBe(meant);
});
