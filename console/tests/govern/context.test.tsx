import { isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ContextPage from '../../app/(console)/govern/context/page';
import SourceAclPage from '../../app/(console)/govern/context/sources/[id]/page';
import { AclEditor, AclNotice, aclFieldErrors, aclInputOf } from '../../areas/govern/AclEditor';
import {
  ACL_SAVED_TEXT, type AclInput, type AclProblem, CLASSIFICATIONS, DESTINATION_CHANGED_TEXT, INJECTION_ACTIONS, QUARANTINE_NOTE, aclProblems,
  destinationProblems, listOf, registerDestination, saveAcl, thresholdOf,
} from '../../areas/govern/context';
import { DestinationNotice } from '../../areas/govern/DestinationForm';
import { Button, ConfirmDialog, Form, TextField, Toast } from '../../design';
import type { AclView, DestinationView } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: vi.fn() }) }));
// With `slots` set, useState keeps its values here in call order, so a test can call AclEditor as a function and drive
// its handlers; `index` restarts at every call (one call is one render).
const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0 }));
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
afterEach(() => { hooks.slots = null; vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const at = '2026-12-31T10:00:00Z';
const future = '2099-01-01T00:00:00Z';
const uuid = (n: number) => `01999999-0000-7000-8000-${String(n).padStart(12, '0')}`;
const SOURCE = uuid(9001);
const PRINCIPAL = uuid(1);
const REF = uuid(5001);
const BODY: AclInput = { allow_principals: [PRINCIPAL], allow_purposes: ['support.answer'], max_classification: 'internal', allow_regions: ['eu-west-1'],
  injection_threshold: 70, on_injection: 'deny' };
function acl(overrides: Partial<AclView> = {}): AclView {
  return { tenant_id: 't', source_id: SOURCE, ...BODY, max_classification: 'internal', on_injection: 'deny', version: 2,
    policy_digest: `sha256:${'a'.repeat(64)}`, updated_at: at, ...overrides };
}
function dest(overrides: Partial<DestinationView> = {}): DestinationView {
  return { destination_ref: REF, kind: 'model', id: 'models/support-large', visibility: 'private', version: 1, updated_at: at, ...overrides };
}
const error = { code: 'X', message: 'internal detail text', request_id: '', details: [] };
type Call = { method: string; path: string; key: string | null; ifMatch: string | null; ifNoneMatch: string | null; body: unknown };
function api(opts: { capabilities?: string[]; packs?: string[]; put?: 'network' | [number, unknown]; names?: Record<string, [number, unknown]>; sources?: unknown; destinations?: unknown;
  next?: string | null; get?: unknown; readStatus?: number } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    const headers = new Headers(init.headers);
    calls.push({ method, path: pathname + search, key: headers.get('Idempotency-Key'), ifMatch: headers.get('If-Match'), ifNoneMatch: headers.get('If-None-Match'), body: init.body });
    if (pathname === '/auth/session') return Response.json({ principal_id: 'me', tenant_id: 't', role: 'operator', display_name: 'Olivia Park',
      capabilities: opts.capabilities ?? ['agent.manage'], idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.core', 'agp.context']).map(pack_id => ({ pack_id, enabled: true })) });
    if (method === 'PUT') {
      if (opts.put === 'network') throw new TypeError('network down');
      const [status, body] = opts.put ?? [200, pathname === '/v1/context/destinations' ? dest() : acl()];
      return Response.json(body, { status });
    }
    if (pathname === '/v1/principals' || pathname === '/v1/agents') {
      const [status, body] = opts.names?.[pathname] ?? [404, error];
      return Response.json(body, { status });
    }
    if (opts.readStatus) return Response.json(error, { status: opts.readStatus });
    if (pathname === '/v1/context/sources') return Response.json({ items: opts.sources ?? [acl()], next_cursor: opts.next ?? null });
    if (pathname === '/v1/context/destinations') return Response.json({ items: opts.destinations ?? [dest()], next_cursor: opts.next ?? null });
    return Response.json(opts.get ?? acl());
  });
  return calls;
}
const paths = (calls: Call[]) => calls.map(call => call.path).filter(path => path.startsWith('/v1/'));
const writes = (calls: Call[]) => calls.filter(call => call.method === 'PUT');
const list = async (query: Record<string, string | string[]> = {}) => render(await ContextPage({ searchParams: Promise.resolve(query) }));
const detail = async (id = SOURCE) => render(await SourceAclPage({ params: Promise.resolve({ id }) }));
const noop = () => undefined;

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  return [node, ...elements(node.props.children as ReactNode)];
}
const find = (node: ReactNode, type: unknown) => elements(node).find(element => element.type === type);

// One render of AclEditor with the state kept in `slots`, as React keeps it for one mounted instance.
function editor(slots: unknown[], props: Parameters<typeof AclEditor>[0]) {
  hooks.slots = slots;
  hooks.index = 0;
  const tree = AclEditor(props);
  hooks.slots = null;
  return tree;
}

// Submits the form with the values of BODY, confirms the dialog and waits for the answer of this kind.
async function save(slots: unknown[], props: Parameters<typeof AclEditor>[0], kind = 'changed', input: Record<string, unknown> = BODY) {
  const values = new Map(Object.entries(input).map(([name, value]) => [name, Array.isArray(value) ? value.join('\n') : String(value)]));
  vi.stubGlobal('FormData', class { constructor() { return values; } });
  find(editor(slots, props), Form)!.props.onSubmit({ preventDefault: noop, currentTarget: {} });
  find(editor(slots, props), ConfirmDialog)!.props.onConfirm();
  await vi.waitFor(() => expect(slots).toContainEqual(expect.objectContaining({ kind })));
}

const reload = (slots: unknown[], props: Parameters<typeof AclEditor>[0]) => (find(editor(slots, props), AclNotice)!.props.onReload as () => void)();
const type = (slots: unknown[], props: Parameters<typeof AclEditor>[0]) =>
  elements(editor(slots, props)).find(element => element.props.onInput)!.props.onInput();
const html = (slots: unknown[], props: Parameters<typeof AclEditor>[0]) => {
  const notices = elements(editor(slots, props)).filter(element => element.type === AclNotice || element.type === Toast);
  return render(<>{notices.map((notice, index) => <div key={index}>{notice}</div>)}</>);
};

test('an ACL saved over a newer version answers 412 and offers reload', async () => {
  const calls = api({ put: [412, { ...error, details: ['acl_version_conflict'] }] });
  expect(await saveAcl(SOURCE, BODY, 3, 'k-1')).toEqual({ kind: 'changed' });
  expect(writes(calls)).toEqual([{ method: 'PUT', path: `/v1/context/sources/${SOURCE}/acl`, key: 'k-1', ifMatch: '"3"', ifNoneMatch: null, body: JSON.stringify(BODY) }]);
  const changed = render(<AclNotice result={{ kind: 'changed' }} onReload={noop} />);
  expect(changed).toContain('Someone else changed this access list since you loaded it. Reload to see the latest version, then make your change again.');
  expect(changed).toContain('>Reload</button>');
  expect(changed).not.toContain('internal detail text');
  const fresh = api({ put: [200, acl({ version: 1 })] });
  expect(await saveAcl(SOURCE, BODY, null, 'k-2')).toEqual({ kind: 'saved', data: acl({ version: 1 }) });
  expect(writes(fresh).map(call => [call.ifMatch, call.ifNoneMatch])).toEqual([[null, '*']]);
  api({ put: [412, error] });
  const other = await saveAcl(SOURCE, BODY, 3, 'k-3');
  expect(other).toEqual({ kind: 'failed', outcome: { kind: 'conflict' } });
  expect(render(<AclNotice result={other} onReload={noop} />)).not.toContain('>Reload</button>');
  expect(render(<AclNotice result={{ kind: 'saved', data: acl() }} onReload={noop} />)).toContain(ACL_SAVED_TEXT);
  api({ get: acl({ version: 7, allow_purposes: ['support.answer', 'billing'] }) });
  const page = await detail();
  expect(page).toContain('<dt>Version</dt><dd>7</dd>');
  expect(page).toContain('<dt>Purposes allowed</dt><dd>support.answer, billing</dd>');
  expect(page).toContain('Edit this access list');
  expect(page).toContain('>support.answer\nbilling</textarea>');
  expect(page).toContain(QUARANTINE_NOTE);
  expect(page).not.toContain('style=');
});

test('aclProblems mirrors the API limits', async () => {
  expect(aclProblems(BODY)).toEqual([]);
  const many = (count: number) => Array.from({ length: count }, (_, index) => uuid(index + 1));
  const regions = (count: number) => Array.from({ length: count }, (_, index) => `r${index}x`);
  const cases: [Partial<AclInput>, AclProblem[]][] = [
    [{ allow_principals: [] }, ['principals']], [{ allow_principals: ['not-a-uuid'] }, ['principals']],
    [{ allow_principals: ['01999999-0000-4000-8000-000000000001'] }, ['principals']], [{ allow_principals: [PRINCIPAL, PRINCIPAL] }, ['principals']],
    [{ allow_principals: many(64) }, []], [{ allow_principals: many(65) }, ['principals']],
    [{ allow_purposes: [] }, ['purposes']], [{ allow_purposes: ['Support'] }, ['purposes']], [{ allow_purposes: ['support..answer'] }, ['purposes']],
    [{ allow_purposes: ['support.answer', 'billing-v2', 'a_b.c-d'] }, []], [{ allow_purposes: ['a'.repeat(128)] }, []],
    [{ allow_purposes: ['a'.repeat(129)] }, ['purposes']], [{ allow_purposes: ['billing', 'billing'] }, ['purposes']],
    [{ max_classification: 'restricted' }, ['classification']], [{ max_classification: 'Secret' }, ['classification']],
    [{ allow_regions: [] }, []], [{ allow_regions: ['eu-west-1', 'us'] }, []], [{ allow_regions: ['e'] }, ['regions']],
    [{ allow_regions: ['EU'] }, ['regions']], [{ allow_regions: ['eu', 'eu'] }, ['regions']], [{ allow_regions: regions(64) }, []],
    [{ allow_regions: regions(65) }, ['regions']],
    [{ injection_threshold: 1 }, []], [{ injection_threshold: 100 }, []], [{ injection_threshold: 0 }, ['threshold']],
    [{ injection_threshold: 101 }, ['threshold']], [{ injection_threshold: 50.5 }, ['threshold']], [{ injection_threshold: Number.NaN }, ['threshold']],
    [{ on_injection: 'block' }, ['action']], [{ allow_principals: [], on_injection: '' }, ['principals', 'action']],
  ];
  for (const [change, want] of cases) expect(aclProblems({ ...BODY, ...change }), JSON.stringify(change).slice(0, 90)).toEqual(want);
  for (const max_classification of CLASSIFICATIONS) expect(aclProblems({ ...BODY, max_classification }), max_classification).toEqual([]);
  for (const on_injection of INJECTION_ACTIONS) expect(aclProblems({ ...BODY, on_injection }), on_injection).toEqual([]);
  expect(listOf(' a, b\n\nc ,')).toEqual(['a', 'b', 'c']);
  expect(thresholdOf(' 70 ')).toBe(70);
  for (const text of ['7.5', '', '1000', '-1', 'seventy']) expect(thresholdOf(text), text).toBeNaN();
  const form = new FormData();
  for (const [name, value] of [['allow_principals', `${PRINCIPAL}\n`], ['allow_purposes', 'support.answer'], ['max_classification', 'internal'],
    ['allow_regions', 'eu-west-1'], ['injection_threshold', '70'], ['on_injection', 'deny']]) form.set(name, value);
  expect(aclInputOf(form)).toEqual(BODY);
  expect(aclFieldErrors(['principals', 'threshold', 'action'])).toEqual({ allow_principals: 'invalid', injection_threshold: 'invalid', on_injection: 'invalid' });
  const calls = api();
  expect(await saveAcl(SOURCE, { ...BODY, allow_purposes: [] }, null, 'k-1')).toEqual({ kind: 'invalid' });
  expect(await saveAcl('s-1', BODY, null, 'k-1')).toEqual({ kind: 'invalid' });
  expect(paths(calls)).toEqual([]);
});

test('destinations filter by kind and refuse a credential-like id', async () => {
  const calls = api({ destinations: [dest()], next: REF });
  const html = await list({ view: 'destinations', kind: 'model' });
  expect(paths(calls)).toEqual(['/v1/context/destinations?kind=model']);
  expect(html).toContain('<td class="ag-cell-wrap">models/support-large</td>');
  expect(html).toContain('aria-current="page">Models</a>');
  expect(html).toContain('aria-current="page">Destinations</a>');
  expect(html).toContain(`href="/govern/context?view=destinations&amp;kind=model&amp;cursor=${REF}"`);
  expect(html).toContain('Register a destination');
  const paged = api();
  await list({ view: 'destinations', kind: 'tool', cursor: REF });
  expect(paths(paged)).toEqual([`/v1/context/destinations?kind=tool&cursor=${REF}`]);
  const all = api();
  expect(await list({ view: 'destinations' })).toContain('aria-current="page">All kinds</a>');
  expect(paths(all)).toEqual(['/v1/context/destinations']);
  const refusedQueries: Record<string, string | string[]>[] = [{ view: 'destinations', kind: 'agent' }, { kind: 'model' }, { view: 'sources' },
    { view: ['destinations', 'destinations'] }];
  for (const query of refusedQueries) {
    const refused = api();
    expect(await list(query), JSON.stringify(query)).toContain('This list address is not valid');
    expect(paths(refused)).toEqual([]);
  }
  for (const id of ['github_token', 'db-PASSWORD', 'AKIAIOSFODNN7EXAMPLE', 'Bearer-x', 'my-secret-model', 'ghp_abc', 'sk_live_1', 'oauth-credential']) {
    expect(destinationProblems({ kind: 'tool', id, visibility: 'private' }), id).toEqual(['id']);
  }
  for (const id of ['models/support-large', 'tool:search.v2', 'A1']) expect(destinationProblems({ kind: 'tool', id, visibility: 'public' }), id).toEqual([]);
  for (const id of ['', '-lead', 'a'.repeat(129), 'has space']) expect(destinationProblems({ kind: 'model', id, visibility: 'public' }), id).toEqual(['id']);
  expect(destinationProblems({ kind: 'agent', id: 'x', visibility: 'secret' })).toEqual(['kind', 'visibility']);
  const none = api();
  expect(await registerDestination({ kind: 'tool', id: 'github_token', visibility: 'public' }, 'k-1')).toEqual({ kind: 'invalid' });
  expect(paths(none)).toEqual([]);
  const saved = api({ put: [200, dest({ kind: 'tool', id: 'search', visibility: 'public' })] });
  expect(await registerDestination({ kind: 'tool', id: 'search', visibility: 'public' }, 'k-2'))
    .toEqual({ kind: 'saved', data: dest({ kind: 'tool', id: 'search', visibility: 'public' }) });
  expect(writes(saved)).toEqual([{ method: 'PUT', path: '/v1/context/destinations', key: 'k-2', ifMatch: null, ifNoneMatch: null,
    body: JSON.stringify({ kind: 'tool', id: 'search', visibility: 'public' }) }]);
  api({ put: [409, error] });
  const raced = await registerDestination({ kind: 'tool', id: 'search', visibility: 'public' }, 'k-3');
  expect(raced).toEqual({ kind: 'changed' });
  const notice = render(<DestinationNotice result={raced} onReload={noop} />);
  expect(notice).toContain(DESTINATION_CHANGED_TEXT);
  expect(notice).toContain('>Reload</button>');
  expect(notice).not.toContain('internal detail text');
});

test('the same body saved at another version uses another write key', async () => {
  const calls = api({ put: [412, { ...error, details: ['acl_version_conflict'] }] });
  const slots: unknown[] = [];
  for (const version of [2, 2]) await save(slots, { sourceId: SOURCE, initial: acl({ version }) });
  reload(slots, { sourceId: SOURCE, initial: acl({ version: 3 }) });
  await save(slots, { sourceId: SOURCE, initial: acl({ version: 3 }) });
  const [first, repeated, newer] = writes(calls);
  expect(writes(calls).map(call => call.ifMatch)).toEqual(['"2"', '"2"', '"3"']);
  expect(new Set(writes(calls).map(call => call.body)).size).toBe(1);
  expect(repeated!.key).toBe(first!.key);
  expect(newer!.key).not.toBe(first!.key);
});

test('a reload to a newer version starts the editor again', async () => {
  // React keeps state while the key stays the same and starts afresh when it changes; the map does the same.
  const mounted = new Map<string | null, unknown[]>();
  const open = async () => {
    const element = find(await SourceAclPage({ params: Promise.resolve({ id: SOURCE }) }), AclEditor)!;
    const slots = mounted.get(element.key) ?? [];
    mounted.set(element.key, slots);
    return { slots, props: element.props as Parameters<typeof AclEditor>[0] };
  };
  api({ put: [412, { ...error, details: ['acl_version_conflict'] }] });
  const stale = await open();
  await save(stale.slots, stale.props);
  expect(find(editor(stale.slots, stale.props), AclNotice)).toBeDefined();
  api({ get: acl({ version: 3, allow_purposes: ['billing'], injection_threshold: 40 }) });
  const latest = await open();
  expect(find(editor(latest.slots, latest.props), Form)!.key, 'the input is kept until Reload').toBe('2');
  reload(latest.slots, latest.props);
  const tree = editor(latest.slots, latest.props);
  expect(find(tree, AclNotice)).toBeUndefined();
  const defaults = Object.fromEntries(elements(tree).filter(element => element.type === TextField).map(element => [element.props.name, element.props.defaultValue]));
  expect(defaults).toMatchObject({ allow_purposes: 'billing', injection_threshold: '40' });
});

test('a saved access list keeps its notice when the refresh brings its new version', async () => {
  // React keeps state while the key stays the same and starts afresh when it changes; the map does the same.
  const mounted = new Map<string | null, unknown[]>();
  const open = async () => {
    const element = find(await SourceAclPage({ params: Promise.resolve({ id: SOURCE }) }), AclEditor)!;
    const slots = mounted.get(element.key) ?? [];
    mounted.set(element.key, slots);
    return { slots, props: element.props as Parameters<typeof AclEditor>[0] };
  };
  api({ put: [200, acl({ version: 3 })] });
  const stale = await open();
  await save(stale.slots, stale.props, 'saved');
  api({ get: acl({ version: 3 }) });
  const latest = await open();
  const tree = editor(latest.slots, latest.props);
  expect(find(tree, AclNotice)?.props.result).toMatchObject({ kind: 'saved' });
  expect(render(find(tree, AclNotice)!)).toContain(ACL_SAVED_TEXT);
  expect(find(tree, Form)!.key).toBe('3');
});

test('a confirm sends the version the form was filled at', async () => {
  const calls = api({ put: [412, { ...error, details: ['acl_version_conflict'] }] });
  const slots: unknown[] = [];
  const values = new Map(Object.entries(BODY).map(([name, value]) => [name, Array.isArray(value) ? value.join('\n') : String(value)]));
  vi.stubGlobal('FormData', class { constructor() { return values; } });
  find(editor(slots, { sourceId: SOURCE, initial: acl({ version: 2 }) }), Form)!.props.onSubmit({ preventDefault: noop, currentTarget: {} });
  // The refresh brings version 3 while the dialog is open.
  find(editor(slots, { sourceId: SOURCE, initial: acl({ version: 3 }) }), ConfirmDialog)!.props.onConfirm();
  await vi.waitFor(() => expect(slots).toContainEqual({ kind: 'changed' }));
  expect(writes(calls).map(call => call.ifMatch)).toEqual(['"2"']);
  expect(find(editor(slots, { sourceId: SOURCE, initial: acl({ version: 3 }) }), AclNotice)?.props.result).toEqual({ kind: 'changed' });
});

test('source access lists page by cursor and link to each list', async () => {
  const calls = api({ sources: [acl(), acl({ source_id: uuid(9002), allow_principals: [PRINCIPAL, uuid(2)] })], next: uuid(9002) });
  const html = await list();
  expect(paths(calls)).toEqual(['/v1/context/sources']);
  expect(html).toContain(`<a href="/govern/context/sources/${SOURCE}"><code class="ag-code">${SOURCE}</code></a>`);
  expect(html).toContain('aria-current="page">Sources</a>');
  expect(html).toContain(`href="/govern/context?cursor=${uuid(9002)}"`);
  expect(html).toContain('<td>Deny the retrieval at 70</td>');
  expect(html).toContain('Add an access list');
  expect(html).toContain('name="source_id"');
  expect(html).toContain('Only a source without an access list. To change one, open it from the table above.');
  expect(html).toMatch(/<input(?=[^>]* name="injection_threshold")(?=[^>]* value="70")[^>]*>/);
  const paged = api();
  await list({ cursor: SOURCE });
  expect(paths(paged)).toEqual([`/v1/context/sources?cursor=${SOURCE}`]);
  api({ sources: [acl(), { source_id: SOURCE }] });
  const broken = await list();
  expect(broken).toContain('Something went wrong');
  expect(broken).not.toContain(`/govern/context/sources/${SOURCE}`);
  api({ readStatus: 403 });
  const denied = await list();
  expect(denied).toContain('<code class="ag-code">agent.manage</code>');
  expect(denied).not.toContain('internal detail text');
});

test('with agp.context off the deep link renders not found and makes no read', async () => {
  for (const page of [list, detail]) {
    const off = api({ packs: ['agp.core'] });
    expect(await page()).toContain('Not found');
    expect(paths(off)).toEqual([]);
    const auditor = api({ capabilities: ['audit.read', 'directory.read'] });
    const denied = await page();
    expect(denied).toContain('You do not have permission');
    expect(denied).toContain('<code class="ag-code">agent.manage</code>');
    expect(paths(auditor)).toEqual([]);
  }
  api({ readStatus: 404 });
  expect(await detail()).toContain('Not found');
});

const add = { sourceId: null, initial: null };
const edit = (version: number, overrides: Partial<AclView> = {}) => ({ sourceId: SOURCE, initial: acl({ version, ...overrides }) });
const ADD = { ...BODY, source_id: SOURCE };

test('adding an access list never replaces one and links to the list that is there', async () => {
  const calls = api({ put: [412, { ...error, details: ['acl_exists'] }] });
  const slots: unknown[] = [];
  await save(slots, add, 'exists', ADD);
  expect(writes(calls).map(call => [call.path, call.ifMatch, call.ifNoneMatch])).toEqual([[`/v1/context/sources/${SOURCE}/acl`, null, '*']]);
  const shown = html(slots, add);
  expect(shown).toContain('This source already has an access list. Open that list to change it.');
  expect(shown).toContain(`<a href="/govern/context/sources/${SOURCE}">Open the access list</a>`);
  expect(shown).not.toContain('Someone else');
  expect(shown).not.toContain('>Reload</button>');
  const edited = api({ put: [412, { ...error, details: ['acl_version_conflict'] }] });
  await saveAcl(SOURCE, BODY, 3, 'k-1');
  expect(writes(edited).map(call => [call.ifMatch, call.ifNoneMatch]), 'the two headers never go together').toEqual([['"3"', null]]);
});

test('an add whose answer was lost is sent again as the same write', async () => {
  const calls = api({ put: 'network' });
  const slots: unknown[] = [];
  await save(slots, add, 'failed', ADD);
  expect(html(slots, add)).toContain('No answer came back, so the list may have been added. Save again to send the same request: it cannot add a second list or replace one.');
  api({ put: [200, acl({ version: 1 })] });
  const again = api({ put: [200, acl({ version: 1 })] });
  await save(slots, add, 'saved', ADD);
  const keys = [...writes(calls), ...writes(again)].map(call => call.key);
  expect(keys).toHaveLength(3);
  expect(new Set(keys).size).toBe(1);
  expect(html(slots, add)).toContain(ACL_SAVED_TEXT);
  expect(find(editor(slots, add), Form)!.key, 'the add form starts empty again').toBe(`new ${SOURCE}`);
  const next = api({ put: [412, { ...error, details: ['acl_exists'] }] });
  await save(slots, add, 'exists', ADD);
  expect(writes(next)[0]!.key, 'a saved add is over, so the same input is a new write').not.toBe(keys[0]);
});

test('a refresh keeps what was typed and says the list has changed', () => {
  const slots: unknown[] = [];
  type(slots, edit(2));
  const tree = editor(slots, edit(3, { allow_purposes: ['billing'] }));
  expect(find(tree, Form)!.key).toBe('2');
  expect(html(slots, edit(3))).toContain('This access list has changed since you opened it. Your input is kept here. Reload to see the latest version, then make your change again.');
  find(tree, Button)!.props.onClick();
  const latest = editor(slots, edit(3, { allow_purposes: ['billing'] }));
  expect(find(latest, Form)!.key).toBe('3');
  expect(find(latest, Toast)).toBeUndefined();
  expect(find(editor([], edit(3)), Form)!.key, 'nothing typed follows the page').toBe('3');
  const untouched: unknown[] = [];
  editor(untouched, edit(2));
  expect(find(editor(untouched, edit(3)), Form)!.key).toBe('3');
});

test('a save whose answer was lost shows as saved once the refresh brings it', async () => {
  api({ put: 'network' });
  const slots: unknown[] = [];
  await save(slots, edit(2), 'failed');
  expect(html(slots, edit(2))).toContain('It may not have been saved. Reload to check before you try again.');
  expect(html(slots, edit(2))).toContain('>Reload</button>');
  editor(slots, edit(3));
  expect(html(slots, edit(3))).toContain(ACL_SAVED_TEXT);
  expect(html(slots, edit(3))).not.toContain('It may not have been saved');
  expect(find(editor(slots, edit(3)), Form)!.key).toBe('3');
  const other: unknown[] = [];
  await save(other, edit(2), 'failed');
  editor(other, edit(3, { allow_purposes: ['billing'] }));
  const shown = html(other, edit(3, { allow_purposes: ['billing'] }));
  expect(shown, 'the list another person saved is not this save').not.toContain(ACL_SAVED_TEXT);
  expect(shown).toContain('This access list has changed since you opened it.');
  expect(shown).not.toContain('It may not have been saved');
});

test('a saved notice goes once a later version is stored', async () => {
  api({ put: [200, acl({ version: 3 })] });
  const slots: unknown[] = [];
  await save(slots, edit(2), 'saved');
  expect(html(slots, edit(2)), 'before the refresh').toContain(ACL_SAVED_TEXT);
  expect(find(editor(slots, edit(2)), Form)!.key, 'the next save is based on the version just saved').toBe('3');
  expect(html(slots, edit(3))).toContain(ACL_SAVED_TEXT);
  expect(html(slots, edit(4))).toBe('');
});

test('a saved answer that does not read asks to check', async () => {
  api({ put: [200, { version: 3 }] });
  expect(await saveAcl(SOURCE, BODY, 2, 'k-1')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
});

test('the source page names the principals it can and shows the id for the rest', async () => {
  const [person, machine, login, unknown] = [1, 2, 3, 4].map(uuid);
  const get = acl({ allow_principals: [person, machine, login, unknown] });
  const names: Record<string, [number, unknown]> = {
    '/v1/principals': [200, { items: [{ principal_id: person, user_name: 'ada', display_name: 'Ada Reed' }, { principal_id: login, user_name: 'sam.lee', display_name: 'sam.lee' }], next_cursor: null }],
    '/v1/agents': [200, { items: [{ id: machine, name: 'Billing bot' }] }],
  };
  const calls = api({ get, names, capabilities: ['agent.manage', 'directory.read'] });
  const page = await detail();
  expect(page).toContain('<li>Ada Reed <');
  expect(page).toContain('<li>Billing bot <');
  for (const id of [person, machine, login, unknown]) expect(page).toContain(`<code class="ag-code">${id}</code>`);
  expect(page).not.toContain('sam.lee');
  expect(paths(calls)).toEqual([`/v1/context/sources/${SOURCE}/acl`, '/v1/principals?limit=200', '/v1/agents']);
  const plain = api({ get, names });
  expect(await detail()).not.toContain('Ada Reed');
  expect(paths(plain), 'no directory read without the capability').toEqual([`/v1/context/sources/${SOURCE}/acl`, '/v1/agents']);
  api({ get, capabilities: ['agent.manage', 'directory.read'] });
  expect(await detail(), 'names that cannot be read leave the page whole').toContain('Edit this access list');
  const closed = api({ get, names, packs: ['agp.context'], capabilities: ['agent.manage', 'directory.read'] });
  expect(await detail()).toContain('<li>Ada Reed <');
  expect(paths(closed), 'no agent read while Agents is closed').toEqual([`/v1/context/sources/${SOURCE}/acl`, '/v1/principals?limit=200']);
});

test('input typed after a lost save is kept when the refresh shows that the save landed', async () => {
  api({ put: 'network' });
  const slots: unknown[] = [];
  await save(slots, edit(2), 'failed');
  type(slots, edit(2));
  editor(slots, edit(3));
  expect(find(editor(slots, edit(3)), Form)!.key, 'the form is not filled again').toBe('2');
  const shown = html(slots, edit(3));
  expect(shown).toContain('This access list has changed since you opened it. Your input is kept here.');
  expect(shown).not.toContain(ACL_SAVED_TEXT);
});

test('a reload that shows a lost save did not land takes its notice away and keeps the input', async () => {
  api({ put: 'network' });
  const slots: unknown[] = [];
  const opened = edit(2);
  await save(slots, opened, 'failed');
  editor(slots, edit(2));
  expect(html(slots, edit(2)), 'a refresh nobody asked for leaves it').toContain('It may not have been saved.');
  reload(slots, opened);
  editor(slots, opened);
  expect(html(slots, opened), 'the page has not answered yet').toContain('It may not have been saved.');
  const again = edit(2);
  editor(slots, again);
  expect(html(slots, again)).toBe('');
  expect(find(editor(slots, again), Form)!.key).toBe('2');
  const landed: unknown[] = [];
  await save(landed, opened, 'failed');
  reload(landed, opened);
  editor(landed, edit(3));
  expect(html(landed, edit(3)), 'a save that landed says so').toContain(ACL_SAVED_TEXT);
});
