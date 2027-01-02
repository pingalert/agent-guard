import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import DelegationsPage from '../../app/(console)/govern/delegations/page';
import RequestBreakGlassPage from '../../app/(console)/govern/delegations/break-glass/new/page';
import {
  GRANT_EXPIRY, GRANT_EXPIRY_MS, LIMIT_TEXT, MAKER_ONLY_TEXT, MAKER_REFUSED_TEXT, REQUEST_REFUSED_TEXT, REQUEST_RETRY_TEXT, breakGlassBody,
  breakGlassProblems, grantRows,
} from '../../areas/govern/break-glass';
import { RequestBreakGlass, RequestBreakGlassView, RequestNotice } from '../../areas/govern/RequestBreakGlass';
import type { ChangeRequestView } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0, refresh: vi.fn(), push: vi.fn() }));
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
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh, push: hooks.push }) }));
afterEach(() => {
  hooks.slots = null; hooks.refresh.mockClear(); hooks.push.mockClear();
  vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs();
});

const ME = '0190a000-0000-7000-8000-0000000000ee';
const BILLING = '0190a000-0000-7000-8000-000000000001';
const TOOL = '0190a000-0000-7000-8000-000000000009';
const HOUR = 3_600_000;
const past = '2020-01-01T00:00:00Z';
const future = '2099-01-01T00:00:00Z';
const ADMIN = ['agent.manage', 'delegation.grant', 'delegation.revoke', 'a2a.grant', 'directory.read', 'entitlement.manage'];
const OPERATOR = ['agent.manage', 'delegation.grant', 'delegation.revoke', 'a2a.grant', 'kill.recover.make'];
const PACKS = ['agp.core', 'agp.identity', 'agp.a2a', 'exec.temporal'];
const error = { code: 'X', message: 'internal detail text', request_id: '', details: [] };

function cr(id: string, overrides: Partial<ChangeRequestView> = {}, payload: Record<string, unknown> = {}): ChangeRequestView {
  return { id, tenant_id: 't', kind: 'break_glass', subject: `agent:${BILLING}`,
    payload: { target_type: 'agent', target_id: BILLING, reason: 'Incident 42', expires_at: future, ...payload }, payload_digest: 'd',
    maker_principal_id: 'op', maker_role: 'operator', checker_principal_id: null, checker_role: null, state: 'pending', execution_state: 'waiting',
    chain_reset: false, evidence_ref: null, evidence_sha256: null, created_at: past, expires_at: future, decided_at: null, executed_at: null,
    approver_principal_ids: [], approvals_required: 1, ...overrides };
}
const CHANGES = [cr('c-active', { state: 'approved', grant_expires_at: future, execution_state: 'recorded' }),
  cr('c-over', { state: 'approved', grant_expires_at: past, execution_state: 'recorded' }), cr('c-wait'),
  cr('c-lapsed', { expires_at: past }), cr('c-no', { state: 'rejected' }, { target_type: 'tool', target_id: TOOL }),
  cr('c-other', { kind: 'role_mapping' })];
type Call = { method: string; path: string; key: string | null; body: unknown };
function api(opts: { capabilities?: string[]; role?: string; packs?: string[]; changes?: unknown; changeStatus?: number; post?: 'network' | [number, unknown] } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, key: new Headers(init.headers).get('Idempotency-Key'), body: init.body });
    if (pathname === '/auth/session') return Response.json({ principal_id: ME, tenant_id: 't', role: opts.role ?? 'operator', display_name: 'Person',
      capabilities: opts.capabilities ?? OPERATOR, idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? PACKS).map(pack_id => ({ pack_id, enabled: true })) });
    if (method === 'POST') {
      const answer = opts.post ?? [201, cr('cr-1')];
      if (answer === 'network') throw new TypeError('network down');
      return Response.json(answer[1], { status: answer[0] });
    }
    if (pathname === '/v1/agents') return Response.json({ items: [{ id: BILLING, name: 'Billing bot', sponsor_principal_id: ME }] });
    if (pathname === '/v1/change-requests') return Response.json(opts.changes ?? { items: CHANGES }, { status: opts.changeStatus ?? 200 });
    return Response.json({ items: [] });
  });
  return calls;
}
const paths = (calls: Call[]) => calls.map(call => call.path).filter(path => path.startsWith('/v1/')).sort();
const posts = (calls: Call[]) => calls.filter(call => call.method === 'POST');
const tab = async (query: Record<string, string> = {}) => render(await DelegationsPage({ searchParams: Promise.resolve({ view: 'break-glass', ...query }) }));
const newPage = async () => render(await RequestBreakGlassPage());
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
function form() {
  hooks.index = 0;
  return RequestBreakGlass({ agents: [{ value: BILLING, label: 'Billing bot' }] }).props as Parameters<typeof RequestBreakGlassView>[0];
}
const section = (html: string, caption: string) => html.split('<div class="ag-table-wrap">').find(part => part.includes(caption)) ?? '';

test('break-glass rows split into active pending and ended by grant end', async () => {
  const NOW = new Date('2030-01-01T00:00:00Z');
  const groups = grantRows([...CHANGES, cr('c-new', { state: 'approved', grant_expires_at: '2030-01-01T00:00:01Z' }),
    cr('c-edge', { state: 'approved', grant_expires_at: '2030-01-01T00:00:00Z' })], NOW);
  expect(groups.active.map(row => row.id)).toEqual(['c-new', 'c-active']);
  expect(groups.pending.map(row => row.id)).toEqual(['c-wait']);
  expect(groups.ended.map(row => row.id)).toEqual(['c-edge', 'c-no', 'c-lapsed', 'c-over']);
  expect(groups.active[1]).toEqual({ id: 'c-active', state: 'approved', targetType: 'agent', targetId: BILLING, reason: 'Incident 42',
    makerPrincipalId: 'op', createdAt: past, grantEndsAt: future, requestedEnd: future });
  expect(groups.pending[0].grantEndsAt).toBeNull();
  expect(grantRows([cr('c-odd', {}, { target_type: 7, reason: null })], NOW).pending[0]).toMatchObject({ targetType: '', reason: '' });
  const calls = api();
  const html = await tab();
  expect(paths(calls)).toEqual(['/v1/change-requests?kind=break_glass']);
  expect(html).toContain('<a class="ag-rail-link" href="/govern/delegations?view=break-glass" aria-current="page">Break-glass grants</a>');
  expect(section(html, 'Active grants')).toContain('/govern/change-requests/c-active');
  expect(section(html, 'Active grants')).not.toContain('/govern/change-requests/c-over');
  expect(section(html, 'Waiting for approval')).toContain('/govern/change-requests/c-wait');
  const ended = section(html, '>Ended<');
  for (const id of ['c-over', 'c-lapsed', 'c-no']) expect(ended, id).toContain(`/govern/change-requests/${id}`);
  expect(ended).toContain('<a href="/govern/change-requests/c-no">Tool</a>');
  expect(html).not.toContain('c-other');
  expect(html).toContain('Incident 42');
  api({ changes: { items: [] } });
  const empty = await tab();
  for (const text of ['No active break-glass grants', 'No break-glass requests waiting', 'No ended break-glass grants']) expect(empty).toContain(text);
  api({ changes: { items: Array.from({ length: 200 }, (_, n) => cr(`c-${n}`)) } });
  expect(await tab()).toContain(LIMIT_TEXT);
  api({ changes: { items: [cr('c-1'), { id: 'broken' }] } });
  const broken = await tab();
  expect(broken).toContain('Something went wrong');
  expect(broken).not.toContain('/govern/change-requests/c-1');
  api({ changeStatus: 403, changes: error });
  expect(await tab()).toContain('<code class="ag-code">agent.manage</code>');
});

test('request shows only to an operator never retries and a licence refusal shows the feature-required state', async () => {
  api();
  expect(await tab()).toContain('<a class="ag-button ag-button-primary" href="/govern/delegations/break-glass/new">Request break-glass</a>');
  api({ capabilities: ADMIN, role: 'admin' });
  expect(await tab()).not.toContain('/govern/delegations/break-glass/new');
  const adminCalls = api({ capabilities: ADMIN, role: 'admin' });
  expect(await newPage()).toContain(MAKER_ONLY_TEXT);
  expect(paths(adminCalls)).toEqual([]);
  api();
  const page = await newPage();
  expect(page).toContain('<h1>Request break-glass access</h1>');
  expect(page).toContain(`<option value="${BILLING}">Billing bot</option>`);
  let calls = api({ post: 'network' });
  hooks.slots = [];
  form().onField('targetId', BILLING);
  form().onField('reason', '  Incident 42  ');
  form().onField('expiry', '4h');
  form().onRequest();
  expect(form().state.asking).toBe(true);
  form().onConfirm();
  await tick();
  expect(posts(calls)).toHaveLength(1);
  expect(render(<RequestNotice result={form().state.result!} />)).toContain(REQUEST_RETRY_TEXT);
  form().onRequest();
  form().onConfirm();
  await tick();
  const sent = posts(calls);
  expect(sent).toHaveLength(2);
  expect(sent[1].key).toBe(sent[0].key);
  expect(sent[1].body).toBe(sent[0].body);
  expect(sent[0].path).toBe('/v1/change-requests');
  calls = api({ post: [403, { ...error, details: ['feature:oversight.maker_checker'], reason_code: 'enterprise_licence_required' }] });
  form().onRequest();
  form().onConfirm();
  await tick();
  expect(posts(calls)).toHaveLength(1);
  const licence = render(<RequestNotice result={form().state.result!} />);
  expect(licence).toContain('Not included in your licence');
  expect(licence).toContain('<strong>Maker-checker change requests</strong>');
  expect(licence).not.toContain('internal detail text');
  api({ post: [403, { ...error, details: ['conflicting_roles'] }] });
  form().onRequest();
  form().onConfirm();
  await tick();
  expect(render(<RequestNotice result={form().state.result!} />)).toContain(MAKER_REFUSED_TEXT);
  api({ post: [400, error] });
  form().onRequest();
  form().onConfirm();
  await tick();
  expect(render(<RequestNotice result={form().state.result!} />)).toContain(REQUEST_REFUSED_TEXT);
  calls = api();
  form().onRequest();
  form().onConfirm();
  await tick();
  expect(posts(calls)).toHaveLength(1);
  expect(hooks.push).toHaveBeenCalledWith('/govern/change-requests/cr-1');
});

test('break-glass request sends the payload the API takes and refuses a bad one before any request', async () => {
  expect(GRANT_EXPIRY).toEqual(['1h', '4h', '24h', '3d', '7d']);
  expect(GRANT_EXPIRY_MS).toEqual({ '1h': HOUR, '4h': 4 * HOUR, '24h': 24 * HOUR, '3d': 72 * HOUR, '7d': 168 * HOUR - 300_000 });
  const ok = { targetType: 'agent_version', targetId: TOOL, reason: 'Incident 42', expiry: '24h' };
  expect(breakGlassProblems(ok)).toEqual([]);
  expect(breakGlassProblems({ ...ok, reason: 'x'.repeat(500) })).toEqual([]);
  for (const bad of [{ targetType: 'tenant' }, { targetType: 'tool' }, { targetId: '' }, { targetId: 'billing-bot' }, { targetId: TOOL.toUpperCase() }]) {
    expect(breakGlassProblems({ ...ok, ...bad }), JSON.stringify(bad)).toEqual(['target']);
  }
  for (const reason of ['', '   ', 'x'.repeat(501)]) expect(breakGlassProblems({ ...ok, reason }), `${reason.length}`).toEqual(['reason']);
  for (const expiry of ['', '2h', '8d']) expect(breakGlassProblems({ ...ok, expiry })).toEqual(['expiry']);
  const NOW = new Date('2030-01-01T00:00:00.700Z');
  expect(breakGlassBody({ ...ok, reason: '  Incident 42 ' }, NOW)).toEqual({ kind: 'break_glass',
    payload: { target_type: 'agent_version', target_id: TOOL, reason: 'Incident 42', expires_at: '2030-01-02T00:00:00Z' } });
  expect(breakGlassBody({ ...ok, expiry: '7d' }, NOW).payload.expires_at).toBe('2030-01-07T23:55:00Z');
  const calls = api();
  hooks.slots = [];
  form().onField('targetType', 'agent_version');
  expect(render(<RequestBreakGlassView {...form()} />)).toContain('Agent version ID');
  form().onField('targetId', 'not-an-id');
  form().onRequest();
  expect(form().state.problems).toEqual(['target', 'reason']);
  expect(form().state.asking).toBe(false);
  form().onConfirm();
  await tick();
  expect(posts(calls)).toEqual([]);
  form().onField('targetId', TOOL);
  form().onField('reason', 'Incident 42');
  form().onRequest();
  form().onConfirm();
  await tick();
  const body = JSON.parse(String(posts(calls)[0].body));
  expect(body).toEqual({ kind: 'break_glass', payload: { target_type: 'agent_version', target_id: TOOL, reason: 'Incident 42',
    expires_at: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/) } });
  form().onField('targetType', 'agent');
  expect(form().state.targetId).toBe('');
});

test('the request page and the tab say that an approved grant has no effect yet', async () => {
  const noEffect = '<p>An approved grant is recorded, but it does not change what the agent may do yet.</p>';
  api();
  expect(await newPage()).toContain('<p>A break-glass grant is meant to let an agent or an agent version past the controls that stop it, for a short time. '
    + `A change approver must approve the request.</p>${noEffect}`);
  for (const [role, capabilities] of [['operator', OPERATOR], ['admin', ADMIN]] as const) {
    for (const items of [CHANGES, []]) {
      api({ role, capabilities: [...capabilities], changes: { items } });
      expect(await tab(), role).toContain(`</nav>${noEffect}`);
    }
  }
});

test('the break-glass tab needs both change-request packs', async () => {
  for (const packs of [['agp.core', 'agp.identity', 'agp.a2a'], ['agp.core', 'agp.identity', 'agp.a2a', 'agp.policy']]) {
    api({ packs });
    expect(render(await DelegationsPage({ searchParams: Promise.resolve({}) }))).not.toContain('Break-glass grants');
    const calls = api({ packs });
    expect(await tab()).toContain('Not found');
    expect(await newPage()).toContain('Not found');
    expect(paths(calls)).toEqual([]);
  }
  const queries: Record<string, string>[] = [{ state: 'active' }, { cursor: 'c-1' }];
  for (const query of queries) {
    const calls = api();
    expect(await tab(query), JSON.stringify(query)).toContain('This list address is not valid');
    expect(paths(calls)).toEqual([]);
  }
});

test('a break-glass request is for an agent or a version and an older tool request still reads', async () => {
  api();
  const html = await newPage();
  expect(html).toContain('<option value="agent_version"');
  expect(html).not.toContain('<option value="tool"');
  expect(html).toContain('is meant to let an agent or an agent version past');
  hooks.slots = [];
  form().onField('targetType', 'agent_version');
  expect(render(<RequestBreakGlassView {...form()} />)).toContain('The ID of one version of an agent, not its version number.');
  hooks.slots = null;
  api({ changes: { items: [cr('c-tool', {}, { target_type: 'tool', target_id: TOOL })] } });
  const rows = await tab();
  expect(rows).toContain('Tool');
  expect(rows).toContain(TOOL);
});
