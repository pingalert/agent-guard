import { readFileSync } from 'node:fs';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import DelegationsPage from '../../app/(console)/govern/delegations/page';
import DelegationPage from '../../app/(console)/govern/delegations/[id]/page';
import NewDelegationPage from '../../app/(console)/govern/delegations/new/page';
import { CreatePeerCall, CreatePeerCallView, PeerCallNotice } from '../../areas/govern/CreatePeerCall';
import {
  ALREADY_REVOKED_TEXT, ENVIRONMENTS, GRANT_LIMIT_TEXT, GRANT_REFUSED_TEXT, GRANT_RETRY_TEXT, LIMIT_TEXT, PEER_CALL_EXPIRY_MS,
  PEER_CALL_PRECONDITION_TEXT, PEER_CALL_REFUSED_TEXT, PEER_CALL_RETRY_TEXT, PROBLEM_TEXT, REVOKED_TEXT, SCOPED_REFUSED_TEXT, SCOPED_REVOKE_TEXT,
  type DelegationView, delegationMode, grantProblems, mayCreatePeerCall,
} from '../../areas/govern/delegations';
import { GrantNotice, NewDelegation, NewDelegationView } from '../../areas/govern/NewDelegation';
import { RevokeDelegation, RevokeDelegationView, RevokeNotice } from '../../areas/govern/RevokeDelegation';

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
const OTHER_PERSON = '0190a000-0000-7000-8000-0000000000ff';
const SPONSOR = '0190a000-0000-7000-8000-0000000000aa';
const BILLING = '0190a000-0000-7000-8000-000000000001';
const LEDGER = '0190a000-0000-7000-8000-000000000002';
const FOUND = '0190a000-0000-7000-8000-000000000003';
const DAY = 86_400_000;
const past = '2020-01-01T00:00:00Z';
const future = '2099-01-01T00:00:00Z';
const ADMIN = ['agent.manage', 'delegation.grant', 'delegation.revoke', 'a2a.grant', 'directory.read'];
const OPERATOR = ['agent.manage', 'delegation.grant', 'delegation.revoke', 'a2a.grant', 'kill.recover.make'];
const OWNER = ['agent.manage', 'a2a.grant', 'directory.read', 'policy.draft'];
const AUDITOR = ['audit.read', 'directory.read'];
const PACKS = ['agp.core', 'agp.identity', 'agp.a2a', 'exec.temporal'];
const error = { code: 'X', message: 'internal detail text', request_id: '', details: [] };

function dl(overrides: Partial<DelegationView> = {}): DelegationView {
  return { id: 'd-1', tenant_id: 't', grantor_principal_id: ME, grantee_principal_id: BILLING, capabilities: ['github.pr.merge', 'tickets.read'],
    environments: ['staging', 'prod-saas'], not_before: past, expires_at: future, chain_depth: 1, sponsor_principal_id: SPONSOR, state: 'active',
    created_at: past, sponsor_status: 'ok', ...overrides };
}
const AGENTS = [{ id: BILLING, name: 'Billing bot', sponsor_principal_id: SPONSOR, origin: 'hosted', attachment_mode: 'hosted' },
  { id: LEDGER, name: 'Ledger bot', sponsor_principal_id: SPONSOR, origin: 'hosted', attachment_mode: 'hosted' },
  { id: FOUND, name: 'Found bot', sponsor_principal_id: SPONSOR, origin: 'discovered', attachment_mode: 'discovered' }];
type Call = { method: string; path: string; key: string | null; body: unknown };
type Answer = 'network' | [number, unknown];
function api(opts: { capabilities?: string[]; role?: string; packs?: string[]; items?: unknown; get?: unknown; readStatus?: number;
  effective?: unknown; effectiveStatus?: number; post?: Record<string, Answer> } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, key: new Headers(init.headers).get('Idempotency-Key'), body: init.body });
    if (pathname === '/auth/session') return Response.json({ principal_id: ME, tenant_id: 't', role: opts.role ?? 'admin', display_name: 'Person',
      capabilities: opts.capabilities ?? ADMIN, idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? PACKS).map(pack_id => ({ pack_id, enabled: true })) });
    if (method === 'POST') {
      const answer = opts.post?.[pathname] ?? [201, dl({ id: 'd-new' })];
      if (answer === 'network') throw new TypeError('network down');
      return Response.json(answer[1], { status: answer[0] });
    }
    if (pathname === '/v1/agents') return Response.json({ items: AGENTS });
    if (pathname === '/v1/rbac/effective') {
      return Response.json(opts.effective ?? { actions: [{ action: 'delegation.revoke', decision: 'allow' }] }, { status: opts.effectiveStatus ?? 200 });
    }
    if (opts.readStatus) return Response.json(error, { status: opts.readStatus });
    if (pathname === '/v1/delegations') return Response.json({ items: opts.items ?? [dl()] });
    return Response.json(opts.get ?? dl());
  });
  return calls;
}
const paths = (calls: Call[]) => calls.map(call => call.path).filter(path => path.startsWith('/v1/')).sort();
const posts = (calls: Call[]) => calls.filter(call => call.method === 'POST');
const list = async (query: Record<string, string | string[]> = {}) => render(await DelegationsPage({ searchParams: Promise.resolve(query) }));
const detail = async (id = 'd-1') => render(await DelegationPage({ params: Promise.resolve({ id }) }));
const newPage = async () => render(await NewDelegationPage());
const tick = () => new Promise(resolve => setTimeout(resolve, 0));
const scoped = { actions: [{ action: 'delegation.revoke', decision: 'scoped' }] };
const target = { id: 'd-1', grantee: 'Billing bot', capabilities: ['github.pr.merge', 'tickets.read'] };
const grantees = [{ id: BILLING, name: 'Billing bot', sponsor: SPONSOR }];
const local = (ms: number) => new Date(ms).toISOString().slice(0, 16);
function revoker(mode: 'any' | 'scoped') {
  hooks.index = 0;
  return RevokeDelegation({ target, mode }).props as Parameters<typeof RevokeDelegationView>[0];
}
function form() {
  hooks.index = 0;
  return NewDelegation({ grantor: ME, grantees }).props as Parameters<typeof NewDelegationView>[0];
}
const source = { id: 'd-1', callerId: BILLING, callerName: 'Billing bot', capabilities: ['github.pr.merge', 'tickets.read'], environments: ['staging', 'prod-saas'] };
const callees = [{ value: LEDGER, label: 'Ledger bot' }];
function peer() {
  hooks.index = 0;
  return CreatePeerCall({ source, callees }).props as Parameters<typeof CreatePeerCallView>[0];
}

test('an agent-owner sees Revoke with its note and the 403 copy', async () => {
  expect(delegationMode({ capabilities: OWNER }, [{ action: 'delegation.revoke', decision: 'scoped' }])).toBe('scoped');
  expect(delegationMode({ capabilities: OWNER }, [])).toBe('none');
  expect(delegationMode({ capabilities: OWNER }, null)).toBe('none');
  expect(delegationMode({ capabilities: ADMIN }, null)).toBe('any');
  expect(delegationMode({ capabilities: [] }, [{ action: 'delegation.revoke', decision: 'allow' }])).toBe('any');
  api({ capabilities: OWNER, role: 'agent-owner', effective: scoped });
  const owner = await detail();
  expect(owner).toContain('>Revoke</button>');
  expect(owner).toContain(SCOPED_REVOKE_TEXT);
  api();
  const admin = await detail();
  expect(admin).toContain('>Revoke</button>');
  expect(admin).not.toContain(SCOPED_REVOKE_TEXT);
  for (const effective of [{ actions: [] }, { actions: [{ action: 'delegation.revoke', decision: 'deny' }] }]) {
    api({ capabilities: OWNER, role: 'agent-owner', effective });
    expect(await detail()).not.toContain('>Revoke</button>');
  }
  api({ capabilities: OWNER, role: 'agent-owner', effectiveStatus: 503 });
  expect(await detail(), 'no explanation falls back to the session').not.toContain('>Revoke</button>');
  const calls = api({ capabilities: OWNER, role: 'agent-owner', post: { '/v1/delegations/d-1/revoke': [403, error] } });
  hooks.slots = [];
  revoker('scoped').onAsk();
  revoker('scoped').onConfirm();
  await tick();
  expect(posts(calls).map(call => call.path)).toEqual(['/v1/delegations/d-1/revoke']);
  const refused = revoker('scoped').state.result!;
  expect(refused).toEqual({ kind: 'failed', outcome: { kind: 'forbidden' } });
  const html = render(<RevokeNotice id="d-1" mode="scoped" result={refused} />);
  expect(html).toContain(SCOPED_REFUSED_TEXT);
  expect(html).not.toContain('internal detail text');
  expect(render(<RevokeNotice id="d-1" mode="any" result={refused} />)).toContain('<code class="ag-code">delegation.revoke</code>');
  expect(hooks.refresh).not.toHaveBeenCalled();
});

test('an agent-owner sees no New delegation', async () => {
  api({ capabilities: OWNER, role: 'agent-owner' });
  const owner = await list();
  expect(owner).toContain('Billing bot');
  expect(owner).not.toContain('href="/govern/delegations/new"');
  expect(owner).not.toContain('>Revoke</button>');
  api();
  expect(await list()).toContain('<a class="ag-button ag-button-primary" href="/govern/delegations/new">New delegation</a>');
  const calls = api({ capabilities: OWNER, role: 'agent-owner' });
  const denied = await newPage();
  expect(denied).toContain('<code class="ag-code">delegation.grant</code>');
  expect(paths(calls)).toEqual([]);
  api();
  const html = await newPage();
  expect(html).toContain('<h1>New delegation</h1>');
  expect(html).toContain(`<option value="${BILLING}">Billing bot</option>`);
  for (const environment of ENVIRONMENTS) expect(html).toContain(`value="${environment}"`);
  expect(html).not.toContain('value="airgap"');
});

test('a grant longer than 366 days or ending before it starts is refused before any request', async () => {
  const NOW = new Date('2027-01-01T00:00:00Z');
  const ok = { grantee: BILLING, capabilities: 'github.pr.merge, tickets.read', environments: ['staging'], expiresAt: '2027-02-01T00:00' };
  expect(grantProblems(ok, NOW)).toEqual([]);
  expect(grantProblems({ ...ok, notBefore: '2027-03-01T00:00', expiresAt: '2028-03-01T00:00' }, NOW), '366 days').toEqual([]);
  expect(grantProblems({ ...ok, notBefore: '2027-03-01T00:00', expiresAt: '2028-03-01T00:01' }, NOW), 'longer').toEqual(['window']);
  expect(grantProblems({ ...ok, expiresAt: '2028-01-02T00:01' }, NOW), 'from now').toEqual(['window']);
  expect(grantProblems({ ...ok, notBefore: '2027-03-01T00:00', expiresAt: '2027-02-28T23:59' }, NOW), 'before it starts').toEqual(['window']);
  expect(grantProblems({ ...ok, notBefore: '2027-03-01T00:00', expiresAt: '2027-03-01T00:00' }, NOW), 'when it starts').toEqual(['window']);
  expect(grantProblems({ ...ok, expiresAt: '2026-12-31T23:59' }, NOW), 'in the past').toEqual(['window']);
  for (const expiresAt of ['', 'soon', '2027-02-30T00:00']) expect(grantProblems({ ...ok, expiresAt }, NOW), expiresAt).toEqual(['window']);
  expect(grantProblems({ ...ok, notBefore: 'later' }, NOW)).toEqual(['window']);
  for (const capabilities of ['', 'merge', 'GitHub.merge', 'a.b a.b', Array.from({ length: 65 }, (_, n) => `tool.n${n}`).join(' ')]) {
    expect(grantProblems({ ...ok, capabilities }, NOW), capabilities.slice(0, 20)).toEqual(['capabilities']);
  }
  expect(grantProblems({ ...ok, capabilities: Array.from({ length: 64 }, (_, n) => `tool.n${n}`).join(',') }, NOW)).toEqual([]);
  for (const environments of [[], ['airgap'], ['prod']]) expect(grantProblems({ ...ok, environments }, NOW)).toEqual(['environments']);
  expect(grantProblems({ ...ok, grantee: '' }, NOW)).toEqual(['grantee']);
  const calls = api();
  hooks.slots = [];
  const starts = Date.now() + DAY;
  form().onField('grantee', BILLING);
  form().onField('capabilities', 'github.pr.merge');
  form().onToggle('staging');
  form().onField('notBefore', local(starts));
  form().onField('expiresAt', local(starts + 367 * DAY));
  form().onGrant();
  expect(form().state.problems).toEqual(['window']);
  expect(form().state.asking).toBe(false);
  expect(render(<NewDelegationView {...form()} />)).toContain(PROBLEM_TEXT.window);
  form().onField('expiresAt', local(starts - 60_000));
  form().onGrant();
  form().onConfirm();
  await tick();
  expect(form().state.problems).toEqual(['window']);
  expect(posts(calls)).toEqual([]);
});

test('create sends the session as grantor and reuses its key on retry', async () => {
  let calls = api({ post: { '/v1/delegations': 'network' } });
  hooks.slots = [];
  const ends = local(Date.now() + 30 * DAY);
  form().onField('grantee', BILLING);
  form().onField('capabilities', 'github.pr.merge, tickets.read');
  form().onToggle('prod-saas');
  form().onToggle('staging');
  form().onField('expiresAt', ends);
  form().onGrant();
  expect(form().state.asking).toBe(true);
  expect(render(<NewDelegationView {...form()} />)).toContain('Delegation to <strong>Billing bot: github.pr.merge, tickets.read</strong>');
  form().onConfirm();
  await tick();
  form().onGrant();
  form().onConfirm();
  await tick();
  const sent = posts(calls);
  expect(sent).toHaveLength(4);
  const key = sent[0].key;
  expect(key).toMatch(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i);
  for (const call of sent) expect(call.key).toBe(key);
  expect(JSON.parse(String(sent[0].body))).toEqual({ grantor_principal_id: ME, grantee_principal_id: BILLING,
    capabilities: ['github.pr.merge', 'tickets.read'], environments: ['staging', 'prod-saas'], expires_at: `${ends}:00Z`, sponsor_principal_id: SPONSOR });
  expect(render(<GrantNotice result={form().state.result!} />)).toContain(GRANT_RETRY_TEXT);
  calls = api();
  form().onGrant();
  form().onConfirm();
  await tick();
  expect(posts(calls).map(call => call.key)).toEqual([key]);
  expect(hooks.push).toHaveBeenCalledWith('/govern/delegations/d-new');
  calls = api({ post: { '/v1/delegations': [400, error] } });
  form().onToggle('ci');
  form().onGrant();
  form().onConfirm();
  await tick();
  expect(posts(calls)[0].key).not.toBe(key);
  expect(JSON.parse(String(posts(calls)[0].body)).environments).toEqual(['ci', 'staging', 'prod-saas']);
  expect(render(<GrantNotice result={form().state.result!} />)).toContain(GRANT_REFUSED_TEXT);
  api({ post: { '/v1/delegations': [429, error] } });
  form().onGrant();
  form().onConfirm();
  await tick();
  const limited = render(<GrantNotice result={form().state.result!} />);
  expect(limited).toContain(GRANT_LIMIT_TEXT);
  expect(limited).not.toContain('internal detail text');
});

test('create peer call shows only to the grantor of the delegation with a2a.grant and agp.a2a on', async () => {
  const NOW = new Date('2030-01-01T00:00:00Z');
  const who = (capabilities: string[], principalId = ME) => ({ principalId, tenantId: 't', displayName: 'P', role: 'admin', bootstrapAdmin: false,
    groups: [], idleExpiresAt: '', absoluteExpiresAt: '', capabilities });
  expect(mayCreatePeerCall(who(ADMIN), dl(), PACKS, NOW)).toBe(true);
  expect(mayCreatePeerCall(who(ADMIN, OTHER_PERSON), dl(), PACKS, NOW), 'not the grantor').toBe(false);
  expect(mayCreatePeerCall(who(['agent.manage', 'delegation.grant']), dl(), PACKS, NOW), 'no a2a.grant').toBe(false);
  expect(mayCreatePeerCall(who(ADMIN), dl(), ['agp.identity'], NOW), 'agp.a2a off').toBe(false);
  expect(mayCreatePeerCall(who(ADMIN), dl({ state: 'revoked' }), PACKS, NOW), 'revoked').toBe(false);
  expect(mayCreatePeerCall(who(ADMIN), dl({ expires_at: '2030-01-01T00:00:00Z' }), PACKS, NOW), 'expired').toBe(false);
  expect(mayCreatePeerCall(who(ADMIN), dl({ not_before: '2030-01-01T00:00:01Z' }), PACKS, NOW), 'not yet in force').toBe(false);
  api();
  const html = await detail();
  expect(html).toContain('<h3>Create a peer call</h3>');
  expect(html).toContain('>Create peer call</button>');
  expect(html).toContain(`<option value="${LEDGER}">Ledger bot</option>`);
  expect(html).not.toContain(`<option value="${BILLING}">`);
  expect(html).not.toContain(`<option value="${FOUND}">`);
  expect(html).toContain('<option value="tickets.read">tickets.read</option>');
  expect(html).toContain('<option value="prod-write">Production write</option>');
  for (const opts of [{ get: dl({ grantor_principal_id: OTHER_PERSON }) }, { capabilities: ['agent.manage', 'delegation.grant', 'delegation.revoke'] },
    { packs: ['agp.core', 'agp.identity', 'exec.temporal'] }, { get: dl({ state: 'revoked' }) }, { get: dl({ expires_at: past }) },
    { get: dl({ not_before: future }) }]) {
    api(opts);
    expect(await detail(), JSON.stringify(opts)).not.toContain('Create a peer call');
  }
});

test('an auditor deep link renders PermissionDenied naming agent.manage and makes no read', async () => {
  for (const page of [() => list(), () => list({ view: 'break-glass' }), () => detail(), newPage]) {
    const calls = api({ capabilities: AUDITOR, role: 'auditor' });
    const html = await page();
    expect(html).toContain('You do not have permission');
    expect(html).toContain('<code class="ag-code">agent.manage</code>');
    expect(paths(calls)).toEqual([]);
    const off = api({ packs: ['agp.core', 'agp.a2a', 'exec.temporal'] });
    expect(await page()).toContain('Not found');
    expect(paths(off)).toEqual([]);
  }
  api({ readStatus: 403 });
  for (const html of [await list(), await detail()]) {
    expect(html).toContain('<code class="ag-code">agent.manage</code>');
    expect(html).not.toContain('internal detail text');
  }
});

test('delegations list newest first with the state filter and the sponsor badge', async () => {
  const items = [dl({ id: 'd-1' }), dl({ id: 'd-2', state: 'revoked' }), dl({ id: 'd-3', expires_at: past }),
    dl({ id: 'd-4', sponsor_status: 'orphan', grantee_principal_id: LEDGER })];
  const calls = api({ items });
  const html = await list();
  expect(paths(calls)).toEqual(['/v1/agents', '/v1/delegations']);
  expect(html.indexOf('/govern/delegations/d-4')).toBeLessThan(html.indexOf('/govern/delegations/d-1'));
  expect(html).toContain('<a href="/govern/delegations/d-4">Ledger bot</a>');
  expect(html).toContain('>No sponsor</span>');
  expect(html).toContain('>Sponsored</span>');
  expect(html).toContain('<td class="ag-cell-wrap">github.pr.merge, tickets.read</td>');
  expect(html).toContain('<a class="ag-rail-link" href="/govern/delegations" aria-current="page">Delegations</a>');
  for (const [state, shown] of [['active', ['d-1', 'd-4']], ['revoked', ['d-2']], ['expired', ['d-3']]] as const) {
    api({ items });
    const filtered = await list({ state });
    for (const id of ['d-1', 'd-2', 'd-3', 'd-4']) expect(filtered.includes(`/govern/delegations/${id}"`), `${state} ${id}`).toBe(shown.includes(id as never));
  }
  const many = Array.from({ length: 60 }, (_, n) => dl({ id: `d-${String(n + 1).padStart(3, '0')}` }));
  api({ items: many });
  const first = await list();
  expect(first).toContain('/govern/delegations/d-060"');
  expect(first).not.toContain('/govern/delegations/d-010"');
  expect(first).toContain('href="/govern/delegations?cursor=d-011"');
  api({ items: many });
  expect(await list({ cursor: 'd-011' })).toContain('/govern/delegations/d-010"');
  api({ items: Array.from({ length: 500 }, (_, n) => dl({ id: `d-${n}` })) });
  expect(await list()).toContain(LIMIT_TEXT);
  const queries: Record<string, string | string[]>[] = [{ state: 'paused' }, { state: ['active', 'revoked'] }, { view: 'other' }, { cursor: 'nope' }];
  for (const query of queries) {
    const bad = api({ items });
    expect(await list(query), JSON.stringify(query)).toContain('This list address is not valid');
    if (!('cursor' in query)) expect(paths(bad)).toEqual([]);
  }
  api({ items: [dl(), { id: 'broken' }] });
  const broken = await list();
  expect(broken).toContain('Something went wrong');
  expect(broken).not.toContain('/govern/delegations/d-1"');
});

test('revoke confirms naming the agent and its tools and reuses its key on retry', async () => {
  const noop = () => undefined;
  const view = (confirming: boolean) => render(<RevokeDelegationView target={target} mode="any" state={{ confirming, busy: false, result: null }}
    onAsk={noop} onConfirm={noop} onCancel={noop} />);
  expect(view(true)).toContain('Revoke this delegation?');
  expect(view(true)).toContain('Delegation to <strong>Billing bot: github.pr.merge, tickets.read</strong>');
  expect(view(false)).not.toContain('role="dialog"');
  const calls = api({ post: { '/v1/delegations/d-1/revoke': 'network' } });
  hooks.slots = [];
  for (let n = 0; n < 2; n += 1) {
    revoker('any').onAsk();
    revoker('any').onConfirm();
    await tick();
  }
  expect(posts(calls)).toHaveLength(4);
  for (const call of posts(calls)) expect(call).toStrictEqual({ method: 'POST', path: '/v1/delegations/d-1/revoke', key: posts(calls)[0].key, body: undefined });
  api({ post: { '/v1/delegations/d-1/revoke': [412, error] } });
  revoker('any').onAsk();
  revoker('any').onConfirm();
  await tick();
  expect(revoker('any').state.result).toEqual({ kind: 'already_revoked' });
  expect(render(<RevokeNotice id="d-1" mode="any" result={{ kind: 'already_revoked' }} />)).toContain(ALREADY_REVOKED_TEXT);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  expect(render(<RevokeNotice id="d-1" mode="any" result={{ kind: 'revoked' }} />)).toContain(REVOKED_TEXT);
  const revokedCalls = api({ get: dl({ state: 'revoked' }) });
  const revoked = await detail();
  expect(revoked).toContain('>Revoked</span>');
  expect(revoked).not.toContain('>Revoke</button>');
  expect(paths(revokedCalls)).not.toContain('/v1/rbac/effective');
});

test('peer call create sends the grantee as caller and holds its body and key until answered', async () => {
  expect(PEER_CALL_EXPIRY_MS).toEqual({ '15m': 900_000, '1h': 3_600_000, '4h': 14_400_000, '24h': 86_100_000 });
  let calls = api({ post: { '/v1/a2a/peer-calls': 'network' } });
  hooks.slots = [];
  peer().onCreate();
  expect(peer().state.missingCallee).toBe(true);
  expect(peer().state.asking).toBe(false);
  peer().onChoice('callee', LEDGER);
  peer().onChoice('tier', 'internal');
  peer().onChoice('expiry', '4h');
  peer().onCreate();
  expect(render(<CreatePeerCallView {...peer()} />)).toContain('Peer call <strong>Billing bot → Ledger bot: github.pr.merge</strong>');
  const before = Date.now();
  peer().onConfirm();
  await tick();
  peer().onCreate();
  peer().onConfirm();
  await tick();
  const sent = posts(calls);
  expect(sent).toHaveLength(4);
  for (const call of sent) {
    expect(call.key).toBe(sent[0].key);
    expect(call.body).toBe(sent[0].body);
  }
  const body = JSON.parse(String(sent[0].body));
  expect(body).toEqual({ caller_agent_id: BILLING, callee_agent_id: LEDGER, capability: 'github.pr.merge', environment: 'staging',
    trust_tier: 'internal', expires_at: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/) });
  const lasts = Date.parse(body.expires_at) - before;
  expect(lasts).toBeGreaterThan(4 * 3_600_000 - 2_000);
  expect(lasts).toBeLessThanOrEqual(4 * 3_600_000);
  expect(render(<PeerCallNotice sourceId="d-1" result={peer().state.result!} />)).toContain(PEER_CALL_RETRY_TEXT);
  for (const [status, text] of [[403, PEER_CALL_REFUSED_TEXT], [412, PEER_CALL_PRECONDITION_TEXT]] as const) {
    api({ post: { '/v1/a2a/peer-calls': [status, error] } });
    peer().onCreate();
    peer().onConfirm();
    await tick();
    const notice = render(<PeerCallNotice sourceId="d-1" result={peer().state.result!} />);
    expect(notice).toContain(text);
    expect(notice).not.toContain('internal detail text');
  }
  calls = api({ post: { '/v1/a2a/peer-calls': [201, { id: 'pc-1' }] } });
  peer().onCreate();
  peer().onConfirm();
  await tick();
  expect(posts(calls)).toHaveLength(1);
  expect(hooks.push).toHaveBeenCalledWith('/operate/peer-calls/pc-1');
  const sourceText = readFileSync(new URL('../../areas/govern/delegations.ts', import.meta.url), 'utf8');
  expect(sourceText.match(/^import .*lib\/session\/session.*$/gm)).toEqual(["import type { ConsoleSession } from '../../lib/session/session';"]);
  expect(sourceText).not.toContain('lib/api/request');
});
