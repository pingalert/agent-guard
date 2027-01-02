import { readFileSync } from 'node:fs';
import { isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import PeerCallsPage from '../../app/(console)/operate/peer-calls/page';
import PeerCallPage from '../../app/(console)/operate/peer-calls/[id]/page';
import { ALREADY_REVOKED_TEXT, LIMIT_TEXT, REVOKED_TEXT, SUSPENDED_TEXT, peerCallState, revokePeerCall } from '../../areas/operate/peer-calls';
import { RevokeNotice, RevokePeerCall, RevokePeerCallView } from '../../areas/operate/RevokePeerCall';
import { DetailPanel } from '../../design';
import type { PeerCallView } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0, refresh: vi.fn() }));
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
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh }) }));
afterEach(() => {
  hooks.slots = null; hooks.refresh.mockClear();
  vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs();
});

const past = '2020-01-01T00:00:00Z';
const future = '2099-01-01T00:00:00Z';
function pc(overrides: Partial<PeerCallView> = {}): PeerCallView {
  return { id: 'p-1', tenant_id: 't', caller_agent_id: 'a-bill', callee_agent_id: 'a-ledger', root_principal_id: 'owner',
    capability: 'ledger.read', environment: 'local', trust_tier: 'internal', chain_depth: 1, state: 'active',
    created_at: past, expires_at: future, source_kind: 'delegation', source_id: 'd-1', ...overrides };
}
const coverage = { total: 1, enforce: 0, observe: 1, unknown: 0, enforce_percent: 0,
  items: [{ ...pc(), peer_call_id: 'p-1', mode: 'observe', coverage_percent: 80 }] };
const error = { code: 'X', message: 'internal detail text', request_id: '', details: [] };
type Call = { method: string; path: string; key: string | null; body: unknown };
function api(opts: { capabilities?: string[]; packs?: string[]; revoke?: 'network' | [number, unknown]; coverage?: unknown;
  coverageStatus?: number; readStatus?: number; items?: unknown; get?: unknown } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, key: new Headers(init.headers).get('Idempotency-Key'), body: init.body });
    if (pathname === '/auth/session') return Response.json({ principal_id: 'owner', tenant_id: 't', role: 'admin', display_name: 'Operator',
      capabilities: opts.capabilities ?? ['agent.manage', 'a2a.grant'], idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.core', 'agp.a2a']).map(pack_id => ({ pack_id, enabled: true })) });
    if (method === 'POST') {
      if (opts.revoke === 'network') throw new TypeError('network down');
      const [status, body] = opts.revoke ?? [200, pc({ state: 'revoked' })];
      return Response.json(body, { status });
    }
    if (pathname === '/v1/agents') return Response.json({ items: [{ id: 'a-bill', name: 'Billing bot' }, { id: 'a-ledger', name: 'Ledger bot' }] });
    if (pathname === '/v1/a2a/coverage') return Response.json(opts.coverage ?? coverage, { status: opts.coverageStatus ?? 200 });
    if (opts.readStatus) return Response.json(error, { status: opts.readStatus });
    if (pathname === '/v1/a2a/peer-calls') return Response.json({ items: opts.items ?? [pc()] });
    return Response.json(opts.get ?? pc());
  });
  return calls;
}
const paths = (calls: Call[]) => calls.map(call => call.path).filter(path => path.startsWith('/v1/')).sort();
const list = async (query: Record<string, string | string[]> = {}) => render(await PeerCallsPage({ searchParams: Promise.resolve(query) }));
const detail = async (id = 'p-1') => render(await PeerCallPage({ params: Promise.resolve({ id }) }));
const target = { id: 'p-1', caller: 'Billing bot', callee: 'Ledger bot', capability: 'ledger.read' };
function control(offered = true) {
  hooks.index = 0;
  return RevokePeerCall({ target, offered }).props as Parameters<typeof RevokePeerCallView>[0];
}
async function confirm() {
  control().onAsk();
  control().onConfirm();
  await new Promise(resolve => setTimeout(resolve, 0));
}

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  return [node, ...elements(node.props.children as ReactNode)];
}
const find = (node: ReactNode, type: unknown) => elements(node).find(element => element.type === type);

test('an active peer call past its expiry shows expired', async () => {
  const now = new Date(future);
  expect(peerCallState(pc(), now)).toBe('expired');
  expect(peerCallState(pc(), new Date(now.getTime() - 1))).toBe('active');
  expect(peerCallState(pc({ state: 'suspended', expires_at: past }), now)).toBe('expired');
  expect(peerCallState(pc({ state: 'revoked', expires_at: past }), now)).toBe('revoked');
  api({ items: [pc({ id: 'p-old', expires_at: past }), pc({ id: 'p-new' })] });
  const html = await list();
  expect(html).toContain('>Expired</span>');
  expect(html).toContain('>Active</span>');
  const expired = await list({ state: 'expired' });
  expect(expired).toContain('/p-old');
  expect(expired).not.toContain('/p-new');
  const active = await list({ state: 'active' });
  expect(active).toContain('/p-new');
  expect(active).not.toContain('/p-old');
});

test('a revoked peer call shows no expiry and its page has a heading and a link back to the list', async () => {
  api({ items: [pc({ id: 'p-gone', state: 'revoked', revoked_at: past }), pc({ id: 'p-live' })] });
  const html = await list();
  const rows = html.split('<tr>');
  const gone = rows.find(row => row.includes('/p-gone'))!;
  const live = rows.find(row => row.includes('/p-live'))!;
  expect(gone).toContain('<td>None</td>');
  expect(gone).not.toContain('ag-timestamp');
  expect(live).toContain('ag-timestamp');
  api({ get: pc({ state: 'revoked', revoked_at: past }) });
  const revoked = await detail();
  expect(revoked).toContain('<h1>Peer call</h1>');
  expect(revoked).toContain('<a href="/operate/peer-calls">All peer calls</a>');
  expect(revoked).toContain('<dt>Revoked</dt>');
  expect(revoked).not.toContain('<dt>Expires</dt>');
  api();
  const active = await detail();
  expect(active).toContain('<h1>Peer call</h1>');
  expect(active).toContain('<a href="/operate/peer-calls">All peer calls</a>');
  expect(active).toContain('<dt>Expires</dt>');
});

test('suspended says a kill holds it', async () => {
  api({ get: pc({ state: 'suspended', suspended_at: past }) });
  const html = await detail();
  expect(html).toContain('class="ag-badge ag-status-killed"');
  expect(html).toContain('>Suspended by a kill</span>');
  expect(html).toContain(SUSPENDED_TEXT);
  expect(html).toContain('<dt>Suspended</dt>');
  expect(html).toContain('>Revoke</button>');
  expect(html).not.toContain('style=');
  api();
  expect(await detail()).not.toContain(SUSPENDED_TEXT);
});

test('revoke confirms naming caller callee and capability and reuses its key on retry', async () => {
  const noop = () => undefined;
  const view = (confirming: boolean) => render(<RevokePeerCallView target={target} offered state={{ confirming, busy: false, result: null }}
    onAsk={noop} onConfirm={noop} onCancel={noop} />);
  expect(view(true)).toContain('Revoke this peer call?');
  expect(view(true)).toContain('Peer call <strong>Billing bot → Ledger bot: ledger.read</strong>');
  expect(view(false)).not.toContain('role="dialog"');
  const calls = api({ revoke: 'network' });
  hooks.slots = [];
  await confirm();
  await confirm();
  expect(calls).toHaveLength(4);
  const key = calls[0].key;
  expect(key).toMatch(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i);
  for (const call of calls) expect(call).toStrictEqual({ method: 'POST', path: '/v1/a2a/peer-calls/p-1/revoke', key, body: undefined });
  expect(control().state.result).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(hooks.refresh).not.toHaveBeenCalled();
  hooks.slots = [];
  await confirm();
  expect(calls).toHaveLength(6);
  expect(calls[4].key).not.toBe(key);
  expect(calls[5].key).toBe(calls[4].key);
});

test('412 shows already revoked', async () => {
  api({ revoke: [412, error] });
  const conflict = await revokePeerCall('p-1', 'k-1');
  expect(conflict).toEqual({ kind: 'already_revoked' });
  const html = render(<RevokeNotice id="p-1" result={conflict} />);
  expect(html).toContain(ALREADY_REVOKED_TEXT);
  expect(html).not.toContain('internal detail text');
  hooks.slots = [];
  await confirm();
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  hooks.slots = null;
  api();
  const ok = await revokePeerCall('p-1', 'k-1');
  expect(ok).toEqual({ kind: 'revoked' });
  expect(render(<RevokeNotice id="p-1" result={ok} />)).toContain(REVOKED_TEXT);
  api({ revoke: [403, error] });
  const denied = await revokePeerCall('p-1', 'k-1');
  expect(denied).toEqual({ kind: 'failed', outcome: { kind: 'forbidden' } });
  expect(render(<RevokeNotice id="p-1" result={denied} />)).toContain('<code class="ag-code">a2a.grant</code>');
});

test('revoke is hidden without a2a.grant and on revoked or expired calls', async () => {
  const source = readFileSync(new URL('../../areas/operate/peer-calls.ts', import.meta.url), 'utf8');
  expect(source.match(/^import .*lib\/session\/session.*$/gm)).toEqual(["import type { ConsoleSession } from '../../lib/session/session';"]);
  expect(source).not.toContain('lib/api/request');
  api({ capabilities: ['agent.manage'] });
  expect(await detail()).not.toContain('>Revoke</button>');
  api();
  expect(await detail()).toContain('>Revoke</button>');
  expect(await list()).not.toContain('>Revoke</button>');
  api({ get: pc({ state: 'revoked', revoked_at: past }) });
  const revoked = await detail();
  expect(revoked).toContain('<dt>Revoked</dt>');
  expect(revoked).not.toContain('>Revoke</button>');
  api({ get: pc({ expires_at: past }) });
  const expired = await detail();
  expect(expired).toContain('>Expired</span>');
  expect(expired).not.toContain('>Revoke</button>');
});

test('unknown coverage shows unknown and never 0', async () => {
  api({ coverage: { total: 0, enforce: 0, observe: 0, unknown: 0, enforce_percent: null, items: [] } });
  const empty = await list();
  expect(empty).toContain('<dt>Enforced</dt><dd>Unknown</dd>');
  expect(empty).not.toContain('0%');
  api({ coverageStatus: 503 });
  const failed = await list();
  expect(failed).toContain('<dt>Enforced</dt><dd>Unknown</dd>');
  expect(failed).toContain('<dt>Live peer calls</dt><dd>Unknown</dd>');
  expect(failed).not.toContain('0%');
  expect(failed).toContain('/operate/peer-calls/p-1');
  api({ coverage: { ...coverage, enforce_percent: 50 }, get: pc({ id: 'p-9' }) });
  const known = await list();
  expect(known).toContain('<dt>Enforced</dt><dd>50%</dd>');
  expect(known).toContain('<td>Observe (80%)</td>');
  expect(await detail('p-9')).toContain('<dd>Unknown</dd>');
});

test('with agp.a2a off the deep link renders not found and makes no read', async () => {
  for (const page of [list, detail]) {
    const calls = api({ packs: ['agp.core'] });
    expect(await page()).toContain('Not found');
    expect(paths(calls)).toEqual([]);
  }
});

test('permission denied on both pages without agent.manage or on a 403', async () => {
  for (const page of [list, detail]) {
    const calls = api({ capabilities: ['audit.read', 'directory.read'] });
    const denied = await page();
    expect(paths(calls)).toEqual([]);
    api({ readStatus: 403 });
    for (const html of [denied, await page()]) {
      expect(html).toContain('You do not have permission');
      expect(html).toContain('<code class="ag-code">agent.manage</code>');
      expect(html).not.toContain('internal detail text');
    }
  }
});

test('an unknown state renders the bad-address state', async () => {
  for (const state of ['paused', ['active', 'revoked']]) {
    const calls = api();
    expect(await list({ state })).toContain('This list address is not valid');
    expect(paths(calls)).toEqual([]);
  }
  api();
  expect(await list({ cursor: 'nope' })).toContain('This list address is not valid');
  api({ items: [pc(), { id: 'broken' }] });
  const html = await list();
  expect(html).toContain('Something went wrong');
  expect(html).not.toContain('/operate/peer-calls/p-1');
});

test('peer calls list newest first with 50 per page and the last id as cursor', async () => {
  const items = Array.from({ length: 500 }, (_, n) => pc({ id: `p-${String(n + 1).padStart(3, '0')}`, callee_agent_id: 'a-gone' }));
  const calls = api({ items: items.slice(0, 120) });
  const first = await list();
  expect(paths(calls)).toEqual(['/v1/a2a/coverage', '/v1/a2a/peer-calls', '/v1/agents']);
  expect(first).toContain('p-120');
  expect(first.indexOf('p-120')).toBeLessThan(first.indexOf('p-071'));
  expect(first).toContain('href="/operate/peer-calls/p-071">Billing bot → a-gone</a>');
  expect(first).not.toContain('p-070');
  expect(first).toContain('href="/operate/peer-calls?cursor=p-071"');
  expect(first).not.toContain(LIMIT_TEXT);
  const second = await list({ cursor: 'p-071' });
  expect(second).toContain('p-070');
  expect(second).not.toContain('p-071');
  expect(second).toContain('href="/operate/peer-calls?cursor=p-021"');
  const last = await list({ cursor: 'p-021' });
  expect(last).toContain('p-001');
  expect(last).not.toContain('Next page');
  api({ items });
  expect(await list()).toContain(LIMIT_TEXT);
  api({ items: items.slice(1) });
  expect(await list()).not.toContain(LIMIT_TEXT);
});

test('the revoked notice stays once the call is over and a failed one goes', async () => {
  api();
  hooks.slots = [];
  await confirm();
  const over = render(<RevokePeerCallView {...control(false)} />);
  expect(over).toContain('Revoked. The next call between these agents is refused.');
  expect(over).not.toContain('>Revoke</button>');
  expect(over).not.toContain('role="dialog"');
  api({ revoke: 'network' });
  hooks.slots = [];
  await confirm();
  expect(render(<RevokePeerCallView {...control()} />)).toContain('role="alert"');
  expect(render(<RevokePeerCallView {...control(false)} />)).toBe('');
  hooks.slots = [];
  control().onAsk();
  expect(render(<RevokePeerCallView {...control()} />)).toContain('role="dialog"');
  expect(render(<RevokePeerCallView {...control(false)} />)).toBe('');
});

test('the revoke control stays mounted on a call that is over', async () => {
  const mounted = async (get: PeerCallView, capabilities?: string[]) => {
    api({ get, ...(capabilities ? { capabilities } : {}) });
    return find(await PeerCallPage({ params: Promise.resolve({ id: 'p-1' }) }), DetailPanel)?.props.actions;
  };
  for (const [get, offered] of [[pc(), true], [pc({ state: 'revoked', revoked_at: past }), false], [pc({ expires_at: past }), false]] as const) {
    const actions = await mounted(get);
    expect(actions?.type, get.state).toBe(RevokePeerCall);
    expect(actions?.props.offered, get.state).toBe(offered);
    expect(actions?.key).toBeNull();
  }
  expect(await mounted(pc(), ['agent.manage'])).toBeUndefined();
});

test('a covered call shows its mode and a revoked one shows none', async () => {
  api();
  expect(await detail()).toContain('<dt>Mode</dt><dd>Observe (80%)</dd>');
  api({ get: pc({ state: 'revoked', revoked_at: past }) });
  expect(await detail()).not.toContain('<dt>Mode</dt>');
});

test('odd peer-call answers show unknown the id or retry and never a wrong fact', async () => {
  api({ items: [pc({ id: 'a/b c' }), pc({ id: 'p-2', caller_agent_id: 'a-nameless' })] });
  const html = await list();
  expect(html).toContain('href="/operate/peer-calls/a%2Fb%20c"');
  expect(html).toContain('a-nameless');
  for (const wrong of [{ total: 1.5 }, { total: '2' }, { enforce_percent: 50.5 }, { enforce_percent: '50' }]) {
    api({ coverage: { ...coverage, enforce_percent: 50, ...wrong } });
    expect(await list(), JSON.stringify(wrong)).toContain('Unknown</dd>');
  }
  api({ get: pc({ expires_at: 'soon' }) });
  expect(await detail()).toContain('Something went wrong');
});
