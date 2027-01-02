import { readFileSync } from 'node:fs';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ProposeRiskPage from '../../app/(console)/govern/risk-proposals/new/page';
import RiskProposalsPage from '../../app/(console)/govern/risk-proposals/page';
import { INITIAL_PROPOSE, ProposeNotice, ProposeRiskView } from '../../areas/govern/ProposeRisk';
import { RiskNotice } from '../../areas/govern/RiskDecision';
import {
  CHANGED_TEXT, NO_VALUE_TEXT, RISK_REASON_TEXT, SCOPED_NOTE, SCOPED_REFUSED_TEXT, decideRisk, proposeRisk, proposeTarget, riskBody, riskMode,
  riskProblems,
} from '../../areas/govern/risk-proposals';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined, push: () => undefined }) }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const ID = uuid(1);
const AGENT = uuid(3);
const ME = uuid(7);
const OTHER = uuid(8);
const at = '2026-12-01T10:00:00Z';
const FUTURE = '2999-01-01T00:00:00Z';
const NOW = new Date('2026-12-31T12:00:00Z');
const OPERATOR = ['agent.manage', 'policy.draft', 'riskcontext.approve', 'riskcontext.reject'];
const OWNER = ['agent.manage', 'policy.draft', 'marketplace.approve'];
const PERSON = { tenant_id: 't', role: 'operator', display_name: 'P', idle_expires_at: at, absolute_expires_at: at };
const BLAST = { tool_name: 'crm.read', tool_version: 2 };

function proposal(overrides: Record<string, unknown> = {}) {
  return { id: ID, kind: 'trust', subject: AGENT, value: 80, base_revision: 3, state: 'pending', proposed_by: OTHER, decided_by: null,
    created_at: at, expires_at: FUTURE, decided_at: null, ...overrides };
}
function who(capabilities: string[], principalId = ME) {
  return { principalId, tenantId: 't', displayName: 'P', role: 'r', bootstrapAdmin: false, groups: [], idleExpiresAt: at, absoluteExpiresAt: at, capabilities };
}

type Query = Record<string, string | string[]>;
type Call = { method: string; path: string; body: unknown; key: string | undefined };

function api(opts: {
  capabilities?: string[]; packs?: string[]; list?: unknown; scoped?: 'allow' | 'scoped' | 'deny' | 'error'; agent?: [number, unknown]; tool?: [number, unknown];
  post?: [number, unknown]; reject?: boolean;
} = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, body: init.body, key: (init.headers as Record<string, string>)['Idempotency-Key'] });
    if (opts.reject && method !== 'GET') throw new TypeError('network down');
    if (pathname === '/auth/session') return Response.json({ principal_id: ME, capabilities: opts.capabilities ?? OPERATOR, ...PERSON });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.identity', 'agp.core']).map(pack_id => ({ pack_id, enabled: true })) });
    if (method === 'POST') {
      const [status, body] = opts.post ?? [201, proposal({ proposed_by: ME })];
      return Response.json(body, { status });
    }
    if (pathname === '/v1/rbac/effective') {
      if (opts.scoped === 'error') return Response.json({}, { status: 503 });
      return Response.json({ actions: [{ action: 'riskcontext.reject', decision: opts.scoped ?? 'allow' }] });
    }
    if (pathname === '/v1/agents') return Response.json({ items: [{ id: AGENT, name: '<i>Billing bot</i>' }] });
    if (pathname.startsWith('/v1/risk/context/agents/')) {
      const [status, body] = opts.agent ?? [200, { agent_id: AGENT, trust_score: 70, revision: 3, updated_at: at, proposed_by: OTHER, approved_by: ME }];
      return Response.json(body, { status });
    }
    if (pathname.startsWith('/v1/risk/context/tools/')) {
      const [status, body] = opts.tool ?? [404, { code: 'X', message: 'm', request_id: '', details: [] }];
      return Response.json(body, { status });
    }
    return Response.json(opts.list ?? { items: [proposal()], next_cursor: null });
  });
  return calls;
}

const refusal = (status: number, reason?: string): [number, unknown] => [status, { code: 'X', message: 'internal detail text', request_id: '', details: reason ? [reason] : [] }];
const riskReads = (calls: Call[]) => calls.filter(call => call.path.startsWith('/v1/risk/'));
const posts = (calls: Call[]) => calls.filter(call => call.method === 'POST');
const times = (html: string, text: string) => html.split(text).length - 1;

async function list(query: Query = {}) {
  return render(await RiskProposalsPage({ searchParams: Promise.resolve(query) }));
}
async function propose(query: Query = {}) {
  return render(await ProposeRiskPage({ searchParams: Promise.resolve(query) }));
}

test('the proposer sees no Approve', async () => {
  const mine = { kind: 'trust', state: 'pending', proposed_by: ME, expires_at: FUTURE };
  expect(riskMode(who(OPERATOR), null, mine, NOW)).toEqual({ approve: false, reject: 'any', note: null });
  expect(riskMode(who(OPERATOR), null, { ...mine, proposed_by: OTHER }, NOW)).toEqual({ approve: true, reject: 'any', note: null });
  expect(riskMode(who(OPERATOR), null, { ...mine, proposed_by: OTHER, kind: 'blast' }, NOW)).toEqual({ approve: true, reject: 'any', note: null });
  for (const state of ['approved', 'rejected', 'expired', 'Pending']) {
    expect(riskMode(who(OPERATOR), null, { ...mine, proposed_by: OTHER, state }, NOW), state).toEqual({ approve: false, reject: 'none', note: null });
  }
  for (const expires_at of ['2026-12-31T12:00:00Z', '2026-12-31T11:59:59Z', 'soon']) {
    expect(riskMode(who(OPERATOR), null, { ...mine, proposed_by: OTHER, expires_at }, NOW), expires_at).toEqual({ approve: false, reject: 'none', note: null });
  }
  expect(riskMode(who(['agent.manage', 'riskcontext.reject']), null, { ...mine, proposed_by: OTHER }, NOW)).toEqual({ approve: false, reject: 'any', note: null });
  api({ list: { items: [proposal({ proposed_by: ME }), proposal({ id: uuid(2) })], next_cursor: null } });
  const html = await list();
  expect(times(html, '>Approve</button>')).toBe(1);
  expect(times(html, '>Reject</button>')).toBe(2);
  expect(html).toContain('<td>You</td>');
  expect(html).not.toContain('style=');
});

test('an agent-owner sees Reject on a trust proposal with its note and not on a blast proposal', async () => {
  const blast = { kind: 'blast', state: 'pending', proposed_by: OTHER, expires_at: FUTURE };
  const scoped = [{ action: 'riskcontext.reject', decision: 'scoped' }];
  expect(riskMode(who(OWNER), scoped, { ...blast, kind: 'trust' }, NOW)).toEqual({ approve: false, reject: 'scoped', note: SCOPED_NOTE });
  expect(riskMode(who(OWNER), scoped, blast, NOW)).toEqual({ approve: false, reject: 'none', note: null });
  expect(riskMode(who(OWNER), [{ action: 'riskcontext.approve', decision: 'scoped' }], { ...blast, kind: 'trust' }, NOW).reject).toBe('none');
  expect(riskMode(who(OWNER), null, { ...blast, kind: 'trust' }, NOW).reject).toBe('none');
  const items = { items: [proposal(), proposal({ id: uuid(2), kind: 'blast', subject: BLAST, value: 4 })], next_cursor: null };
  const calls = api({ capabilities: OWNER, scoped: 'scoped', list: items });
  let html = await list();
  expect(times(html, '>Reject</button>')).toBe(1);
  expect(times(html, SCOPED_NOTE)).toBe(1);
  expect(html).not.toContain('>Approve</button>');
  expect(calls.map(call => call.path)).toContain('/v1/rbac/effective?action=riskcontext.reject');
  for (const answer of ['deny', 'error'] as const) {
    api({ capabilities: OWNER, scoped: answer, list: items });
    html = await list();
    expect(html, answer).not.toContain('>Reject</button>');
    expect(html, answer).not.toContain(SCOPED_NOTE);
  }
  api({ post: refusal(403) });
  const refused = await decideRisk(ID, 'reject', 'k');
  expect(refused).toEqual({ kind: 'failed', outcome: { kind: 'forbidden' } });
  expect(render(<RiskNotice result={refused} scoped />)).toContain(SCOPED_REFUSED_TEXT);
  expect(render(<RiskNotice result={refused} scoped={false} />)).toContain('You do not have permission');
});

test('propose reads the current revision first and 0 when there is none', async () => {
  let calls = api();
  let html = await propose({ kind: 'trust', subject: AGENT });
  expect(riskReads(calls).map(call => call.path)).toEqual([`/v1/risk/context/agents/${AGENT}`]);
  expect(html).toContain('<dt>Current value</dt><dd>70</dd>');
  expect(html).toContain('<dt>Current revision</dt><dd>3</dd>');
  expect(html).toContain('>Propose</button>');
  calls = api({ agent: refusal(404) });
  html = await propose({ kind: 'trust', subject: AGENT });
  expect(html).toContain(`<dt>Current value</dt><dd>${NO_VALUE_TEXT}</dd>`);
  expect(html).toContain('<dt>Current revision</dt><dd>0</dd>');
  calls = api({ tool: [200, { tool_name: 'crm.read', tool_version: 2, blast_radius: 2, revision: 5, updated_at: at, proposed_by: OTHER, approved_by: ME }] });
  html = await propose({ kind: 'blast', subject: 'crm.read', version: '2' });
  expect(riskReads(calls).map(call => call.path)).toEqual(['/v1/risk/context/tools/crm.read/versions/2']);
  expect(html).toContain('<dt>Current revision</dt><dd>5</dd>');
  api({ agent: [503, {}] });
  expect(await propose({ kind: 'trust', subject: AGENT }), 'an unread current value never proposes from 0').toContain('Something went wrong');
  expect(riskBody({ kind: 'trust', subject: AGENT, value: '80' }, 0)).toEqual({ kind: 'trust', subject: AGENT, value: 80, base_revision: 0 });
  expect(riskBody({ kind: 'blast', subject: 'crm.read', version: '2', value: '4' }, 5)).toEqual({ kind: 'blast', subject: BLAST, value: 4, base_revision: 5 });
  calls = api({ post: [201, proposal({ id: uuid(5), proposed_by: ME })] });
  const body = riskBody({ kind: 'trust', subject: AGENT, value: '80' }, 3);
  const result = await proposeRisk(body, 'k-1');
  expect(result).toEqual({ kind: 'proposed', id: uuid(5) });
  expect(posts(calls)).toEqual([{ method: 'POST', path: '/v1/risk/context/proposals', body: JSON.stringify(body), key: 'k-1' }]);
  expect(render(<ProposeNotice result={result} />)).toContain('href="/govern/risk-proposals"');
  api({ post: refusal(404) });
  expect(await proposeRisk(body, 'k-2')).toEqual({ kind: 'no_subject' });
  const bad: Query[] = [{ kind: 'trust', subject: 'not-an-id' }, { kind: 'blast', subject: 'crm.read' }, { kind: 'trust', subject: AGENT, version: '1' },
    { kind: 'other', subject: AGENT }, { subject: AGENT }, { kind: ['trust', 'blast'], subject: AGENT }, { kind: 'blast', subject: 'crm.read', version: '0' }];
  for (const query of bad) {
    calls = api();
    expect(await propose(query), JSON.stringify(query)).toContain('This list address is not valid');
    expect(riskReads(calls)).toEqual([]);
  }
  expect(proposeTarget(new URLSearchParams())).toBe('choose');
  api();
  html = await propose();
  expect(html).toContain('Choose what to change');
  expect(html).toContain('name="subject"');
});

test('the choice of what to change is sent in the address', async () => {
  api();
  expect(await propose()).toMatch(/<form [^>]*aria-label="Choose what to change"[^>]* method="get"/);
});

test('409 says the value changed and offers reload', async () => {
  let calls = api({ post: refusal(409, 'revision_conflict') });
  const changed = await decideRisk(ID, 'approve', 'k-1');
  expect(changed).toEqual({ kind: 'changed' });
  expect(posts(calls)).toEqual([{ method: 'POST', path: `/v1/risk/context/proposals/${ID}/approve`, body: '{}', key: 'k-1' }]);
  const notice = render(<RiskNotice result={changed} scoped={false} />);
  expect(notice).toContain(CHANGED_TEXT);
  expect(notice).toContain('<a href="/govern/risk-proposals">Reload</a>');
  for (const reason of ['proposal_expired', 'proposal_not_pending'] as const) {
    api({ post: refusal(412, reason) });
    const closed = await decideRisk(ID, 'reject', 'k');
    expect(closed).toEqual({ kind: 'closed', reason });
    expect(render(<RiskNotice result={closed} scoped={false} />)).toContain(RISK_REASON_TEXT[reason]);
  }
  api({ post: refusal(403, 'self_approval') });
  const self = await decideRisk(ID, 'approve', 'k');
  expect(self).toEqual({ kind: 'refused', reason: 'self_approval' });
  expect(render(<RiskNotice result={self} scoped={false} />)).toContain(RISK_REASON_TEXT.self_approval);
  calls = api({ reject: true });
  expect(await decideRisk(ID, 'approve', 'k')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(posts(calls), 'a decision is sent once').toHaveLength(1);
  api({ post: [200, proposal({ state: 'approved', decided_by: ME })] });
  expect(await decideRisk(ID, 'approve', 'k')).toEqual({ kind: 'approved' });
  api({ post: [200, proposal({ state: 'rejected', decided_by: ME })] });
  expect(await decideRisk(ID, 'reject', 'k')).toEqual({ kind: 'rejected' });
  api({ post: [200, proposal({ state: 'pending' })] });
  expect(await decideRisk(ID, 'approve', 'k')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
});

test('value ranges follow the kind', () => {
  expect(riskProblems({ kind: 'trust', subject: AGENT, value: '0' })).toEqual([]);
  expect(riskProblems({ kind: 'trust', subject: AGENT, value: '100' })).toEqual([]);
  for (const value of ['101', '-1', '', '7.5', '1e2', ' 5', '05']) expect(riskProblems({ kind: 'trust', subject: AGENT, value }), value).toEqual(['value']);
  expect(riskProblems({ kind: 'blast', subject: 'crm.read', version: '2', value: '1' })).toEqual([]);
  expect(riskProblems({ kind: 'blast', subject: 'crm.read', version: '2', value: '5' })).toEqual([]);
  for (const value of ['0', '6', '100']) expect(riskProblems({ kind: 'blast', subject: 'crm.read', version: '2', value }), value).toEqual(['value']);
  expect(riskProblems({ kind: 'trust', subject: 'crm.read', value: '50' })).toEqual(['subject']);
  expect(riskProblems({ kind: 'trust', subject: AGENT.toUpperCase(), value: '50' })).toEqual(['subject']);
  expect(riskProblems({ kind: 'blast', subject: AGENT, version: '1', value: '3' })).toEqual(['subject']);
  expect(riskProblems({ kind: 'blast', subject: 'crm', version: '1', value: '3' })).toEqual(['subject']);
  expect(riskProblems({ kind: 'blast', subject: `a.${'b'.repeat(127)}`, version: '1', value: '3' })).toEqual(['subject']);
  for (const version of [undefined, '0', '1.5', 'one', '']) {
    expect(riskProblems({ kind: 'blast', subject: 'crm.read', value: '3', ...(version !== undefined ? { version } : {}) }), String(version)).toEqual(['version']);
  }
  expect(riskProblems({ kind: 'blast', subject: 'CRM', version: '0', value: '9' })).toEqual(['subject', 'version', 'value']);
  const source = readFileSync(new URL('../../areas/govern/risk-proposals.ts', import.meta.url), 'utf8');
  expect(source.match(/^import .*lib\/session\/session.*$/gm), 'the session is imported for its type only').toEqual([expect.stringMatching(/^import type /)]);
});

test('the risk list shows each proposal against its current value and keeps its filter in the address', async () => {
  const items = [proposal(), proposal({ id: uuid(2), kind: 'blast', subject: BLAST, value: 4 }), proposal({ id: uuid(4), state: 'approved', value: 55 })];
  let calls = api({ list: { items, next_cursor: 'next-1' } });
  let html = await list({ state: 'pending', cursor: 'abc' });
  expect(calls.map(call => call.path)).toContain('/v1/risk/context/proposals?state=pending&cursor=abc&limit=50');
  expect(html).toContain('&lt;i&gt;Billing bot&lt;/i&gt;');
  expect(html).toContain('crm.read version 2');
  expect(html).toContain('<td>80 (now 70)</td>');
  expect(html).toContain('<td>4 (no value yet)</td>');
  expect(html).toContain('<td>55</td>');
  expect(html).toContain('href="/govern/risk-proposals?state=pending&amp;cursor=next-1"');
  expect(html).toContain('href="/govern/risk-proposals/new"');
  expect(riskReads(calls).filter(call => call.path.startsWith('/v1/risk/context/agents/')), 'one current read per pending subject').toHaveLength(1);
  const bad: Query[] = [{ state: 'open' }, { state: ['pending', 'expired'] }, { cursor: 'a/b' }];
  for (const query of bad) {
    calls = api();
    expect(await list(query), JSON.stringify(query)).toContain('This list address is not valid');
    expect(riskReads(calls)).toEqual([]);
  }
  for (const bad of [{ subject: 7 }, { kind: 'blast', subject: AGENT }, { value: '80' }, { id: '' }]) {
    api({ list: { items: [proposal(), proposal(bad)], next_cursor: null } });
    expect(await list(), JSON.stringify(bad)).toContain('Something went wrong');
  }
  calls = api({ capabilities: ['audit.read'] });
  html = await list();
  expect(html).toContain('<code class="ag-code">agent.manage</code>');
  expect(riskReads(calls)).toEqual([]);
  calls = api({ packs: ['agp.core'] });
  expect(await list()).toContain('Not found');
  expect(riskReads(calls)).toEqual([]);
});

test('a trust proposal names its agent beside the ID and falls back to the ID', async () => {
  api();
  const named = await propose({ kind: 'trust', subject: AGENT });
  expect(named).toMatch(new RegExp(`&lt;i&gt;Billing bot&lt;/i&gt; <.*?${AGENT}`));
  expect(named).not.toContain('<i>Billing');
  const other = uuid(44);
  const bare = await propose({ kind: 'trust', subject: other });
  expect(bare).toContain(other);
  expect(bare).not.toContain('Billing bot');
  const dialog = render(<ProposeRiskView kind="trust" subject={AGENT} baseRevision={3} label="Billing bot" agentId={AGENT}
    state={{ ...INITIAL_PROPOSE, value: '80', asking: true }} onValue={() => undefined} onPropose={() => undefined} onConfirm={async () => undefined} onCancel={() => undefined} />);
  expect(dialog).toContain('<strong>Billing bot</strong>');
  expect(dialog, 'two agents may share a name').toContain(AGENT);
});
