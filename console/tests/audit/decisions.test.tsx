import { readFileSync } from 'node:fs';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import DecisionsPage from '../../app/(console)/audit/decisions/page';
import {
  agentOptions, DECISION_FILTERS, decisionHref, decisionQuery, filterHref, MORE_GROUPS_TEXT, summaryOf, summaryQuery,
} from '../../areas/audit/decisions';
import { STAGE_TEXT } from '../../areas/audit/labels';
import type { DecisionSummary } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const DECISION = uuid(1);
const AGENT = uuid(2);
const RUN = uuid(3);
const STRANGER = uuid(4);
const CURSOR = 'djEuMTc2NzE4MjQwMDAwMDAwMC4w';
const NOW = new Date('2026-12-31T12:00:00.750Z');
const DAY_FROM = '2026-12-30T12:00:00Z';
const DAY_TO = '2026-12-31T12:00:00Z';
const at = '2026-12-31T10:00:00Z';
const ADMIN = ['agent.manage', 'audit.read', 'entitlement.manage'];
const OWNER = ['agent.manage', 'directory.read'];
const AUDITOR = ['audit.read', 'directory.read'];
const CHECKER = ['change_request.decide'];
const PACKS = ['agp.core', 'agp.policy'];
const q = (query: string) => new URLSearchParams(query);
const enc = encodeURIComponent;

function decision(overrides: Record<string, unknown> = {}) {
  return { id: DECISION, at, outcome: 'denied', stage: 'policy', reason: 'risk_high', reasons: ['risk_high'], capability: 'tickets.read',
    tool_version: 1, environment: 'local', dry_run: false, principal_type: 'agent', agent_id: AGENT, agent_name: 'Support Copilot',
    agent_version_id: uuid(5), agent_run_id: RUN, action_id: null, risk_score: 82, risk_decision: 'deny', policy_bundle: 'default',
    delegation_id: null, approval_id: null, kill_id: null, request_id: 'req-1', trace_id: null, audit_event_id: uuid(6),
    alternative_tool: null, injection: null, ...overrides };
}
function group(outcome: string, reason: string, count: number, last = at) {
  return { keys: { outcome, reason }, count, allowed: outcome === 'allowed' ? count : 0, denied: outcome === 'denied' ? count : 0,
    first_at: at, last_at: last, agent_name: null };
}
const GROUPS = [
  group('allowed', 'policy_allowed', 30), group('denied', 'risk_high', 7, '2026-12-31T11:00:00.5Z'),
  group('allowed', 'risk_high', 5, '2026-12-31T11:00:00Z'), group('flagged', 'prompt_injection', 2),
  ...['r10', 'r09', 'r08', 'r07', 'r06', 'r05', 'r04', 'r03', 'r02', 'r01'].map(reason => group('denied', reason, 1)),
];
function summary(overrides: Partial<DecisionSummary> = {}): DecisionSummary {
  return { from: DAY_FROM, to: DAY_TO, group_by: ['outcome', 'reason'], groups: GROUPS, total: 54, truncated: false, ...overrides };
}
function session(capabilities: string[]) {
  return { principal_id: uuid(7), tenant_id: uuid(8), display_name: 'Avery Stone', role: 'admin', capabilities, bootstrap_admin: false,
    groups: [], idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z' };
}

type Answer = { status?: number; body: unknown };

/** The control API as the page reads it: answers by path, and records each read with its query. */
function api(overrides: Record<string, Answer> = {}, capabilities = ADMIN, packs = PACKS) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const answers: Record<string, Answer> = {
    '/auth/session': { body: session(capabilities) },
    '/api/v1/packs': { body: { packs: packs.map(pack_id => ({ pack_id, enabled: true })) } },
    '/v1/policy-decisions': { body: { items: [decision()], next_cursor: null } },
    '/v1/policy-decisions/summary': { body: summary() },
    '/v1/agents': { body: { items: [{ id: AGENT, name: 'Support Copilot', sponsor_principal_id: uuid(7) }] } },
    ...overrides,
  };
  const reads: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname, search } = new URL(url);
    reads.push(pathname + search);
    const answer = answers[pathname];
    if (!answer) return new Response(null, { status: 404 });
    return Response.json(answer.body, { status: answer.status ?? 200 });
  });
  return reads;
}
async function list(query: Record<string, string | string[]> = {}) {
  return render(await DecisionsPage({ searchParams: Promise.resolve(query) }));
}
const decisionReads = (reads: string[]) => reads.filter(read => read.startsWith('/v1/policy-decisions'));

test('the first page resolves the last 24 hours once and the next link carries from to and the cursor', async () => {
  expect(decisionQuery(q(''), NOW)).toEqual({
    query: { from: DAY_FROM, to: DAY_TO, limit: '50' }, page: { filters: { from: DAY_FROM, to: DAY_TO }, invalid: false }, invalid: false,
  });
  const second = decisionQuery(q(`cursor=${CURSOR}&to=${DAY_TO}&agent_id=${AGENT}&outcome=denied&from=${DAY_FROM}&stage=`), NOW);
  expect(second).toEqual({
    query: { outcome: 'denied', agent_id: AGENT, from: DAY_FROM, to: DAY_TO, limit: '50', cursor: CURSOR },
    page: { cursor: CURSOR, filters: { outcome: 'denied', agent_id: AGENT, from: DAY_FROM, to: DAY_TO }, invalid: false }, invalid: false,
  });
  expect(summaryQuery(second.page)).toEqual({ group_by: 'outcome,reason', outcome: 'denied', agent_id: AGENT, from: DAY_FROM, to: DAY_TO });
  let reads = api({ '/v1/policy-decisions': { body: { items: [decision()], next_cursor: CURSOR } } });
  const html = await list({ outcome: 'denied' });
  const [listed, summed] = ['/v1/policy-decisions?', '/v1/policy-decisions/summary?'].map(prefix => {
    const found = reads.filter(read => read.startsWith(prefix));
    expect(found, prefix).toHaveLength(1);
    return new URL(found[0], 'http://control-api').searchParams;
  });
  expect([...listed.keys()]).toEqual(['outcome', 'from', 'to', 'limit']);
  expect([...summed.keys()]).toEqual(['group_by', 'outcome', 'from', 'to']);
  const from = listed.get('from') ?? '';
  const to = listed.get('to') ?? '';
  expect(to).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
  expect(Date.parse(to) - Date.parse(from)).toBe(86_400_000);
  expect([summed.get('from'), summed.get('to')]).toEqual([from, to]);
  expect(html).toContain(`href="/audit/decisions?outcome=denied&amp;from=${enc(from)}&amp;to=${enc(to)}&amp;cursor=${CURSOR}">Next page</a>`);
  reads = api();
  await list({ outcome: 'denied', from, to, cursor: CURSOR });
  expect(decisionReads(reads)).toEqual([`/v1/policy-decisions?outcome=denied&from=${enc(from)}&to=${enc(to)}&limit=50&cursor=${CURSOR}`,
    `/v1/policy-decisions/summary?group_by=outcome%2Creason&outcome=denied&from=${enc(from)}&to=${enc(to)}`]);
});

test('an unknown outcome a malformed run_id or a 32-day window renders the bad-address state with no read', async () => {
  const bad: Record<string, string | string[]>[] = [
    { outcome: 'blocked' }, { run_id: 'abc' }, { from: '2026-11-29T00:00:00Z', to: '2026-12-31T00:00:00Z' }, { stage: 'later_stage' },
    { reason: 'Policy-Denied' }, { outcome: ['denied', 'allowed'] }, { agent_id: AGENT.toUpperCase() }, { cursor: 'not a cursor' },
    { from: '2026-12-31T08:00:00Z' }, { capability: 'tickets\u0007read' }, { policy_bundle: 'x'.repeat(257) },
  ];
  for (const query of bad) {
    const reads = api();
    const html = await list(query);
    expect(html, JSON.stringify(query)).toContain('This list address is not valid');
    expect(html).toContain('<a class="ag-button" href="/audit/decisions">Show the first page</a>');
    expect(reads, JSON.stringify(query)).toEqual(['/auth/session', '/api/v1/packs']);
  }
  for (const good of ['from=2026-11-30T12:00:00Z&to=2026-12-31T12:00:00Z', `capability=${'é'.repeat(256)}`, 'capability=%3Cscript%3E',
    'stage=pre_approval&outcome=steered&reason=policy_denied', `run_id=${RUN}&policy_bundle=default`]) {
    expect(decisionQuery(q(good), NOW).invalid, good).toBe(false);
  }
  expect(decisionQuery(q('capability=a%C2%85b'), NOW).invalid).toBe(true);
  expect(DECISION_FILTERS.stage).toEqual(Object.keys(STAGE_TEXT));
});

test('the summary shows outcome counts and the top ten reasons from one read', async () => {
  expect(summaryOf(summary())).toEqual({
    byOutcome: [{ outcome: 'allowed', count: 35 }, { outcome: 'denied', count: 17 }, { outcome: 'failed', count: 0 },
      { outcome: 'flagged', count: 2 }, { outcome: 'steered', count: 0 }],
    topReasons: [
      { reason: 'policy_allowed', count: 30, lastAt: at }, { reason: 'risk_high', count: 12, lastAt: '2026-12-31T11:00:00.5Z' },
      { reason: 'prompt_injection', count: 2, lastAt: at },
      ...['r01', 'r02', 'r03', 'r04', 'r05', 'r06', 'r07'].map(reason => ({ reason, count: 1, lastAt: at })),
    ],
    total: 54, truncated: false,
  });
  expect(summaryOf(summary({ groups: [], total: 0, truncated: true }))).toEqual({
    byOutcome: DECISION_FILTERS.outcome.map(outcome => ({ outcome, count: 0 })), topReasons: [], total: 0, truncated: true,
  });
  let reads = api();
  let html = await list();
  expect(reads.filter(read => read.startsWith('/v1/policy-decisions/summary'))).toHaveLength(1);
  for (const [label, value] of [['Total', 54], ['Allowed', 35], ['Denied', 17], ['Failed', 0], ['Flagged', 2], ['Steered', 0]]) {
    expect(html).toContain(`<dt>${label}</dt><dd>${value}</dd>`);
  }
  const from = new URL(reads[2], 'http://control-api').searchParams.get('from') ?? '';
  const to = new URL(reads[2], 'http://control-api').searchParams.get('to') ?? '';
  expect(html).toContain(`<a href="/audit/decisions?from=${enc(from)}&amp;to=${enc(to)}&amp;reason=risk_high"><code class="ag-code">risk_high</code></a>`);
  expect(html).toContain('>r07</code>');
  expect(html).not.toContain('>r08</code>');
  expect(html).not.toContain(MORE_GROUPS_TEXT);
  reads = api({ '/v1/policy-decisions/summary': { body: summary({ truncated: true }) } });
  html = await list();
  expect(html).toContain(MORE_GROUPS_TEXT);
});

test('reasons and capabilities render as text', async () => {
  api({
    '/v1/policy-decisions': { body: { next_cursor: null, items: [
      decision({ capability: '<b>cap</b>', reason: '<script>alert(1)</script>', stage: 'later_stage', agent_name: '<i>Bot</i>' }),
      decision({ id: uuid(9), outcome: 'steered', stage: 'pre_approval', agent_id: null, agent_name: null, risk_score: null, dry_run: true }),
    ] } },
    '/v1/policy-decisions/summary': { body: summary({ groups: [group('denied', '<img src=x>', 3)], total: 3 }) },
  });
  const html = await list();
  expect(html).toContain('<code class="ag-code">&lt;script&gt;alert(1)&lt;/script&gt;</code>');
  expect(html).toContain('<code class="ag-code">&lt;b&gt;cap&lt;/b&gt;</code>');
  expect(html).toContain('&lt;i&gt;Bot&lt;/i&gt;');
  expect(html).toContain('<code class="ag-code">later_stage</code>');
  expect(html).toContain('<td>Pre-approval</td>');
  expect(html).toContain('<td class="ag-cell-wrap"><code class="ag-code">&lt;img src=x&gt;</code></td>');
  expect(html).not.toContain('reason=%3Cimg');
  for (const tag of ['<script', '<b>', '<i>', '<img']) expect(html).not.toContain(tag);
  expect(html).toContain('<td class="ag-cell-wrap">None</td>');
  expect(html).toContain('<td class="ag-table-numeric">None</td>');
  expect(html).toContain('<td>Yes</td>');
  expect(html).toContain('class="ag-badge ag-status-pending"');
});

test('the agent select shows only with agent.manage', async () => {
  const select = '<select class="ag-input" id="field-agent_id" name="agent_id">';
  const text = /<input(?=[^>]*type="text")(?=[^>]*name="agent_id")[^>]*>/;
  let reads = api({}, OWNER);
  let html = await list();
  expect(reads).toContain('/v1/agents');
  expect(html).toContain(select);
  expect(html).toContain(`<option value="${AGENT}">Support Copilot</option>`);
  expect(html).not.toMatch(text);
  api({}, OWNER);
  html = await list({ agent_id: STRANGER });
  expect(html).toContain(`<option value="${STRANGER}" selected="">${STRANGER}</option>`);
  expect(agentOptions([{ id: AGENT, name: 'Support Copilot' }], AGENT)).toEqual([{ value: AGENT, label: 'Support Copilot' }]);
  for (const [caps, packs, roster] of [[AUDITOR, PACKS, 200], [OWNER, ['agp.policy'], 200], [OWNER, PACKS, 503]] as const) {
    reads = api({ '/v1/agents': { status: roster, body: roster === 200 ? { items: [] } : { request_id: 'r' } } }, [...caps], [...packs]);
    html = await list({ agent_id: AGENT });
    expect(html, caps.join()).not.toContain(select);
    expect(html).toMatch(text);
    expect(html).toMatch(new RegExp(`<input(?=[^>]*name="agent_id")(?=[^>]*value="${AGENT}")[^>]*>`));
    expect(html).toContain('Policy decisions');
    if (roster === 200) expect(reads).not.toContain('/v1/agents');
  }
});

test('an agent owner opens decisions a change-approver gets PermissionDenied and with agp.policy off it is not found', async () => {
  let reads = api({}, OWNER, ['agp.policy']);
  let html = await list();
  expect(html).toContain('<h1>Policy decisions</h1>');
  expect(html).toContain(`href="${decisionHref(DECISION)}"`);
  expect(decisionReads(reads)).toHaveLength(2);
  reads = api({}, CHECKER);
  html = await list();
  expect(html).toContain('You do not have permission');
  expect(html).toContain('<code class="ag-code">audit.read</code>');
  expect(reads).toEqual(['/auth/session', '/api/v1/packs']);
  for (const caps of [ADMIN, OWNER]) {
    reads = api({}, caps, ['agp.core', 'audit-trail']);
    html = await list();
    expect(html).toContain('Not found');
    expect(reads).toEqual(['/auth/session', '/api/v1/packs']);
  }
  api({ '/v1/policy-decisions/summary': { status: 403, body: { code: 'X', message: 'm', request_id: 'r', details: [] } } }, OWNER);
  html = await list();
  expect(html).toContain('<code class="ag-code">audit.read</code>');
  expect(html).not.toContain('Next page');
});

test('rows link to the decision and to one agent and the page refreshes only on request', async () => {
  api();
  const html = await list({ outcome: 'denied' });
  expect(decisionHref(DECISION)).toBe(`/audit/decisions/${DECISION}`);
  expect(html).toContain(`<a href="/audit/decisions/${DECISION}"><time`);
  expect(html).toMatch(new RegExp(`Support Copilot <a href="/audit/decisions\\?outcome=denied&amp;from=[^"]+&amp;to=[^"]+&amp;agent_id=${AGENT}">Only this agent</a>`));
  expect(filterHref({ outcome: 'denied', from: DAY_FROM, to: DAY_TO }, 'run_id', RUN))
    .toBe(`/audit/decisions?outcome=denied&from=${enc(DAY_FROM)}&to=${enc(DAY_TO)}&run_id=${RUN}`);
  expect(filterHref({ reason: 'a', from: DAY_FROM }, 'reason', 'b')).toBe(`/audit/decisions?reason=b&from=${enc(DAY_FROM)}`);
  expect(html).toContain('<a class="ag-button" href="/audit/decisions?outcome=denied">Refresh</a>');
  expect(html).not.toContain('>Refresh</button>');
  for (const label of ['Last hour', 'Last 24 hours', 'Last 7 days', 'Last 30 days']) expect(html).toContain(`>${label}</a>`);
  expect(html).toContain('<option value="denied" selected="">Denied</option>');
  const source = readFileSync(new URL('../../app/(console)/audit/decisions/page.tsx', import.meta.url), 'utf8');
  for (const live of ['RefreshOnFocus', 'usePoll', 'useLiveData', "'use client'"]) expect(source).not.toContain(live);
});
