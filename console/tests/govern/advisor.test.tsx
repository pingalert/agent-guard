import { readFileSync } from 'node:fs';
import { isValidElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import AdvisorProposalPage from '../../app/(console)/govern/policies/advisor/[id]/page';
import AdvisorPage from '../../app/(console)/govern/policies/advisor/page';
import {
  ADVISOR_REASON_TEXT, CONVERTED_TEXT, DISMISSED_TEXT, RULE_TEXT, THROTTLED_TEXT, advisorPage, convertProposal, dismissProblem, dismissProposal,
  mayReadAdvisor, runAdvisorNow,
} from '../../areas/govern/advisor';
import { AdvisorActions, AdvisorActionsView, AdvisorNoticeView, INITIAL_ADVISOR, RunNotice } from '../../areas/govern/AdvisorActions';
import { DetailPanel } from '../../design';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined, push: () => undefined }) }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const ID = uuid(1);
const DRAFT = uuid(2);
const AGENT = uuid(3);
const ME = uuid(7);
const at = '2026-12-01T10:00:00Z';
const OPERATOR = ['agent.manage', 'policy.draft', 'policy.propose', 'riskcontext.approve'];
const AUDITOR = ['audit.read', 'directory.read'];
const CHECKER = ['change_request.decide'];
const PERSON = { tenant_id: 't', role: 'operator', display_name: 'P', idle_expires_at: at, absolute_expires_at: at };

function proposal(overrides: Record<string, unknown> = {}) {
  return { id: ID, status: 'open', rule: 'always_approved', title: 'Pre-approve crm.read for Billing bot', summary: 'Every held call was approved.',
    capability: 'crm.read', agent_id: AGENT, agent_name: 'Billing bot', reason: null,
    action: { kind: 'capped_pre_approval', convertible: true, params: { agent_id: AGENT, capability: 'crm.read', max_per_day: 40 } },
    evidence: { from: at, to: at, counts: { calls: 12, allowed: 0, denied: 12, held: 12, approved: 12 }, sample_decision_ids: [uuid(9)], decisions_query: 'capability=crm.read' },
    created_at: at, updated_at: at, dismissed_by: null, dismissed_at: null, dismiss_reason: null, converted_by: null, converted_at: null, draft_id: null,
    ...overrides };
}

type Query = Record<string, string | string[]>;
type Call = { method: string; path: string; body: unknown; key: string | undefined };

function api(opts: { capabilities?: string[]; packs?: string[]; list?: unknown; get?: unknown; status?: [number, unknown]; post?: [number, unknown]; reject?: boolean } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, body: init.body, key: (init.headers as Record<string, string>)['Idempotency-Key'] });
    if (opts.reject && method !== 'GET') throw new TypeError('network down');
    if (pathname === '/auth/session') return Response.json({ principal_id: ME, capabilities: opts.capabilities ?? OPERATOR, ...PERSON });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.policy']).map(pack_id => ({ pack_id, enabled: true })) });
    if (method === 'POST') {
      const [status, body] = opts.post ?? [200, {}];
      return Response.json(body, { status });
    }
    if (pathname === '/v1/policy/advisor/status') {
      const [status, body] = opts.status ?? [200, { enabled: true, window_days: 7, last_run_at: null, open: 3 }];
      return Response.json(body, { status });
    }
    if (pathname === '/v1/policy/advisor/proposals') return Response.json(opts.list ?? { items: [proposal()], next_cursor: null });
    return Response.json(opts.get ?? proposal());
  });
  return calls;
}

const refusal = (status: number, reason: string): [number, unknown] => [status, { code: 'X', message: 'internal detail text', request_id: '', details: [reason] }];
const advisorReads = (calls: Call[]) => calls.filter(call => call.path.startsWith('/v1/policy/advisor'));
const posts = (calls: Call[]) => calls.filter(call => call.method === 'POST');

async function list(query: Query = {}) {
  return render(await AdvisorPage({ searchParams: Promise.resolve(query) }));
}
async function detail(id = ID) {
  return render(await AdvisorProposalPage({ params: Promise.resolve({ id }) }));
}

type Props = Record<string, any>;
function elements(node: ReactNode): ReactElement<Props>[] {
  if (Array.isArray(node)) return node.flatMap(elements);
  if (!isValidElement<Props>(node)) return [];
  return [node, ...elements(node.props.children as ReactNode)];
}
const find = (node: ReactNode, type: unknown) => elements(node).find(element => element.type === type);
const noop = () => undefined;

test('an open proposal converts once and links to its draft', async () => {
  let calls = api({ post: [200, { proposal: proposal({ status: 'converted', draft_id: DRAFT }), draft_id: DRAFT }] });
  const result = await convertProposal(ID, 'k-1');
  expect(result).toEqual({ kind: 'converted', draftId: DRAFT });
  expect(posts(calls)).toEqual([{ method: 'POST', path: `/v1/policy/advisor/proposals/${ID}/convert`, body: '{}', key: 'k-1' }]);
  const notice = render(<AdvisorNoticeView id={ID} notice={result} />);
  expect(notice).toContain(CONVERTED_TEXT);
  expect(notice).toContain(`href="/govern/policies/drafts/${DRAFT}"`);
  api({ post: refusal(409, 'not_open') });
  const again = await convertProposal(ID, 'k-2');
  expect(again).toEqual({ kind: 'refused', reason: 'not_open' });
  expect(render(<AdvisorNoticeView id={ID} notice={again} />)).toContain(ADVISOR_REASON_TEXT.not_open);
  calls = api({ reject: true });
  expect(await convertProposal(ID, 'k-3')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(posts(calls), 'a convert is sent once').toHaveLength(1);
  api({ post: [200, { proposal: proposal(), draft_id: 'not-a-draft' }] });
  expect(await convertProposal(ID, 'k-4')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  api({ get: proposal({ status: 'converted', converted_by: ME, converted_at: at, draft_id: DRAFT }) });
  let html = await detail();
  expect(html).toContain(`href="/govern/policies/drafts/${DRAFT}"`);
  expect(html).not.toContain('>Add to policy draft</button>');
  expect(html).not.toContain('>Dismiss</button>');
  api();
  html = await detail();
  expect(html).toContain('>Add to policy draft</button>');
  expect(html).toContain('>Dismiss</button>');
  api({ get: proposal({ rule: 'unused_permission', action: { kind: 'delegation_narrow', convertible: false, params: { delegation_id: uuid(4), capability: 'crm.read' } } }) });
  html = await detail();
  expect(html, 'a delegation change is never added to a draft').not.toContain('>Add to policy draft</button>');
  expect(html).toContain('>Dismiss</button>');
});

test('dismiss needs a reason of 1 to 500 characters', async () => {
  for (const reason of ['', '   ', 'x'.repeat(501), 'bad\u0007bell']) {
    const calls = api();
    expect(await dismissProposal(ID, reason, 'k'), JSON.stringify(reason)).toEqual({ kind: 'invalid' });
    expect(posts(calls), 'nothing is sent').toEqual([]);
  }
  expect(dismissProblem('x'.repeat(500))).toBeNull();
  expect(dismissProblem(' line one\nline two\tend ')).toBeNull();
  expect(dismissProblem('x'.repeat(501))).toBe('too_long');
  const calls = api({ post: [200, proposal({ status: 'dismissed' })] });
  const result = await dismissProposal(ID, '  not useful  ', 'k-2');
  expect(result).toEqual({ kind: 'dismissed' });
  expect(posts(calls)).toEqual([{ method: 'POST', path: `/v1/policy/advisor/proposals/${ID}/dismiss`, body: '{"reason":"not useful"}', key: 'k-2' }]);
  expect(render(<AdvisorNoticeView id={ID} notice={result} />)).toContain(DISMISSED_TEXT);
  const html = render(<AdvisorActionsView id={ID} title="Pre-approve" convertible open state={{ ...INITIAL_ADVISOR, asking: 'dismiss' }}
    onAsk={() => undefined} onConfirm={async () => undefined} onCancel={() => undefined} />);
  expect(html).toContain('Dismiss this suggestion?');
  expect(html).toContain('>Reason</label>');
  const rejected = api({ reject: true });
  expect(await dismissProposal(ID, 'stale', 'k-3')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(posts(rejected), 'a dismissal is sent once').toHaveLength(1);
});

test('a suggestion no longer open keeps its actions in place for the notice', async () => {
  const page = async () => {
    const tree = await AdvisorProposalPage({ params: Promise.resolve({ id: ID }) });
    return { tree, actions: find(tree, DetailPanel)?.props.actions };
  };
  for (const closed of [proposal({ status: 'converted', converted_by: ME, converted_at: at, draft_id: DRAFT }),
    proposal({ status: 'dismissed', dismissed_by: ME, dismissed_at: at, dismiss_reason: 'not useful' })]) {
    api({ get: closed });
    const { tree, actions } = await page();
    expect(actions?.type, closed.status).toBe(AdvisorActions);
    expect(actions?.props.open, closed.status).toBe(false);
    const html = render(tree);
    expect(html, closed.status).not.toContain('>Add to policy draft</button>');
    expect(html, closed.status).not.toContain('>Dismiss</button>');
  }
  api();
  expect((await page()).actions?.props.open).toBe(true);
  api({ capabilities: AUDITOR });
  expect((await page()).actions).toBeUndefined();
});

test('a suggestion no longer open shows the notice without its buttons', () => {
  const view = (open: boolean, state: typeof INITIAL_ADVISOR) => render(<AdvisorActionsView id={ID} title="Pre-approve" convertible open={open}
    state={state} onAsk={noop} onConfirm={async () => undefined} onCancel={noop} />);
  const converted = view(false, { ...INITIAL_ADVISOR, notice: { kind: 'converted', draftId: DRAFT } });
  expect(converted).toContain(CONVERTED_TEXT);
  expect(converted).toContain(`href="/govern/policies/drafts/${DRAFT}"`);
  expect(converted).not.toContain('>Add to policy draft</button>');
  expect(converted).not.toContain('>Dismiss</button>');
  const dismissed = view(false, { ...INITIAL_ADVISOR, notice: { kind: 'dismissed' } });
  expect(dismissed).toContain(DISMISSED_TEXT);
  expect(dismissed).not.toContain('>Add to policy draft</button>');
  expect(dismissed).not.toContain('>Dismiss</button>');
  const open = view(true, INITIAL_ADVISOR);
  expect(open).toContain('>Add to policy draft</button>');
  expect(open).toContain('>Dismiss</button>');
});

test('a change-approver gets PermissionDenied on the advisor tab and no read', async () => {
  for (const page of [() => list(), () => detail()]) {
    let calls = api({ capabilities: CHECKER });
    let html = await page();
    expect(html).toContain('You do not have permission');
    expect(html).toContain('<code class="ag-code">agent.manage</code>');
    expect(advisorReads(calls)).toEqual([]);
    calls = api({ capabilities: [...OPERATOR, 'audit.read'], packs: [] });
    html = await page();
    expect(html).toContain('Not found');
    expect(advisorReads(calls)).toEqual([]);
  }
  const who = (capabilities: string[]) => ({ principalId: ME, tenantId: 't', displayName: 'P', role: 'r', bootstrapAdmin: false, groups: [], idleExpiresAt: at, absoluteExpiresAt: at, capabilities });
  expect([OPERATOR, AUDITOR, CHECKER, ['agent.manage'], ['break_glass.approve_beyond_cap']].map(caps => mayReadAdvisor(who(caps)))).toEqual([true, true, false, true, false]);
  api({ capabilities: AUDITOR });
  const html = await list();
  expect(html).toContain('<h1>Policy advisor</h1>');
  expect(html, 'an auditor reads but does not run').not.toContain('>Run now</button>');
  const source = readFileSync(new URL('../../areas/govern/advisor.ts', import.meta.url), 'utf8');
  expect(source.match(/^import .*lib\/session\/session.*$/gm), 'the session is imported for its type only').toEqual([expect.stringMatching(/^import type /)]);
});

test('an unknown rule or a long cursor renders the bad-address state', async () => {
  const bad: Query[] = [{ rule: 'sometimes' }, { cursor: 'a'.repeat(129) }, { status: ['open', 'dismissed'] }, { status: 'pending' }, { cursor: 'a/b' }];
  for (const query of bad) {
    const calls = api();
    const html = await list(query);
    expect(html, JSON.stringify(query)).toContain('This list address is not valid');
    expect(advisorReads(calls)).toEqual([]);
  }
  const calls = api({ list: { items: [proposal()], next_cursor: 'next-1' } });
  const html = await list({ status: 'dismissed', rule: 'unused_permission', cursor: 'a'.repeat(128) });
  expect(html).not.toContain('This list address is not valid');
  expect(advisorReads(calls).map(call => call.path)).toContain(`/v1/policy/advisor/proposals?status=dismissed&rule=unused_permission&cursor=${'a'.repeat(128)}&limit=50`);
  expect(html).toContain('href="/govern/policies/advisor?status=dismissed&amp;rule=unused_permission&amp;cursor=next-1"');
  expect(advisorPage(new URLSearchParams('cursor=abc_-%3D'))).toEqual({ cursor: 'abc_-=', filters: {}, invalid: false });
});

test('the advisor tab shows the runner status and its suggestions as text', async () => {
  api({ list: { items: [proposal({ title: '<b>loud</b>', agent_name: null })], next_cursor: null } });
  let html = await list();
  expect(html).toContain('7 days');
  expect(html).toContain('<dd>Never</dd>');
  expect(html).toContain('<dd>3</dd>');
  expect(html).toContain('&lt;b&gt;loud&lt;/b&gt;');
  expect(html).toContain(`<a href="/govern/policies/advisor/${ID}">Always approved</a>`);
  expect(html).toContain(AGENT);
  expect(html).toContain('>Run now</button>');
  expect(html).toContain('>Refresh</button>');
  expect(html).not.toContain('style=');
  api({ status: [503, {}] });
  html = await list();
  expect(html).toContain('<dd>Unknown</dd>');
  expect(html).toContain('Pre-approve crm.read for Billing bot');
  const broken = proposal();
  delete (broken as Record<string, unknown>).evidence;
  api({ list: { items: [proposal(), broken], next_cursor: null } });
  expect(await list(), 'one item that does not read is the retry state').toContain('Something went wrong');
});

test('the advisor detail shows the evidence and who dismissed it', async () => {
  let calls = api({ get: proposal({ status: 'dismissed', dismissed_by: ME, dismissed_at: at, dismiss_reason: '<i>duplicate</i>', rule: 'clustered_denials', reason: 'policy_unmatched' }) });
  let html = await detail();
  expect(html).toContain('<dt>Dismissed by</dt><dd>You</dd>');
  expect(html).toContain('&lt;i&gt;duplicate&lt;/i&gt;');
  expect(html).toContain('<dt>Denial reason</dt><dd>policy_unmatched</dd>');
  expect(html).toContain(RULE_TEXT.clustered_denials);
  expect(html).toContain('<dt>Held</dt><dd>12</dd>');
  expect(html).toContain('<dt>Daily limit</dt><dd>40</dd>');
  expect(html).toContain(uuid(9));
  expect(html).not.toContain('>Dismiss</button>');
  expect(html).not.toContain('style=');
  expect(advisorReads(calls).map(call => call.path)).toEqual([`/v1/policy/advisor/proposals/${ID}`]);
  api({ capabilities: AUDITOR });
  html = await detail();
  expect(html).toContain('Pre-approve crm.read for Billing bot');
  expect(html, 'reading needs no policy.draft but deciding does').not.toContain('>Dismiss</button>');
  calls = api();
  expect(await detail('not-an-id')).toContain('Not found');
  expect(advisorReads(calls)).toEqual([]);
});

test('run now reports its counts and a throttled run says to wait', async () => {
  let calls = api({ post: [200, { ran_at: at, created: 2, unchanged: 1, open: 5 }] });
  const ran = await runAdvisorNow('k-1');
  expect(ran).toEqual({ kind: 'ran', created: 2, unchanged: 1, open: 5 });
  expect(posts(calls)).toEqual([{ method: 'POST', path: '/v1/policy/advisor/run', body: '{}', key: 'k-1' }]);
  expect(render(<RunNotice result={ran} />)).toContain('The advisor ran: 2 new, 1 unchanged, 5 open.');
  api({ post: refusal(429, 'run_throttled') });
  const throttled = await runAdvisorNow('k-2');
  expect(throttled).toEqual({ kind: 'throttled' });
  expect(render(<RunNotice result={throttled} />)).toContain(THROTTLED_TEXT);
  calls = api({ reject: true });
  expect(await runAdvisorNow('k-3')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(posts(calls), 'a run is sent once').toHaveLength(1);
});

test('a suggestion closed elsewhere closes its dialog', () => {
  const html = render(<AdvisorActionsView id={ID} title="Pre-approve" convertible open={false} state={{ ...INITIAL_ADVISOR, asking: 'dismiss' }}
    onAsk={noop} onConfirm={async () => undefined} onCancel={noop} />);
  expect(html).not.toContain('role="dialog"');
  expect(html).not.toContain('Dismiss this suggestion?');
});

test('the advisor actions are mounted without a key so a refresh keeps their notice', async () => {
  const keys = [];
  for (const get of [proposal(), proposal({ status: 'dismissed', dismissed_by: ME, dismissed_at: at, dismiss_reason: 'not useful' })]) {
    api({ get });
    keys.push(find(await AdvisorProposalPage({ params: Promise.resolve({ id: ID }) }), DetailPanel)?.props.actions.key);
  }
  expect(keys).toEqual([null, null]);
});
