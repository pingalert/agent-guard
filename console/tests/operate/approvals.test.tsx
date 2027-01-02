import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ReactElement } from 'react';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ApprovalPage from '../../app/(console)/operate/approvals/[id]/page';
import ApprovalsPage from '../../app/(console)/operate/approvals/page';
import { ApprovalDecision, ApprovalDecisionView, type DecisionState, DecisionNotice, INITIAL_DECISION } from '../../areas/operate/ApprovalDecision';
import {
  ALREADY_CO_APPROVED_TEXT, ALREADY_DECIDED_TEXT, CO_APPROVED_TEXT, CUT_TEXT, type DecideMode, type Decision, DONE_TEXT,
  MORE_DECIDED_TEXT, MORE_PENDING_TEXT, NEEDS_CO_APPROVAL_TEXT, OWN_REQUEST_TEXT, REASON_REFUSED_TEXT, REFUSED_TEXT, RESUMED_TEXT,
  SCOPED_DENY_TEXT, UNKNOWN_CONSEQUENCE_TEXT, WAITING_RESULT_TEXT, WITHHELD_FALLBACK, WITHHELD_TEXT, argumentsText, decide,
  decideMode, inboxRows, parseApproval,
} from '../../areas/operate/approvals';
import { ApprovalLive, type ApprovalLiveProps, InboxLive } from '../../areas/operate/ApprovalsLive';
import usage from '../../lib/api/usage.json';
import { navFor } from '../../lib/nav';
import type { ConsoleSession } from '../../lib/session/session';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
// With `slots` set, useState keeps its values here in call order, so a test can call a control as a function and drive
// its handlers; `index` restarts at every call (one call is one render). usePoll records each call.
const hooks = vi.hoisted(() => ({
  slots: null as unknown[] | null, index: 0, refresh: vi.fn(),
  polls: [] as { fn: () => Promise<boolean>; opts?: { intervalMs?: number } }[],
}));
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
vi.mock('../../lib/session/poll', async importOriginal => ({
  ...await importOriginal<typeof import('../../lib/session/poll')>(),
  usePoll: (fn: () => Promise<boolean>, opts?: { intervalMs?: number }) => { hooks.polls.push({ fn, opts }); },
}));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh }) }));
afterEach(() => {
  hooks.slots = null; hooks.polls = []; hooks.refresh.mockClear();
  vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs();
});

const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const APPROVAL = uuid(1);
const AGENT = uuid(2);
const RUN = uuid(3);
const ME = uuid(7);
const TENANT = uuid(8);
const REQUESTER = uuid(9);
const OTHER = uuid(10);
const at = '2026-12-01T10:00:00Z';
const future = '2099-01-01T00:00:00Z';
const requestId = '01890000-0000-7000-8000-000000000001';
const OPERATOR = ['agent.manage', 'approval.decide', 'approval.deny', 'kill.manage', 'kill.engage'];
const OWNER = ['agent.manage'];
const AUDITOR = ['audit.read', 'directory.read'];
const PACKS = ['agp.core', 'agp.identity', 'exec.temporal'];
const DETAIL = `/v1/approvals/${APPROVAL}`;
const ARGUMENTS = `${DETAIL}/arguments`;
const RESULT = `${DETAIL}/result`;
const EFFECTIVE = '/v1/rbac/effective';

function view(overrides: Record<string, unknown> = {}) {
  return { id: APPROVAL, tenant_id: TENANT, kind: 'tool_invoke', agent_run_id: RUN, capability: 'payments.refund', tool_version: 3,
    resource: { type: 'invoice', id: uuid(5) }, environment: 'prod-saas', args_ref: 'tenant/hitl/args-ref-marker',
    args_sha256: 'a'.repeat(64), risk_score: 72, risk_breakdown: [{ factor: 'amount', points: 40 }, { factor: 'new_payee', points: 32 }],
    state: 'pending', requester_principal_id: REQUESTER, decider_principal_id: null, created_at: at, expires_at: future,
    decided_at: null, token_state: 'none', resume_state: 'waiting', resumed_at: null, agent_id: AGENT, agent_name: 'Support Copilot',
    high_consequence: false, co_approver_principal_ids: [], co_approvals_needed: 0, ...overrides };
}
const parsed = (overrides: Record<string, unknown> = {}) => parseApproval(view(overrides))!;
function args(overrides: Record<string, unknown> = {}) {
  return { schema_version: 'approval-arguments.v1', approval_id: APPROVAL, args_sha256: 'a'.repeat(64), state: 'redacted',
    arguments: { invoice: 'INV-7', amount: 120 }, withheld_reason: null, redaction: { rules_version: 'secret-scan.v1', redacted_count: 2 },
    ...overrides };
}
function session(capabilities: string[]) {
  return { principal_id: ME, tenant_id: TENANT, display_name: 'Avery Stone', role: 'operator', capabilities, bootstrap_admin: false,
    groups: [], idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z' };
}
const error = (details: string[] = []) => ({ code: 'X', message: 'internal detail text', request_id: requestId, details });

type Answer = { status?: number; body: unknown } | 'network';
type Call = { method: string; path: string; passive: boolean; key: string | null; body: unknown; csrf: string | null };

/** The control API as the pages and controls reach it: answers by method and path (with its query), recording each call. */
function api(overrides: Record<string, Answer> = {}, capabilities = OPERATOR, packs = PACKS) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const answers: Record<string, Answer> = {
    '/auth/session': { body: session(capabilities) },
    '/api/v1/packs': { body: { packs: packs.map(pack_id => ({ pack_id, enabled: true })) } },
    '/v1/approvals': { body: { items: [view()] } },
    [DETAIL]: { body: view() },
    [ARGUMENTS]: { body: args() },
    [RESULT]: { status: 404, body: error() },
    [EFFECTIVE]: { body: { actions: [{ action: 'approval.decide', decision: 'allow' }, { action: 'approval.deny', decision: 'allow' }] } },
    [`POST ${DETAIL}/approve`]: { body: view({ state: 'approved', decider_principal_id: ME, decided_at: at }) },
    [`POST ${DETAIL}/deny`]: { body: view({ state: 'denied', decider_principal_id: ME, decided_at: at }) },
    [`POST ${DETAIL}/co-approve`]: { body: view({ co_approver_principal_ids: [ME] }) },
    ...overrides,
  };
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    const headers = new Headers(init.headers);
    calls.push({ method, path: pathname + search, passive: headers.get('X-AG-Passive') === '1', key: headers.get('Idempotency-Key'),
      body: init.body, csrf: headers.get('X-CSRF-Token') });
    const prefix = method === 'GET' ? '' : `${method} `;
    const answer = answers[prefix + pathname + search] ?? answers[prefix + pathname];
    if (answer === 'network') throw new TypeError('network down');
    if (!answer) return new Response(null, { status: 404 });
    return Response.json(answer.body, { status: answer.status ?? 200 });
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.path.startsWith('/v1/')).map(call => call.path);
const flush = () => new Promise(resolve => setTimeout(resolve, 0));
const detail = async (id = APPROVAL) => render(await ApprovalPage({ params: Promise.resolve({ id }) }));
const inbox = async (query: Record<string, string | string[]> = {}) => render(await ApprovalsPage({ searchParams: Promise.resolve(query) }));
const viewer = (capabilities = OPERATOR) => ({ principalId: ME, capabilities });
const BOTH: DecideMode = { approve: true, coApprove: true, deny: 'any', note: null };

function control(mode: DecideMode = BOTH) {
  hooks.index = 0;
  return ApprovalDecision({ view: parsed(), mode }).props as Parameters<typeof ApprovalDecisionView>[0];
}
async function confirm(decision: Decision, reason?: string) {
  control().onAsk(decision);
  control().onConfirm(reason);
  await flush();
}
function notice() {
  const shown = control().state.notice!;
  const saved = hooks.slots;
  hooks.slots = null;
  const html = render(<DecisionNotice id={APPROVAL} notice={shown} />);
  hooks.slots = saved;
  return html;
}
/**
 * Renders the detail page with every hook in a slot, then again with the decision control's state set to `state`, as a
 * decision leaves it when its refresh renders the page anew; fails unless the page still mounts the control.
 */
async function detailAfter(state: DecisionState) {
  hooks.slots = [];
  hooks.index = 0;
  await detail();
  const slot = hooks.slots.indexOf(INITIAL_DECISION);
  expect(slot, 'the decision control stays mounted on the fresh view').toBeGreaterThanOrEqual(0);
  hooks.slots[slot] = state;
  hooks.index = 0;
  const html = await detail();
  hooks.slots = null;
  return html;
}
/** Renders a live control: its own hooks keep their slots, the tree below renders with React's own. */
function rendered(element: () => ReactElement) {
  hooks.index = 0;
  hooks.polls = [];
  const tree = element();
  const saved = hooks.slots;
  hooks.slots = null;
  const html = render(tree);
  hooks.slots = saved;
  return html;
}

test('a decision by someone else hides the buttons on the next poll', async () => {
  api();
  hooks.slots = [];
  const props: ApprovalLiveProps = { initial: parsed(), viewer: viewer(), effective: null, mayDecide: true, links: { agent: true, run: true } };
  const live = () => rendered(() => ApprovalLive(props));
  let html = live();
  expect(hooks.polls).toHaveLength(1);
  expect(hooks.polls[0].opts).toEqual({ intervalMs: 10_000 });
  expect(html).toContain('>Approve</button>');
  expect(html).toContain('>Deny</button>');
  let calls = api({ [DETAIL]: { body: view({ state: 'approved', decider_principal_id: OTHER, decided_at: at }) } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(calls.map(call => [call.path, call.passive])).toEqual([[DETAIL, true]]);
  html = live();
  for (const button of ['>Approve</button>', '>Deny</button>', '>Co-approve</button>']) expect(html).not.toContain(button);
  expect(html).toContain(`<dt>Decided by</dt><dd><span class="ag-copyable"><code class="ag-code">${OTHER}</code>`);
  expect(html).toContain('>Approved</span>');
  calls = api({ [DETAIL]: { status: 503, body: error() } });
  expect(await hooks.polls[0].fn(), 'a failed read backs off').toBe(false);
  expect(live(), 'and keeps what it showed').toContain(`<code class="ag-code">${OTHER}</code>`);
  api({ [DETAIL]: { body: view({ state: 'approved', decider_principal_id: OTHER, decided_at: at, resume_state: 'resumed', resumed_at: at }) } });
  expect(await hooks.polls[0].fn(), 'approved and waiting to run is still polled').toBe(true);
  live();
  html = live();
  expect(html).toContain(RESUMED_TEXT);
  expect(html).toContain('<dt>Run state</dt><dd>Ran</dd>');
  calls = api();
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(calls, 'a decided call that ran is not polled').toEqual([]);
  hooks.slots = [];
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { assign, pathname: `/operate/approvals/${APPROVAL}`, search: '' } });
  live();
  api({ [DETAIL]: { status: 401, body: {} } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(assign).toHaveBeenCalledWith(`/auth/login?return=%2Foperate%2Fapprovals%2F${APPROVAL}`);
});

test('approve answered 412 says it was already decided and shows the fresh state', async () => {
  const calls = api({ [`POST ${DETAIL}/approve`]: { status: 412, body: error() } });
  hooks.slots = [];
  await confirm('approve');
  expect(calls.filter(call => call.method === 'POST')).toHaveLength(1);
  expect(control().state).toEqual({ asking: null, busy: false, notice: { decision: 'approve', result: { kind: 'already_decided' } } });
  const html = notice();
  expect(html).toContain(ALREADY_DECIDED_TEXT);
  expect(html).toContain('role="status"');
  expect(html).not.toContain('internal detail text');
  expect(hooks.refresh, 'the fresh state is read again').toHaveBeenCalledTimes(1);
  hooks.slots = null;
  api({ [`POST ${DETAIL}/deny`]: { status: 412, body: error() }, [`POST ${DETAIL}/co-approve`]: { status: 412, body: error() } });
  expect(await decide(APPROVAL, 'deny', undefined, 'k-1')).toEqual({ kind: 'already_decided' });
  expect(await decide(APPROVAL, 'co_approve', undefined, 'k-2')).toEqual({ kind: 'already_co_approved' });
  expect(render(<DecisionNotice id={APPROVAL} notice={{ decision: 'co_approve', result: { kind: 'already_co_approved' } }} />))
    .toContain(ALREADY_CO_APPROVED_TEXT);
  api({ [DETAIL]: { body: view({ state: 'denied', decider_principal_id: OTHER, decided_at: at }) } });
  const fresh = await detailAfter({ asking: null, busy: false, notice: { decision: 'approve', result: { kind: 'already_decided' } } });
  expect(fresh, 'the notice outlives the refresh').toContain(ALREADY_DECIDED_TEXT);
  expect(fresh).toContain('<dt>Run state</dt><dd>Will not run</dd>');
  expect(fresh).toContain('>Denied</span>');
  expect(fresh).toContain(`<dt>Decided by</dt><dd><span class="ag-copyable"><code class="ag-code">${OTHER}</code>`);
  for (const button of ['>Approve</button>', '>Deny</button>', '>Co-approve</button>']) expect(fresh).not.toContain(button);
});

test('409 run_ended says the run ended and the call will never run', async () => {
  api({ [`POST ${DETAIL}/approve`]: { status: 409, body: error(['reason=run_ended']) } });
  hooks.slots = [];
  await confirm('approve', 'checked the invoice');
  expect(control().state.notice).toEqual({ decision: 'approve', result: { kind: 'run_ended' } });
  const html = notice();
  expect(html).toContain('this call will never run');
  expect(html).toContain('role="alert"');
  expect(html).not.toContain('internal detail text');
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  hooks.slots = null;
  api({ [`POST ${DETAIL}/approve`]: { status: 409, body: error() } });
  expect(await decide(APPROVAL, 'approve', undefined, 'k-1'), 'only the named reason means the run ended').toEqual({ kind: 'already_decided' });
  api({ [DETAIL]: { body: view({ state: 'expired' }) } });
  const fresh = await detailAfter({ asking: null, busy: false, notice: { decision: 'approve', result: { kind: 'run_ended' } } });
  expect(fresh, 'the notice outlives the refresh').toContain('this call will never run');
  expect(fresh).toContain('>Expired</span>');
  expect(fresh).toContain('<dt>Run state</dt><dd>Will not run</dd>');
  for (const button of ['>Approve</button>', '>Deny</button>', '>Co-approve</button>']) expect(fresh).not.toContain(button);
});

test('a retried approve reuses its key and a changed reason gets a new one', async () => {
  const noop = () => undefined;
  const dialog = (asking: Decision) => render(<ApprovalDecisionView view={parsed()} mode={BOTH} state={{ asking, busy: false, notice: null }}
    onAsk={noop} onConfirm={noop} onCancel={noop} />);
  expect(dialog('approve')).toContain('Approve this held call?');
  expect(dialog('approve')).toContain('Held call <strong>payments.refund by Support Copilot</strong>');
  expect(dialog('approve')).toContain('Reason (optional)');
  expect(dialog('deny')).toContain('<button type="button" class="ag-button ag-button-danger">Deny</button></div></div>');
  expect(dialog('co_approve')).toContain('Co-approve this held call?');
  expect(dialog('co_approve')).not.toContain('<textarea');
  const calls = api({ [`POST ${DETAIL}/approve`]: 'network' });
  hooks.slots = [];
  await confirm('approve', 'checked');
  await confirm('approve', 'checked');
  expect(calls).toHaveLength(4);
  const key = calls[0].key;
  expect(key).toMatch(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
  for (const call of calls) {
    expect(call).toStrictEqual({ method: 'POST', path: `${DETAIL}/approve`, passive: false, key, body: '{"reason":"checked"}', csrf: 'c1' });
  }
  expect(control().state.notice?.result).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(hooks.refresh).not.toHaveBeenCalled();
  await confirm('approve', 'checked twice');
  expect(calls).toHaveLength(6);
  expect(calls[4].key).not.toBe(key);
  expect(calls[5].key).toBe(calls[4].key);
  const answered = api();
  await confirm('co_approve');
  await confirm('approve');
  await confirm('approve');
  expect(answered.map(call => [call.path, call.body])).toEqual([[`${DETAIL}/co-approve`, undefined], [`${DETAIL}/approve`, undefined],
    [`${DETAIL}/approve`, undefined]]);
  expect(answered[2].key, 'an answered decision starts the next with a fresh key').not.toBe(answered[1].key);
  expect(control().state.notice).toEqual({ decision: 'approve', result: { kind: 'done' } });
  expect(notice()).toContain(DONE_TEXT.approve);
  expect(hooks.refresh).toHaveBeenCalledTimes(3);
});

test('high-consequence with one co-approval needed offers Co-approve only and says why', async () => {
  const now = new Date(at);
  expect(decideMode(viewer(), null, parsed({ high_consequence: true, co_approvals_needed: 1 }), now))
    .toEqual({ approve: false, coApprove: true, deny: 'any', note: NEEDS_CO_APPROVAL_TEXT });
  expect(decideMode(viewer(), null, parsed({ high_consequence: true, co_approvals_needed: 0, co_approver_principal_ids: [OTHER] }), now))
    .toEqual({ approve: true, coApprove: false, deny: 'any', note: null });
  expect(decideMode(viewer(), null, parsed(), now)).toEqual({ approve: true, coApprove: false, deny: 'any', note: null });
  api({ [DETAIL]: { body: view({ high_consequence: true, co_approvals_needed: 1 }) } });
  const html = await detail();
  expect(html).toContain('>Co-approve</button>');
  expect(html).not.toContain('>Approve</button>');
  expect(html).toContain(NEEDS_CO_APPROVAL_TEXT);
});

test('once its co-approvals are met a decider is offered Approve and not Co-approve', async () => {
  const now = new Date(at);
  expect(decideMode(viewer(), null, parsed({ high_consequence: true, co_approvals_needed: 0, co_approver_principal_ids: [OTHER] }), now))
    .toEqual({ approve: true, coApprove: false, deny: 'any', note: null });
  expect(decideMode(viewer(), null, parsed({ high_consequence: true, co_approvals_needed: 1, co_approver_principal_ids: [OTHER] }), now),
    'Co-approve stays while one is still missing').toEqual({ approve: false, coApprove: true, deny: 'any', note: NEEDS_CO_APPROVAL_TEXT });
  expect(decideMode(viewer(), null, parsed({ high_consequence: false, co_approvals_needed: 0 }), now).coApprove).toBe(false);
  api({ [DETAIL]: { body: view({ high_consequence: true, co_approvals_needed: 0, co_approver_principal_ids: [OTHER] }) } });
  const html = await detail();
  expect(html).toContain('>Approve</button>');
  expect(html).not.toContain('>Co-approve</button>');
});

test('a decided request hides its waiting time expiry and co-approvals still needed', async () => {
  api();
  const pending = await inbox();
  expect(pending).toContain('>Waiting since</th>');
  expect(pending).toContain('>Expires</th>');
  const open = await detail();
  expect(open).toContain('<dt>Expires</dt>');
  expect(open).toContain('<dt>Co-approvals still needed</dt>');
  for (const state of ['approved', 'denied', 'expired']) {
    api({ '/v1/approvals': { body: { items: [view({ state })] } }, [DETAIL]: { body: view({ state, decided_at: state === 'expired' ? null : at }) } });
    const list = await inbox({ state });
    expect(list, state).toContain('>Requester</th>');
    expect(list, state).not.toContain('>Waiting since</th>');
    expect(list, state).not.toContain('>Expires</th>');
    const shown = await detail();
    expect(shown, state).toContain('<dt>Created</dt>');
    expect(shown, state).not.toContain('<dt>Expires</dt>');
    expect(shown, state).not.toContain('<dt>Co-approvals still needed</dt>');
  }
  api({ [DETAIL]: { body: view({ expires_at: at }) } });
  expect(await detail(), 'a pending request past its deadline shows as expired').not.toContain('<dt>Expires</dt>');
});

test('a co-approver is not offered Approve', () => {
  const now = new Date(at);
  expect(decideMode(viewer(), null, parsed({ high_consequence: true, co_approvals_needed: 0, co_approver_principal_ids: [ME] }), now))
    .toEqual({ approve: false, coApprove: false, deny: 'any', note: CO_APPROVED_TEXT });
  // A co-approval that no longer counts: the API would take their approval, but here a third person decides.
  expect(decideMode(viewer(), null, parsed({ high_consequence: true, co_approvals_needed: 1, co_approver_principal_ids: [ME] }), now))
    .toEqual({ approve: false, coApprove: false, deny: 'any', note: CO_APPROVED_TEXT });
  expect(decideMode(viewer(), null, parsed({ high_consequence: null, co_approver_principal_ids: [ME] }), now))
    .toEqual({ approve: false, coApprove: false, deny: 'any', note: CO_APPROVED_TEXT });
  expect(decideMode(viewer(), null, parsed({ co_approver_principal_ids: [ME] }), now), 'an ordinary call needs no second approver')
    .toEqual({ approve: true, coApprove: false, deny: 'any', note: null });
});

test('high_consequence null offers both with the note', async () => {
  expect(decideMode(viewer(), null, parsed({ high_consequence: null }), new Date(at)))
    .toEqual({ approve: true, coApprove: true, deny: 'any', note: UNKNOWN_CONSEQUENCE_TEXT });
  api({ [DETAIL]: { body: view({ high_consequence: null }) } });
  const html = await detail();
  expect(html).toContain('>Approve</button>');
  expect(html).toContain('>Co-approve</button>');
  expect(html).toContain(UNKNOWN_CONSEQUENCE_TEXT);
  expect(html).toContain('<dt>High consequence</dt><dd>Unknown</dd>');
});

test('the requester gets no decision buttons', async () => {
  const none = { approve: false, coApprove: false, deny: 'none', note: null };
  expect(decideMode(viewer(), null, parsed({ requester_principal_id: ME }), new Date(at))).toEqual(none);
  expect(decideMode(viewer(), null, parsed({ expires_at: at }), new Date(at)), 'nor anyone once it expired').toEqual(none);
  expect(decideMode(viewer(), null, parsed({ state: 'approved' }), new Date(at))).toEqual(none);
  const calls = api({ [DETAIL]: { body: view({ requester_principal_id: ME }) } });
  const html = await detail();
  expect(html).toContain(OWN_REQUEST_TEXT);
  expect(html).toContain('<dt>Requester</dt><dd>You</dd>');
  for (const button of ['>Approve</button>', '>Deny</button>', '>Co-approve</button>']) expect(html).not.toContain(button);
  expect(reads(calls)).not.toContain(EFFECTIVE);
  api({ '/v1/approvals': { body: { items: [view({ requester_principal_id: ME })] } } });
  expect(await inbox()).toContain('<td>Your request</td>');
});

test('a scoped agent-owner sees Deny with its note and no Approve', async () => {
  const scoped = [{ action: 'approval.deny', decision: 'scoped' as const }];
  expect(decideMode(viewer(OWNER), scoped, parsed({ high_consequence: null }), new Date(at)))
    .toEqual({ approve: false, coApprove: false, deny: 'scoped', note: null });
  expect(decideMode(viewer(OWNER), [], parsed(), new Date(at)).deny).toBe('none');
  expect(decideMode(viewer(OWNER), [{ action: 'approval.deny', decision: 'allow' }], parsed(), new Date(at)).deny).toBe('any');
  expect(decideMode(viewer(OWNER), null, parsed(), new Date(at)).deny, 'without the explanation only the session counts').toBe('none');
  const calls = api({ [EFFECTIVE]: { body: { actions: [{ action: 'approval.deny', decision: 'scoped' }, { action: 'approval.decide', decision: 'deny' }] } } }, OWNER);
  const html = await detail();
  expect(reads(calls)).toContain(EFFECTIVE);
  expect(html).toContain('>Deny</button>');
  expect(html).toContain(SCOPED_DENY_TEXT);
  expect(html).not.toContain('>Approve</button>');
  expect(html).not.toContain('>Co-approve</button>');
  api({ [EFFECTIVE]: { body: { actions: [{ action: 'approval.deny', decision: 'deny' }] } } }, OWNER);
  expect(await detail()).not.toContain('>Deny</button>');
  api({ [EFFECTIVE]: { status: 503, body: error() } });
  const fallback = await detail();
  expect(fallback, 'an operator still denies when the explanation fails').toContain('>Deny</button>');
  expect(fallback).not.toContain(SCOPED_DENY_TEXT);
});

test('withheld arguments show the fixed reason and no arguments', async () => {
  for (const reason of ['classification_withheld', 'classification_unknown', 'pii_withheld', 'unsafe_output']) {
    api({ [ARGUMENTS]: { body: args({ state: 'withheld', arguments: null, withheld_reason: reason }) } });
    const html = await detail();
    expect(html).toContain(WITHHELD_TEXT[reason]);
    expect(html).toContain('<dt>State</dt><dd>Withheld</dd>');
    expect(html).not.toContain('<pre');
    expect(html).not.toContain('INV-7');
  }
  api({ [ARGUMENTS]: { body: args({ state: 'withheld', arguments: { invoice: 'INV-7' }, withheld_reason: 'later_reason' }) } });
  const unknown = await detail();
  expect(unknown).toContain(`<p>${WITHHELD_FALLBACK}</p>`);
  expect(unknown).not.toContain('INV-7');
  api({ [ARGUMENTS]: { status: 412, body: error() } });
  expect(await detail()).toContain('The stored arguments no longer match this request');
  api({ [DETAIL]: { body: view({ state: 'approved', resume_state: 'resumed', resumed_at: at }) },
    [RESULT]: { body: { schema_version: 'approval-result.v1', approval_id: APPROVAL, state: 'withheld', output: null, withheld_reason: 'too_large',
      output_sha256: '', redactions: 0, resumed_at: at } } });
  expect(await detail()).toContain(WITHHELD_TEXT.too_large);
});

test('arguments render as text and are cut at 64 KiB with a note', async () => {
  api({ [ARGUMENTS]: { body: args({ arguments: { note: '<script>alert(1)</script>' } }) } });
  const html = await detail();
  expect(html).toContain('<pre class="ag-code">{\n  &quot;note&quot;: &quot;&lt;script&gt;alert(1)&lt;/script&gt;&quot;\n}</pre>');
  expect(html).not.toContain('<script>');
  expect(html).toContain('<dt>Redactions</dt><dd>2</dd>');
  expect(html).toContain(`<code class="ag-code">${'a'.repeat(64)}</code>`);
  expect(html).not.toContain(CUT_TEXT);
  const long = argumentsText({ text: 'x'.repeat(70_000) });
  expect(long.cut).toBe(true);
  expect(long.text).toHaveLength(65_536);
  expect(argumentsText({ a: 1 })).toEqual({ text: '{\n  "a": 1\n}', cut: false });
  expect(argumentsText(undefined)).toEqual({ text: 'null', cut: false });
  api({ [ARGUMENTS]: { body: args({ arguments: { text: 'x'.repeat(70_000) } }) } });
  expect(await detail()).toContain(CUT_TEXT);
});

test('args_ref never appears in the page', async () => {
  expect(Object.keys(parsed())).not.toContain('args_ref');
  expect(JSON.stringify(parsed())).not.toContain('args-ref-marker');
  for (const entry of usage.filter(call => call.id.startsWith('approvals.'))) {
    expect(entry.fields.join(' '), entry.id).not.toContain('args_ref');
  }
  api();
  expect(await detail()).not.toContain('args-ref-marker');
  expect(await inbox()).not.toContain('args-ref-marker');
});

test('pending sorts oldest first, decided newest first, cut at 200 with a note', async () => {
  const items = Array.from({ length: 200 }, (_, n) => parsed({ id: uuid(100 + n), capability: `tool.n${100 + n}` }));
  expect(inboxRows(items, 'pending')).toEqual({ rows: items, more: true });
  expect(inboxRows(items.slice(0, 3), 'denied')).toEqual({ rows: [items[2], items[1], items[0]], more: false });
  expect(inboxRows([...items, parsed()], 'approved').rows[0], 'the API sends at most 200').toEqual(items[199]);
  const calls = api({ '/v1/approvals': { body: { items: items.map(item => view(item)) } } });
  const pending = await inbox();
  expect(reads(calls)).toEqual(['/v1/approvals?state=pending']);
  expect(pending.indexOf('tool.n100')).toBeLessThan(pending.indexOf('tool.n299'));
  expect(pending).toContain(MORE_PENDING_TEXT);
  expect(pending).toContain('aria-current="page">Waiting</a>');
  const decided = api({ '/v1/approvals': { body: { items: items.map(item => view({ ...item, state: 'approved' })) } } });
  const approved = await inbox({ state: 'approved' });
  expect(reads(decided)).toEqual(['/v1/approvals?state=approved']);
  expect(approved.indexOf('tool.n299')).toBeLessThan(approved.indexOf('tool.n100'));
  expect(approved).toContain(MORE_DECIDED_TEXT);
  expect(approved).toContain('aria-current="page">Approved</a>');
  api({ '/v1/approvals': { body: { items: items.slice(1).map(item => view(item)) } } });
  const fewer = await inbox();
  expect(fewer).not.toContain(MORE_PENDING_TEXT);
  expect(fewer).toContain('<td class="ag-table-numeric">72</td>');
  expect(fewer).toContain(`href="/operate/approvals/${uuid(101)}">tool.n101</a>`);
  api({ '/v1/approvals': { body: { items: [view(), { id: 'broken' }] } } });
  expect(await inbox()).toContain('Something went wrong');
});

test('an unknown state renders the bad-address state', async () => {
  for (const query of [{ state: 'held' }, { state: ['pending', 'denied'] }, { cursor: 'abc' }] as Record<string, string | string[]>[]) {
    const calls = api();
    expect(await inbox(query)).toContain('This list address is not valid');
    expect(reads(calls)).toEqual([]);
  }
});

test('with exec.temporal off the deep link renders not found and makes no approvals read', async () => {
  for (const packs of [['agp.core', 'agp.identity'], ['agp.core', 'exec.temporal']]) {
    for (const page of [() => inbox(), () => detail()]) {
      const calls = api({}, OPERATOR, packs);
      expect(await page()).toContain('Not found');
      expect(reads(calls)).toEqual([]);
    }
    const rail = navFor({ capabilities: OPERATOR } as unknown as ConsoleSession, packs);
    expect(rail.flatMap(item => item.children.map(child => child.id))).not.toContain('approvals');
  }
  const rail = navFor({ capabilities: OPERATOR } as unknown as ConsoleSession, PACKS);
  expect(rail.flatMap(item => item.children.map(child => child.id))).toContain('approvals');
  const calls = api();
  expect(await detail('not-an-id')).toContain('Not found');
  expect(reads(calls)).toEqual([]);
});

test('a role without agent.manage gets permission denied and no read', async () => {
  for (const page of [() => inbox(), () => detail()]) {
    const calls = api({}, AUDITOR);
    const html = await page();
    expect(html).toContain('You do not have permission');
    expect(html).toContain('<code class="ag-code">agent.manage</code>');
    expect(reads(calls)).toEqual([]);
  }
  api({ '/v1/approvals': { status: 403, body: error() }, [DETAIL]: { status: 403, body: error() } });
  for (const html of [await inbox(), await detail()]) {
    expect(html).toContain('<code class="ag-code">agent.manage</code>');
    expect(html).not.toContain('internal detail text');
  }
});

test('the co-approval display follows the held-call facts', async () => {
  api({ [DETAIL]: { body: view({ high_consequence: true, co_approvals_needed: 1, co_approver_principal_ids: [ME] }) } });
  const html = await detail();
  expect(html).toContain('<dt>High consequence</dt><dd>Yes</dd>');
  expect(html).toContain('<dt>Co-approvals still needed</dt><dd>1</dd>');
  expect(html).toContain('<dt>Co-approvers</dt><dd><div>You</div></dd>');
  expect(html).toContain(CO_APPROVED_TEXT);
  api({ [DETAIL]: { body: view({ high_consequence: true, co_approvals_needed: 0, co_approver_principal_ids: [ME, OTHER] }) } });
  const both = await detail();
  expect(both).toContain('<dt>Co-approvals still needed</dt><dd>0</dd>');
  expect(both).toContain(`<dt>Co-approvers</dt><dd><div>You</div><div><span class="ag-copyable"><code class="ag-code">${OTHER}</code>`);
  expect(both).toContain(CO_APPROVED_TEXT);
  api();
  const plain = await detail();
  expect(plain).toContain('<dt>High consequence</dt><dd>No</dd>');
  expect(plain).toContain('<dt>Co-approvals still needed</dt><dd>0</dd>');
  expect(plain).toContain('<dt>Co-approvers</dt><dd>None</dd>');
  for (const broken of [{ co_approvals_needed: -1 }, { co_approvals_needed: '1' }, { co_approver_principal_ids: [7] },
    { high_consequence: 'yes' }, { agent_name: 4 }, { decider_principal_id: undefined }, { state: 'held' }]) {
    expect(parseApproval(view(broken)), JSON.stringify(broken)).toBeNull();
  }
});

test('a decision maps 403, 400 and failures to fixed copy', async () => {
  for (const [status, kind] of [[403, 'refused'], [400, 'failed'], [503, 'failed'], [404, 'failed']] as const) {
    api({ [`POST ${DETAIL}/deny`]: { status, body: error() } });
    expect((await decide(APPROVAL, 'deny', 'no', 'k-1')).kind, String(status)).toBe(kind);
  }
  const shown = (result: Parameters<typeof DecisionNotice>[0]['notice']['result'], decision: Decision = 'deny') =>
    render(<DecisionNotice id={APPROVAL} notice={{ decision, result }} />);
  expect(shown({ kind: 'refused' })).toContain(REFUSED_TEXT.deny);
  expect(REFUSED_TEXT.deny).toContain('approval.deny');
  expect(shown({ kind: 'refused' }, 'approve')).toContain(REFUSED_TEXT.approve);
  expect(REFUSED_TEXT.approve).toContain('approval.decide');
  expect(shown({ kind: 'refused' }, 'co_approve')).toContain(REFUSED_TEXT.co_approve);
  expect(REFUSED_TEXT.co_approve).toContain('approval.decide');
  for (const decision of ['approve', 'co_approve'] as const) {
    expect(REFUSED_TEXT[decision], decision).toContain('the directory does not list you');
    expect(REFUSED_TEXT[decision], decision).toContain('add you to the directory');
    expect(REFUSED_TEXT[decision], decision).toContain('sign out and in again');
  }
  expect(shown({ kind: 'failed', outcome: { kind: 'field', fields: {} } })).toContain(REASON_REFUSED_TEXT);
  const retry = shown({ kind: 'failed', outcome: { kind: 'retry', requestId } });
  expect(retry).toContain(requestId);
  expect(retry).toContain(`href="/operate/approvals/${APPROVAL}"`);
  expect(shown({ kind: 'failed', outcome: { kind: 'forbidden' } })).toContain('<code class="ag-code">approval.deny</code>');
  expect(shown({ kind: 'failed', outcome: { kind: 'forbidden' } }, 'approve')).toContain('<code class="ag-code">approval.decide</code>');
  expect(shown({ kind: 'failed', outcome: { kind: 'unauthenticated' } })).toBe('');
  const calls = api({ [`POST ${DETAIL}/deny`]: { status: 401, body: error() } });
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { assign, pathname: `/operate/approvals/${APPROVAL}`, search: '' } });
  hooks.slots = [];
  await confirm('deny', 'not ours');
  expect(calls.map(call => call.body)).toEqual(['{"reason":"not ours"}']);
  expect(assign).toHaveBeenCalledWith(`/auth/login?return=%2Foperate%2Fapprovals%2F${APPROVAL}`);
  expect(hooks.refresh).not.toHaveBeenCalled();
});

test('the detail shows the call, its risk and its result after it ran', async () => {
  let calls = api();
  const html = await detail();
  expect(reads(calls).sort()).toEqual([DETAIL, ARGUMENTS, EFFECTIVE].sort());
  expect(html).toContain('<h2 class="ag-detail-title">payments.refund</h2>');
  expect(html).toContain('<dt>Tool version</dt><dd>3</dd>');
  expect(html).toContain(`<dt>Agent</dt><dd><a href="/operate/agents/${AGENT}">Support Copilot</a></dd>`);
  expect(html).toContain(`<dt>Run</dt><dd><a href="/operate/runs/${RUN}">${RUN}</a></dd>`);
  expect(html).toContain('<dt>Environment</dt><dd>prod-saas</dd>');
  expect(html).toContain(`<dt>Resource</dt><dd>invoice <span class="ag-copyable"><code class="ag-code">${uuid(5)}</code>`);
  expect(html).toContain('<dt>Risk score</dt><dd>72 / 100</dd>');
  expect(html).toContain('<td>new_payee</td><td class="ag-table-numeric">32</td>');
  expect(html).toContain('>Waiting</span>');
  expect(html).not.toContain('<h2 class="ag-detail-title">Result</h2>');
  api({}, ['approval.decide', 'agent.manage'], ['agp.identity', 'exec.temporal']);
  const unlinked = await detail();
  expect(unlinked).toContain('<dt>Agent</dt><dd>Support Copilot</dd>');
  expect(unlinked).toContain(`<dt>Run</dt><dd><span class="ag-copyable"><code class="ag-code">${RUN}</code>`);
  const ran = { [DETAIL]: { body: view({ state: 'approved', decider_principal_id: OTHER, resume_state: 'resumed', resumed_at: at }) } };
  calls = api({ ...ran, [RESULT]: { body: { schema_version: 'approval-result.v1', approval_id: APPROVAL, state: 'available',
    output: { refunded: '<b>120</b>' }, withheld_reason: null, output_sha256: 'b'.repeat(64), redactions: 0, resumed_at: at } } });
  const result = await detail();
  expect(reads(calls).sort()).toEqual([DETAIL, ARGUMENTS, RESULT].sort());
  expect(result).toContain('<h2 class="ag-detail-title">Result</h2>');
  expect(result).toContain('&quot;refunded&quot;: &quot;&lt;b&gt;120&lt;/b&gt;&quot;');
  for (const reason of ['resume_failed', 'approval_denied', 'approval_expired', 'result_unavailable']) {
    api({ ...ran, [RESULT]: { status: 409, body: error([`reason=${reason}`]) } });
    expect(await detail(), reason).toContain(reason === 'resume_failed' ? 'could not be resumed' : reason === 'result_unavailable' ? 'is not available' : 'never ran');
  }
  api({ ...ran, [RESULT]: { status: 404, body: error() } });
  expect(await detail()).toContain(WAITING_RESULT_TEXT);
  api({ [DETAIL]: { body: view({ capability: 7 }) } });
  expect(await detail()).toContain('Something went wrong');
});

test('the inbox polls passively and keeps its state', async () => {
  api();
  hooks.slots = [];
  const initial = { rows: [parsed()], more: false };
  const live = () => rendered(() => InboxLive({ initial, state: 'denied', principalId: ME }));
  live();
  expect(hooks.polls[0].opts).toEqual({ intervalMs: 10_000 });
  let calls = api({ '/v1/approvals': { body: { items: [view({ state: 'denied', capability: 'mail.send' })] } } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(calls.map(call => [call.path, call.passive])).toEqual([['/v1/approvals?state=denied', true]]);
  expect(live()).toContain('>mail.send</a>');
  calls = api({ '/v1/approvals': { body: { items: [{ id: 'broken' }] } } });
  expect(await hooks.polls[0].fn()).toBe(false);
  expect(live()).toContain('>mail.send</a>');
});

// Follows every value import (static, side-effect, re-export and dynamic, single or double quoted) from the approval
// controls, at any depth. A module that starts with 'use server' is a server action boundary: the bundler sends only a
// reference across it, so the walk records it and does not follow it.
function valueImports(source: string): string[] {
  return [/^(?:import|export)\s+(?!type\s)(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/gm, /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g]
    .flatMap(pattern => [...source.matchAll(pattern)].map(match => match[1]!));
}

// `./x.js` and `./x.jsx` name `./x.ts` and `./x.tsx`, as TypeScript and the bundler read them.
function resolveImport(from: string, specifier: string): string | null {
  const base = path.resolve(path.dirname(from), specifier);
  const stem = base.replace(/\.jsx?$/, '');
  for (const candidate of [base, `${stem}.ts`, `${stem}.tsx`, path.join(base, 'index.ts'), path.join(base, 'index.tsx')]) {
    try {
      if (/\.tsx?$/.test(candidate)) { readFileSync(candidate); return candidate; }
    } catch { /* try the next candidate */ }
  }
  return null;
}

test('the approval controls import nothing server only', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const entries = ['areas/operate/ApprovalsLive.tsx', 'areas/operate/ApprovalDecision.tsx'].map(file => path.join(root, file));
  for (const entry of entries) expect(readFileSync(entry, 'utf8').startsWith("'use client';\n"), entry).toBe(true);
  const actionSource = readFileSync(path.join(root, 'areas/operate/actions-approvals.ts'), 'utf8');
  expect(actionSource.startsWith("'use server';\n")).toBe(true);
  // A server action module may export only async functions (and types); Next refuses anything else at build.
  expect(actionSource).not.toMatch(/^export\s+(?!async\s+function\b|type\b)/m);
  const seen = new Set<string>();
  const bare = new Set<string>();
  const boundaries = new Set<string>();
  const unresolved: string[] = [];
  const queue = [...entries];
  const relative = (file: string) => path.relative(root, file).split(path.sep).join('/');
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    const source = readFileSync(file, 'utf8');
    if (!entries.includes(file) && /^\s*['"]use server['"]/.test(source)) { boundaries.add(relative(file)); continue; }
    seen.add(file);
    for (const specifier of valueImports(source)) {
      if (!specifier.startsWith('.')) { bare.add(specifier); continue; }
      const next = resolveImport(file, specifier);
      if (next) queue.push(next);
      else unresolved.push(`${relative(file)}: ${specifier}`);
    }
  }
  expect(unresolved, 'every relative import resolves').toEqual([]);
  expect([...boundaries], 'the only server action is the approvals poll').toEqual(['areas/operate/actions-approvals.ts']);
  const files = [...seen].map(relative);
  for (const reached of ['areas/operate/approvals.ts', 'lib/api/mutate.ts', 'lib/session/live.ts', 'lib/session/poll.ts']) {
    expect(files, `the walk follows imports to ${reached}`).toContain(reached);
  }
  for (const server of ['lib/api/request.ts', 'lib/session/session.ts', 'lib/shell/reads.ts', 'lib/nav.ts', 'areas/account/account.ts']) {
    expect(files, `the controls reach ${server}`).not.toContain(server);
  }
  for (const forbidden of ['next/headers', 'server-only']) expect([...bare]).not.toContain(forbidden);
});
