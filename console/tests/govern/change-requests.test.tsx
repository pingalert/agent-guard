import { readFileSync } from 'node:fs';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ChangeRequestPage from '../../app/(console)/govern/change-requests/[id]/page';
import ChangeRequestsPage from '../../app/(console)/govern/change-requests/page';
import { ChangeRequestDecision, ChangeRequestDecisionView, DecisionNotice } from '../../areas/govern/ChangeRequestDecision';
import {
  ALREADY_APPROVED_TEXT, APPROVED_TEXT, BASE_GONE_TEXT, type Decision, LEAD_NOTE, NOT_APPLIED_TEXT, OFF_TEXT, OFF_TITLE, OUTDATED_TEXT,
  OWN_REQUEST_TEXT, SUMMARY_ONLY_TEXT, approvalsText, changeRequestPage, changeRequestRows, decideChangeRequest,
} from '../../areas/govern/change-requests';
import { NO_EFFECT_TEXT } from '../../areas/govern/break-glass';
import { SECTIONS } from '../../areas/home/attention';
import { reasonText } from '../../lib/api/reasons';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
// With `slots` set, useState keeps its values here in call order, so a test can call the decision control as a function and
// drive its handlers; `index` restarts at every call (one call is one render).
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
afterEach(() => { hooks.slots = null; hooks.refresh.mockClear(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const at = '2026-12-01T10:00:00Z';
const FUTURE = '2999-01-01T00:00:00Z';
const CHECKER = ['change_request.decide'];
const LEAD = ['break_glass.approve_beyond_cap'];
const ADMIN = ['agent.manage', 'audit.read', 'entitlement.manage', 'kill.manage', 'policy.propose'];
const ID = '01890000-0000-7000-8000-00000000c0de';
const AGENT = '0189abcd-0000-7000-8000-000000000002';
const KILL = '0189abcd-0000-7000-8000-000000000001';
const V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const BREAK_GLASS = { kind: 'break_glass', subject: `agent:${AGENT}`, grant_expires_at: FUTURE,
  payload: { target_type: 'agent', target_id: AGENT, reason: 'incident 42', expires_at: FUTURE } };

function change(overrides: Record<string, unknown> = {}) {
  return { id: ID, tenant_id: 't', kind: 'role_mapping', subject: 'role_mapping', payload_digest: 'd', maker_role: 'admin',
    maker_principal_id: 'maker', checker_principal_id: null, checker_role: null, state: 'pending', execution_state: 'waiting',
    chain_reset: false, evidence_ref: null, evidence_sha256: null, created_at: at, expires_at: FUTURE, decided_at: null, executed_at: null,
    approver_principal_ids: [], approvals_required: 1,
    payload: { document: { groups: { admins: 'admin', approvers: 'change-approver', '<i>new</i>': 'auditor' }, precedence: ['admin'] }, base_revision: 7 },
    ...overrides };
}

type Call = { method: string; path: string; body: unknown };

function api(opts: { me?: string; capabilities?: string[]; get?: unknown; list?: unknown; decide?: [number, unknown]; reject?: boolean; missing?: boolean; status?: number; packs?: string[] } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, body: init.body });
    if (opts.reject && method !== 'GET') throw new TypeError('network down');
    if (pathname === '/auth/session') {
      return Response.json({ principal_id: opts.me ?? 'checker', tenant_id: 't', role: 'change-approver', display_name: 'P',
        capabilities: opts.capabilities ?? CHECKER, idle_expires_at: at, absolute_expires_at: at });
    }
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? []).map(pack_id => ({ pack_id, enabled: true })) });
    if (opts.missing && method === 'GET' && pathname.startsWith('/v1/change-requests')) {
      return Response.json({ code: 'ERROR_CODE_V1_NOT_FOUND', message: 'internal detail text', request_id: '', details: [] }, { status: opts.status ?? 404 });
    }
    if (method === 'POST') {
      const [status, body] = opts.decide ?? [200, change({ state: 'approved', execution_state: 'executed' })];
      return Response.json(body, { status });
    }
    if (pathname === '/v1/change-requests') return Response.json(opts.list ?? { items: [change(), change({ id: 'c-2', kind: 'policy_change', state: 'approved', maker_principal_id: 'checker' })] });
    return Response.json(opts.get ?? change());
  });
  return calls;
}

async function detail() {
  return render(await ChangeRequestPage({ params: Promise.resolve({ id: ID }) }));
}

async function list(query: Record<string, string | string[]> = {}) {
  return render(await ChangeRequestsPage({ searchParams: Promise.resolve(query) }));
}

const denied = (reason: string) => ({ code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'internal detail text', request_id: '', details: [reason] });
const refusal = (status: number, details: string[]) => [status, { code: 'X', message: 'internal detail text', request_id: '', details }] as [number, unknown];

test('approve is hidden for the maker and without change_request.decide', async () => {
  // The client decision buttons import this module: a value import of the session reader would pull next/headers into the browser bundle.
  const source = readFileSync(new URL('../../areas/govern/change-requests.ts', import.meta.url), 'utf8');
  expect(source.match(/^import .*lib\/session\/session.*$/gm), 'the session is imported for its type only')
    .toEqual([expect.stringMatching(/^import type /)]);
  api();
  let html = await detail();
  expect(html).toContain('>Approve</button>');
  expect(html).toContain('>Reject</button>');
  expect(html).toContain('<td>&lt;i&gt;new&lt;/i&gt;</td><td>auditor</td>');
  expect(html).toContain('Replaces revision');
  expect(html).not.toContain('style=');
  api({ me: 'maker', capabilities: [...CHECKER, 'entitlement.manage'] });
  html = await detail();
  expect(html).not.toContain('>Approve</button>');
  expect(html).not.toContain('>Reject</button>');
  expect(html).toContain(OWN_REQUEST_TEXT);
  api({ capabilities: ['audit.read'] });
  expect(await detail()).not.toContain('>Approve</button>');
  api({ get: change({ state: 'approved', execution_state: 'executed' }) });
  html = await detail();
  expect(html).not.toContain('>Approve</button>');
  expect(html).toContain('Applied');
  api({ get: change({ payload: { document: { groups: { admins: 'superuser' } }, base_revision: 7 } }) });
  expect(await detail(), 'a mapping that does not read is never offered for approval').not.toContain('>Approve</button>');
});

test('the change request pages say when change requests are turned off', async () => {
  for (const page of [list, detail]) {
    const calls = api({ missing: true, packs: ['agp.identity'] });
    const off = await page();
    expect(off).not.toContain('Not found');
    expect(off).toContain(OFF_TITLE);
    expect(off).toContain(OFF_TEXT);
    expect(off).not.toContain('style=');
    expect(calls.map(call => call.path)).toContain('/api/v1/packs');
  }
  api({ missing: true, packs: ['agp.identity', 'exec.temporal'] });
  for (const page of [list, detail]) {
    const missing = await page();
    expect(missing).toContain('Not found');
    expect(missing).not.toContain(OFF_TITLE);
    expect(missing).not.toContain('style=');
  }
  const calls = api();
  const html = await list();
  expect(html).toContain('<h1>Change requests</h1>');
  expect(html).not.toContain('style=');
  expect(calls.map(call => call.path)).not.toContain('/api/v1/packs');
  for (const status of [503, 403]) {
    for (const page of [list, detail]) {
      const calls = api({ missing: true, status, packs: ['agp.identity'] });
      const output = await page();
      expect(output).not.toContain(OFF_TITLE);
      expect(output).not.toContain(OFF_TEXT);
      expect(output).toContain(status === 503 ? 'Something went wrong' : 'You do not have permission');
      expect(calls.map(call => call.path)).not.toContain('/api/v1/packs');
    }
  }
});

test('an approval that stays pending says 1 of 2 approvals', async () => {
  const calls = api({ decide: [200, change({ approver_principal_ids: ['checker'], approvals_required: 2 })] });
  const result = await decideChangeRequest(ID, 'approve', 'k1');
  expect(result).toEqual({ kind: 'more_needed', recorded: 1, required: 2 });
  expect(calls).toEqual([{ method: 'POST', path: `/v1/change-requests/${ID}/approve`, body: undefined }]);
  expect(render(<DecisionNotice id={ID} result={result} />))
    .toContain('Your approval is recorded: 1 of 2 approvals. Another approver must approve it before the change takes effect.');
  expect([approvalsText(0, 1), approvalsText(2, 3)]).toEqual(['0 of 1 approval', '2 of 3 approvals']);
  api({ decide: [200, change({ approver_principal_ids: 'checker', approvals_required: 2 })] });
  expect(await decideChangeRequest(ID, 'approve', 'k1'), 'an answer that does not read').toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  api();
  expect(await decideChangeRequest(ID, 'approve', 'k1')).toEqual({ kind: 'approved' });
  api({ decide: [200, change({ state: 'rejected' })] });
  expect(await decideChangeRequest(ID, 'reject', 'k1')).toEqual({ kind: 'rejected' });
});

test('an approval the mapping outran says it was not applied', async () => {
  api({ decide: [200, change({ state: 'approved', execution_state: 'failed' })] });
  const result = await decideChangeRequest(ID, 'approve', 'k1');
  expect(result).toEqual({ kind: 'not_applied' });
  expect(render(<DecisionNotice id={ID} result={result} />)).toContain(NOT_APPLIED_TEXT);
  api({ get: change({ state: 'approved', execution_state: 'failed' }) });
  expect(await detail()).toContain('<dt>Result</dt><dd><span class="ag-badge ag-status-denied">');
});

test('self-approval refused by the API shows its fixed copy', async () => {
  api({ decide: [403, denied('self_approval')] });
  const result = await decideChangeRequest(ID, 'approve', 'k1');
  expect(result).toEqual({ kind: 'refused', reason: 'self_approval' });
  const html = render(<DecisionNotice id={ID} result={result} />);
  expect(html).toContain(reasonText('self_approval'));
  expect(html).not.toContain('internal detail text');
  api({ decide: [403, denied('conflicting_roles')] });
  expect(await decideChangeRequest(ID, 'reject', 'k1')).toEqual({ kind: 'refused', reason: 'conflicting_roles' });
  api({ decide: [403, denied('not_a_known_reason')] });
  expect(await decideChangeRequest(ID, 'approve', 'k1')).toEqual({ kind: 'failed', outcome: { kind: 'forbidden', reason: 'not_a_known_reason' } });
});

test('a decision is not retried after a network error', async () => {
  for (const decision of ['approve', 'reject'] as const) {
    const calls = api({ reject: true });
    expect(await decideChangeRequest(ID, decision, 'k1')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
    expect(calls).toHaveLength(1);
  }
});

test('other kinds render a summary only', async () => {
  api({ get: change({ kind: 'policy_change', payload: { bundle: 'payload-marker' } }) });
  const html = await detail();
  expect(html).toContain('Policy change');
  expect(html).toContain(SUMMARY_ONLY_TEXT);
  expect(html).not.toContain('payload-marker');
  expect(html).not.toContain('>Approve</button>');
  expect(html).not.toContain('>Reject</button>');
});

test('the change-request list takes only the state allow-list', async () => {
  expect(changeRequestPage(new URLSearchParams('state=pending'))).toEqual({ filters: { state: 'pending' }, invalid: false });
  for (const bad of ['state=open', 'state=pending&state=approved', 'cursor=abc', 'state=PENDING']) {
    expect(changeRequestPage(new URLSearchParams(bad)).invalid, bad).toBe(true);
  }
  let calls = api();
  let html = await list({ state: 'approved' });
  expect(calls.map(call => call.path)).toContain('/v1/change-requests?state=approved');
  expect(html).toContain(`href="/govern/change-requests/${ID}">Role mapping</a>`);
  expect(html).toContain('>Policy change</a>');
  expect(html).toContain('<td>You</td>');
  expect(html).not.toContain('style=');
  calls = api();
  html = await list({ state: 'open' });
  expect(html).toContain('This list address is not valid');
  expect(calls.map(call => call.path)).not.toContain('/v1/change-requests?state=open');
  api({ list: { items: [change(), { id: 'broken' }] } });
  html = await list();
  expect(html).toContain('Something went wrong');
  expect(html).not.toContain('Role mapping</a>');
});

test('the Home change-requests card links to this list', async () => {
  expect(SECTIONS.find(section => section.id === 'change-requests')?.href).toBe('/govern/change-requests');
  api();
  expect(await list()).toContain('<h1>Change requests</h1>');
});

test('a decision answered 409 or 412 explains the conflict', async () => {
  const answer = (status: number, details: string[]) => [status, { code: 'X', message: 'internal detail text', request_id: '', details }] as [number, unknown];
  api({ decide: answer(412, ['role_mapping_not_applicable']) });
  const result = await decideChangeRequest(ID, 'approve', 'k1');
  expect(result).toEqual({ kind: 'outdated' });
  const html = render(<DecisionNotice id={ID} result={result} />);
  expect(html).toContain(OUTDATED_TEXT);
  expect(html).not.toContain('internal detail text');
  for (const status of [409, 412]) {
    api({ decide: answer(status, []) });
    const repeat = await decideChangeRequest(ID, 'reject', 'k1');
    expect(repeat, String(status)).toEqual({ kind: 'failed', outcome: { kind: 'conflict' } });
    const notice = render(<DecisionNotice id={ID} result={repeat} />);
    expect(notice).toContain('This changed since you loaded it');
    expect(notice, 'the reload goes to this change request').toContain(`href="/govern/change-requests/${ID}"`);
  }
});

test('change-request rows read the approvals and the expiry and refuse a row without them', () => {
  expect(changeRequestRows([change({ approver_principal_ids: ['a-1'], approvals_required: 2 })])).toEqual([expect.objectContaining({
    id: ID, subject: 'role_mapping', makerPrincipalId: 'maker', createdAt: at, expiresAt: FUTURE, approverPrincipalIds: ['a-1'], approvalsRequired: 2 })]);
  for (const bad of [{ subject: null }, { approver_principal_ids: undefined }, { approver_principal_ids: 'a-1' }, { approver_principal_ids: [1] }, { approvals_required: 0 },
    { approvals_required: 1.5 }, { approvals_required: '2' }, { approvals_required: undefined }, { expires_at: null }]) {
    expect(changeRequestRows([change(), change(bad)]), JSON.stringify(bad)).toBeNull();
  }
});

type Sent = { method: string; path: string; key: string; csrf: string };

/** The browser for the client decision: relative fetches and the CSRF cookie, answered in order. */
function browser(responses: (Response | Error)[]) {
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const sent: Sent[] = [];
  const planned = [...responses];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    const headers = init.headers as Record<string, string>;
    sent.push({ method: init.method ?? 'GET', path: url, key: headers['Idempotency-Key'], csrf: headers['X-CSRF-Token'] });
    const next = planned.shift();
    if (next === undefined) return new Promise<Response>(() => undefined);
    if (next instanceof Error) throw next;
    return next;
  }));
  return sent;
}

type DecisionProps = Parameters<typeof ChangeRequestDecisionView>[0];
function decision(decisions: Decision[] = ['approve', 'reject']) {
  hooks.slots ??= [];
  hooks.index = 0;
  return ChangeRequestDecision({ id: ID, kind: 'role_mapping', decisions }).props as DecisionProps;
}

test('a break-glass request tells its approvers that an approved grant has no effect yet', async () => {
  for (const capabilities of [CHECKER, LEAD]) {
    for (const state of ['pending', 'approved', 'rejected', 'expired']) {
      api({ capabilities, get: change({ ...BREAK_GLASS, state }) });
      const html = await detail();
      expect(html, `${capabilities} ${state}`).toContain(`<p>${NO_EFFECT_TEXT}</p>`);
      if (html.includes('>Approve</button>')) expect(html.indexOf(NO_EFFECT_TEXT)).toBeLessThan(html.indexOf('>Approve</button>'));
    }
    api({ capabilities });
    expect(await detail()).not.toContain(NO_EFFECT_TEXT);
  }
});

test('a recorded approver sees no Approve and is told another approver is needed', async () => {
  api({ get: change({ approver_principal_ids: ['checker'], approvals_required: 2 }) });
  let html = await detail();
  expect(html).not.toContain('>Approve</button>');
  expect(html).toContain('>Reject</button>');
  expect(html).toContain(ALREADY_APPROVED_TEXT);
  expect(html).toContain('<dt>Approvals</dt><dd>1 of 2 approvals</dd>');
  api({ get: change({ approver_principal_ids: ['other'], approvals_required: 2 }) });
  html = await detail();
  expect(html).toContain('>Approve</button>');
  expect(html).not.toContain(ALREADY_APPROVED_TEXT);
  api({ get: change({ approver_principal_ids: ['checker'], approvals_required: 1 }) });
  html = await detail();
  expect(html, 'one checker needed').toContain('>Approve</button>');
  expect(html).not.toContain(ALREADY_APPROVED_TEXT);
});

test('409 says you already approved', async () => {
  const calls = api({ decide: refusal(409, []), get: change({ approver_principal_ids: ['other', 'checker'], approvals_required: 3 }) });
  const result = await decideChangeRequest(ID, 'approve', 'k1');
  expect(result).toEqual({ kind: 'already_approved' });
  expect(calls.map(call => `${call.method} ${call.path}`)).toEqual([`POST /v1/change-requests/${ID}/approve`, 'GET /auth/session', `GET /v1/change-requests/${ID}`]);
  const html = render(<DecisionNotice id={ID} result={result} />);
  expect(html).toContain(ALREADY_APPROVED_TEXT);
  expect(html).not.toContain('internal detail text');
  for (const get of [change({ approver_principal_ids: ['other'], approvals_required: 2 }), change({ state: 'approved', approver_principal_ids: ['checker'] })]) {
    api({ decide: refusal(409, []), get });
    expect(await decideChangeRequest(ID, 'approve', 'k1'), JSON.stringify(get.approver_principal_ids)).toEqual({ kind: 'failed', outcome: { kind: 'conflict' } });
  }
});

test('an admin never sees Approve and a security lead sees it on break-glass only', async () => {
  for (const get of [change(), change(BREAK_GLASS)]) {
    api({ capabilities: ADMIN, get });
    const html = await detail();
    expect(html, get.kind).not.toContain('>Approve</button>');
    expect(html, get.kind).not.toContain('>Reject</button>');
  }
  api({ capabilities: LEAD, get: change(BREAK_GLASS) });
  let html = await detail();
  expect(html).toContain('>Approve</button>');
  expect(html).toContain('>Reject</button>');
  expect(html).toContain(LEAD_NOTE);
  api({ capabilities: LEAD });
  html = await detail();
  expect(html).not.toContain('>Approve</button>');
  expect(html).not.toContain(LEAD_NOTE);
  api({ get: change(BREAK_GLASS) });
  html = await detail();
  expect(html).toContain('>Approve</button>');
  expect(html, 'a change approver gets no security-lead note').not.toContain(LEAD_NOTE);
});

test('412 renewal cap says a security lead must approve', async () => {
  api({ decide: refusal(412, ['break_glass_renewal_cap']) });
  const result = await decideChangeRequest(ID, 'approve', 'k1');
  expect(result).toEqual({ kind: 'needs_security_lead' });
  const html = render(<DecisionNotice id={ID} result={result} />);
  expect(html).toContain('This grant would run past the renewal cap, so only a security lead can approve it.');
  expect(html).toContain('role="alert"');
  expect(html).not.toContain('internal detail text');
});

test('the role-mapping checker sees the base mapping and the diff', async () => {
  api({ get: change({ base_document: { groups: { admins: 'admin', approvers: 'change-approver', retired: 'operator' }, precedence: ['admin'] } }) });
  let html = await detail();
  expect(html).toContain('Changes from revision 7: 1 added, 1 removed, 0 changed.');
  expect(html).toContain('Revision 7, which this replaces');
  expect(html).toContain('<td>retired</td><td>operator</td>');
  expect(html).toContain('Proposed mapping');
  expect(html).toContain('>Approve</button>');
  for (const base of [null, { groups: { admins: 'superuser' } }]) {
    api({ get: change({ base_document: base }) });
    html = await detail();
    expect(html, JSON.stringify(base)).toContain(BASE_GONE_TEXT);
    expect(html).not.toContain('which this replaces');
    expect(html, 'the proposal still reads').toContain('>Approve</button>');
  }
});

test('a decision reuses its key on a second click and is never retried', async () => {
  const sent = browser([new Error('offline'), new Error('offline'), Response.json(change({ state: 'approved', execution_state: 'executed' }))]);
  hooks.slots = [];
  decision().onAsk('approve');
  const dialog = render(<ChangeRequestDecisionView {...decision()} />);
  expect(dialog).toContain('Approve this change request?');
  expect(dialog).toContain('Change request <strong>Role mapping</strong>');
  await decision().onConfirm();
  expect(sent, 'never retried').toHaveLength(1);
  expect(decision().state.result).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  for (const clicks of [2, 3]) {
    decision().onAsk('approve');
    await decision().onConfirm();
    expect(sent).toHaveLength(clicks);
  }
  expect(sent[0]).toMatchObject({ method: 'POST', path: `/v1/change-requests/${ID}/approve`, csrf: 'c1' });
  expect(sent[0].key).toMatch(V4);
  expect(new Set(sent.map(write => write.key)).size, 'every click of one intended approval sends its key').toBe(1);
  expect(render(<ChangeRequestDecisionView {...decision()} />)).toContain(APPROVED_TEXT);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  const next = browser([Response.json(change({ state: 'rejected' }))]);
  decision().onAsk('reject');
  await decision().onConfirm();
  expect(next[0].path).toBe(`/v1/change-requests/${ID}/reject`);
  expect(next[0].key, 'an answered decision starts the next with a fresh key').not.toBe(sent[0].key);
});

test('an unknown kind filter renders the bad-address state', async () => {
  expect(changeRequestPage(new URLSearchParams('kind=break_glass&state=pending'))).toEqual({ filters: { state: 'pending', kind: 'break_glass' }, invalid: false });
  for (const bad of ['kind=benchmark_change', 'kind=BREAK_GLASS', 'kind=break_glass&kind=role_mapping', 'kind=constructor']) {
    expect(changeRequestPage(new URLSearchParams(bad)).invalid, bad).toBe(true);
  }
  let calls = api();
  const html = await list({ kind: 'kill_recovery', state: 'pending' });
  expect(calls.map(call => call.path)).toContain('/v1/change-requests?state=pending&kind=kill_recovery');
  expect(html).toContain('<option value="kill_recovery" selected="">Kill recovery</option>');
  calls = api();
  expect(await list({ kind: 'qualification_issue' })).toContain('This list address is not valid');
  expect(calls.map(call => call.path).filter(path => path.startsWith('/v1/change-requests'))).toEqual([]);
});

test('the list shows kind subject state approvals requester and expiry', async () => {
  api({ list: { items: [change({ approver_principal_ids: ['a-1'], approvals_required: 2 }),
    change({ id: 'c-2', kind: 'kill_recovery', subject: 'kill:k-1', state: 'approved', maker_principal_id: 'checker' })] } });
  const html = await list();
  expect([...html.matchAll(/<th scope="col"[^>]*>([^<]+)<\/th>/g)].map(match => match[1]))
    .toEqual(['Change', 'Subject', 'State', 'Approvals', 'Requested by', 'Requested', 'Expires']);
  expect(html).toContain('<td class="ag-cell-wrap">kill:k-1</td>');
  expect(html).toContain('<span class="ag-badge-label">Waiting</span>');
  expect(html).toContain('<span class="ag-badge-label">Approved</span>');
  expect(html).toContain('<td>1 of 2 approvals</td>');
  expect(html.match(/approval/g), 'a decided request shows no approvals count').toHaveLength(1);
  expect(html).toContain('<td>You</td>');
  expect(html).toContain('dateTime="2999-01-01T00:00:00.000Z"');
});

test('the detail shows state result decider and the break-glass grant', async () => {
  api({ get: change({ ...BREAK_GLASS, state: 'approved', execution_state: 'recorded', checker_principal_id: 'lead-1', checker_role: 'security-lead',
    decided_at: at, chain_reset: true }) });
  let html = await detail();
  expect(html).toContain('<h2 class="ag-detail-title">Break-glass grant</h2>');
  expect(html).toContain('<span class="ag-badge-label">Approved</span>');
  expect(html).toContain('<span class="ag-badge-label">Recorded</span>');
  expect(html).toContain(`<dt>Subject</dt><dd>agent:${AGENT}</dd>`);
  expect(html).toContain('<dt>Renewal chain reset</dt><dd>Yes</dd>');
  expect(html).toContain('<dt>Grant ends</dt>');
  expect(html).toContain('<dt>Decided by</dt><dd><span class="ag-copyable"><code class="ag-code">lead-1</code>');
  expect(html).not.toContain('<dt>Approvals</dt>');
  expect(html).not.toContain('>Approve</button>');
  api({ get: change({ approver_principal_ids: 7 }) });
  html = await detail();
  expect(html, 'a view whose approvals do not read is never decided').toContain('Something went wrong');
  expect(html).not.toContain('>Approve</button>');
});

test('each kind renders its payload fields and an unreadable payload shows the summary only', async () => {
  const recovery = change({ kind: 'kill_recovery', subject: `kill:${KILL}`, payload: { kill_id: KILL, scope: 'agent', scope_id: AGENT } });
  api({ get: recovery });
  let html = await detail();
  expect(html).toContain('<h2 class="ag-detail-title">What changes</h2>');
  expect(html).toContain('<dt>Scope</dt><dd>Agent</dd>');
  expect(html).toContain('>Approve</button>');
  expect(html).not.toContain(SUMMARY_ONLY_TEXT);
  expect(html, 'no kill link without kill.manage').not.toContain('href="/operate/kills/');
  api({ capabilities: [...CHECKER, 'kill.manage'], get: recovery });
  expect(await detail()).toContain(`<a href="/operate/kills/${KILL}">${KILL}</a>`);
  api({ get: change({ kind: 'kill_recovery', payload: { kill_id: KILL, scope: 'agent' } }) });
  html = await detail();
  expect(html).toContain(SUMMARY_ONLY_TEXT);
  expect(html).not.toContain('>Approve</button>');
  expect(html).not.toContain('>Reject</button>');
});

test('a decision the refresh takes away closes its dialog and sends nothing', async () => {
  const sent = browser([Response.json(change({ state: 'approved' }))]);
  hooks.slots = [];
  decision().onAsk('approve');
  expect(render(<ChangeRequestDecisionView {...decision()} />)).toContain('Approve this change request?');
  const gone = decision(['reject']);
  expect(render(<ChangeRequestDecisionView {...gone} />)).not.toContain('role="dialog"');
  await gone.onConfirm();
  expect(sent).toEqual([]);
});
