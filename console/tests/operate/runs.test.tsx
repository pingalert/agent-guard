import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import RunPage from '../../app/(console)/operate/runs/[id]/page';
import RunsPage from '../../app/(console)/operate/runs/page';
import { INITIAL_RUN_ACTIONS, RunActions, RunActionsView } from '../../areas/operate/RunActions';
import { RunLive } from '../../areas/operate/RunLive';
import {
  CANNOT_RESUME_TEXT, CHANGED_TEXT, CLASSIFICATION_PROBLEM, ENDED_TEXT, LABELS_PROBLEM, PART_OF_TREE_TEXT, REFUSED_TEXT, RESUMED_TEXT,
  TREE_TRUNCATED_TEXT, TRUNCATED_TEXT, eventBadge, parseRun, parseRunPage, parseTimeline, resumeLabels, resumeProblems, resumeRun,
  runActions, runListPage, timelineView,
} from '../../areas/operate/runs';
import type { TimelineView } from '../../lib/api/calls';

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
const RUN = uuid(1);
const AGENT = uuid(2);
const ROOT = uuid(3);
const at = '2026-12-01T10:00:00Z';
const requestId = '01890000-0000-7000-8000-000000000001';
const ADMIN = ['agent.manage', 'audit.read', 'kill.engage', 'kill.manage'];
const OPERATOR = ['agent.manage', 'kill.engage', 'kill.manage'];
const OWNER = ['agent.manage'];
const AUDITOR = ['audit.read', 'directory.read'];
const CHECKER = ['change_request.decide'];
const LINKS = { agent: true, approval: true, kill: true };
const APPROVAL_PACKS = ['agp.core', 'agp.identity', 'exec.temporal'];
const TOTALS = { tool_calls: 4000, allowed: 3900, denied: 100, approvals: 2, model_calls: 7, cost_micros: 1234567 };

function runView(overrides: Record<string, unknown> = {}) {
  return { id: RUN, agent_id: AGENT, agent_name: 'Support Copilot', agent_version_id: uuid(4), agent_version_ordinal: 2, purpose: 'triage',
    environment: 'local', state: 'running', started_at: at, ended_at: null, attached: true, ...overrides };
}
function event(n: number, kind = 'tool.invoke', overrides: Record<string, unknown> = {}) {
  return { id: `event-${n}`, at, kind, outcome: 'allowed', reason: `reason-${n}`, capability: 'tickets.read', tool_version: 1, model: null,
    policy_bundle: null, cost_micros: null, risk_score: 12, approval_id: null, kill_id: null, action_id: null, request_id: null,
    trace_id: null, audit_event_id: null, ...overrides };
}
const events = (count: number, kind = 'tool.invoke', from = 1) => Array.from({ length: count }, (_, n) => event(from + n, kind));
function timeline(list: unknown[] = events(3), overrides: Record<string, unknown> = {}) {
  return { run: runView(), events: list, totals: TOTALS, truncated: false, ...overrides };
}
function node(id: string, depth: number | null, overrides: Record<string, unknown> = {}) {
  return { ...runView({ id }), parent_run_id: depth === 0 ? null : ROOT, root_run_id: depth === 0 ? null : ROOT, peer_call_id: null,
    peer_call_state: null, hop_token_id: null, depth, totals: { ...TOTALS, tool_calls: 1 }, taint_labels: [], ...overrides };
}
function session(capabilities: string[]) {
  return { principal_id: uuid(7), tenant_id: uuid(8), display_name: 'Avery Stone', role: 'admin', capabilities, bootstrap_admin: false,
    groups: [], idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z' };
}
const TIMELINE = `/v1/agent-runs/${RUN}/timeline`;
const OWN_READ = `/v1/agents/${AGENT}/runs/${RUN}`;

type Answer = { status?: number; body: unknown };
type Read = { path: string; passive: boolean };

/** The control API as the pages read it: answers by path (with its query), and records each read. */
function api(overrides: Record<string, Answer> = {}, capabilities = ADMIN, packs = ['agp.core']) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const answers: Record<string, Answer> = {
    '/auth/session': { body: session(capabilities) },
    '/api/v1/packs': { body: { packs: packs.map(pack_id => ({ pack_id, enabled: true })) } },
    [TIMELINE]: { body: timeline() },
    [OWN_READ]: { body: { id: RUN, tenant_id: uuid(8), agent_version_id: uuid(4), purpose: 'triage', environment: 'local', state: 'running', started_at: at, ended_at: null } },
    [`/v1/agent-runs/${RUN}/tree`]: { body: { root_run_id: RUN, nodes: [node(RUN, 0)], totals: TOTALS, truncated: false } },
    '/v1/agent-runs': { body: { items: [runView()], next_cursor: null } },
    ...overrides,
  };
  const reads: Read[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url);
    const headers = (init.headers ?? {}) as Record<string, string>;
    reads.push({ path: pathname + search, passive: headers['X-AG-Passive'] === '1' });
    const answer = answers[pathname + search] ?? answers[pathname];
    if (!answer) return new Response(null, { status: 404 });
    return Response.json(answer.body, { status: answer.status ?? 200 });
  });
  return reads;
}
const paths = (reads: Read[]) => reads.map(read => read.path);

async function detail(query: Record<string, string | string[]> = {}) {
  return render(await RunPage({ params: Promise.resolve({ id: RUN }), searchParams: Promise.resolve(query) }));
}
async function list(query: Record<string, string | string[]> = {}) {
  return render(await RunsPage({ searchParams: Promise.resolve(query) }));
}

const failure = (status: number, details: string[] = []) =>
  Response.json({ code: 'X', message: 'internal detail text', request_id: requestId, details }, { status });

type Sent = { method: string; path: string; key: string; csrf: string; body: unknown };

/** The browser for the client writes: relative fetches, the CSRF cookie and window.location. */
function browser(responses: (Response | Error | null)[]) {
  vi.stubGlobal('window', { location: { assign: vi.fn(), pathname: `/operate/runs/${RUN}`, search: '' } });
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const sent: Sent[] = [];
  // A fetch the test did not plan for never answers, so it cannot settle a write by accident.
  const planned = [...responses];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    const headers = init.headers as Record<string, string>;
    sent.push({ method: init.method ?? 'GET', path: url, key: headers['Idempotency-Key'], csrf: headers['X-CSRF-Token'],
      body: init.body === undefined ? undefined : JSON.parse(String(init.body)) });
    const next = planned.shift();
    if (next === undefined || next === null) return new Promise<Response>(() => undefined);
    if (next instanceof Error) throw next;
    return next;
  }));
  return sent;
}

type ViewProps = Parameters<typeof RunActionsView>[0];

function control(run = parseRun(runView())!, capabilities = ADMIN, recordedLabels: string[] = []) {
  hooks.slots ??= [];
  hooks.index = 0;
  return RunActions({ run, actions: runActions({ capabilities }, run), recordedLabels }).props as ViewProps;
}

/** RunLive on the run `router.refresh()` brings, with the RunActions state `control()` drove: the notice must outlive it. */
function afterRefresh(initial: TimelineView) {
  const actionSlots = hooks.slots!;
  const liveSlots: unknown[] = [];
  const live = () => { hooks.slots = liveSlots; hooks.index = 0; return render(RunLive({ initial, query: '', capabilities: ADMIN, recordedLabels: [], links: LINKS })); };
  live();
  const slot = liveSlots.indexOf(INITIAL_RUN_ACTIONS);
  hooks.slots = actionSlots;
  expect(slot, 'the write controls stay mounted after the refresh').toBeGreaterThanOrEqual(0);
  liveSlots[slot] = actionSlots[0];
  liveSlots[slot + 1] = actionSlots[1];
  const html = live();
  hooks.slots = actionSlots;
  return html;
}

test('1000 events with truncated make 10 pages and say the earliest 1000 are shown', async () => {
  const thousand = events(1000);
  const first = timelineView(thousand, new URLSearchParams());
  expect(first).toMatchObject({ page: 1, pages: 10, invalid: false });
  expect(first.rows.map(row => row.id)).toEqual(thousand.slice(0, 100).map(row => row.id));
  expect(timelineView(thousand, new URLSearchParams('page=10')).rows.map(row => row.id)).toEqual(thousand.slice(900).map(row => row.id));
  expect(timelineView([], new URLSearchParams())).toEqual({ rows: [], page: 1, pages: 1, invalid: false });
  api({ [TIMELINE]: { body: timeline(thousand, { truncated: true }) } });
  let html = await detail();
  expect(html).toContain(TRUNCATED_TEXT);
  expect(html).toContain('Page 1 of 10');
  expect(html).toContain(`href="/operate/runs/${RUN}?page=2">Next page</a>`);
  expect(html).toContain('>reason-100</td>');
  expect(html).not.toContain('>reason-101</td>');
  expect(html, 'the totals count every event, not the events shown').toContain('<dt>Tool calls</dt><dd>4000</dd>');
  expect(html).toContain('<dt>Model cost</dt><dd>1.2346</dd>');
  html = await detail({ page: '10' });
  expect(html).toContain('Page 10 of 10');
  expect(html).toContain('>reason-1000</td>');
  expect(html).not.toContain('>reason-900</td>');
  expect(html).toContain(`href="/operate/runs/${RUN}?page=9">Previous page</a>`);
  expect(html).not.toContain('Next page');
  api({ [TIMELINE]: { body: timeline(events(3), { truncated: true }) } });
  html = await detail();
  expect(html).toContain(TRUNCATED_TEXT);
  expect(html).not.toContain('Page 1 of');
  api({ [TIMELINE]: { body: timeline(thousand) } });
  expect(await detail()).not.toContain(TRUNCATED_TEXT);
});

test('page 11, page 0 or an unknown kind renders the bad-address state', async () => {
  const thousand = events(1000);
  for (const bad of ['page=11', 'page=0', 'page=01', 'page=abc', 'page=-1', 'page=1&page=2', 'kind=memory', 'kind=tool.invoke',
    'kind=TOOL', 'kind=tool&kind=model']) {
    expect(timelineView(thousand, new URLSearchParams(bad)), bad).toMatchObject({ rows: [], invalid: true });
  }
  expect(timelineView(thousand.slice(0, 900), new URLSearchParams('page=10')).invalid).toBe(true);
  expect(timelineView(thousand.slice(0, 901), new URLSearchParams('page=10')).invalid).toBe(false);
  expect(timelineView(thousand, new URLSearchParams('page=&kind=')).invalid).toBe(false);
  for (const query of [{ page: '11' }, { page: '0' }, { kind: 'memory' }] as Record<string, string>[]) {
    api({ [TIMELINE]: { body: timeline(thousand) } });
    const html = await detail(query);
    expect(html, JSON.stringify(query)).toContain('This list address is not valid');
    expect(html).toContain(`href="/operate/runs/${RUN}">Show the first page</a>`);
    expect(html).not.toContain('>reason-1</td>');
    expect(html, 'the run itself still shows').toContain('<dt>Tool calls</dt><dd>4000</dd>');
  }
});

test('the kind filter pages only that kind', async () => {
  const mixed = [event(1, 'run.started'), ...events(150, 'tool.invoke', 2), ...events(50, 'model.complete', 200), event(300, 'approval.requested'),
    event(301, 'kill.engaged'), event(302, 'run.ended')];
  let view = timelineView(mixed, new URLSearchParams('kind=tool'));
  expect(view).toMatchObject({ page: 1, pages: 2, invalid: false });
  expect(view.rows.every(row => row.kind === 'tool.invoke')).toBe(true);
  expect(timelineView(mixed, new URLSearchParams('kind=tool&page=2')).rows).toHaveLength(50);
  view = timelineView(mixed, new URLSearchParams('kind=model'));
  expect(view).toMatchObject({ pages: 1 });
  expect(view.rows).toHaveLength(50);
  expect(timelineView(mixed, new URLSearchParams('kind=run')).rows.map(row => row.kind)).toEqual(['run.started', 'run.ended']);
  expect(timelineView(mixed, new URLSearchParams('kind=kill')).rows.map(row => row.id)).toEqual(['event-301']);
  expect(timelineView(mixed, new URLSearchParams()).pages).toBe(3);
  api({ [TIMELINE]: { body: timeline(mixed) } });
  const html = await detail({ kind: 'tool' });
  expect(html).toContain('Page 1 of 2');
  expect(html).toContain(`href="/operate/runs/${RUN}?kind=tool&amp;page=2">Next page</a>`);
  expect(html).toContain('<option value="tool" selected="">Tool calls</option>');
  expect(html).not.toContain('>reason-200</td>');
});

test('a poll while running keeps the page and updates the totals, and stops once ended', async () => {
  api();
  hooks.slots = [];
  const initial = parseTimeline(timeline(events(250)))!;
  const live = () => { hooks.index = 0; hooks.polls = []; return render(RunLive({ initial, query: 'page=2', capabilities: ADMIN, recordedLabels: [], links: LINKS })); };
  let html = live();
  expect(hooks.polls).toHaveLength(1);
  expect(hooks.polls[0].opts).toEqual({ intervalMs: 10_000 });
  expect(html).toContain('Page 2 of 3');
  let reads = api({ [TIMELINE]: { body: timeline(events(300), { totals: { ...TOTALS, tool_calls: 4100 } }) } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(reads).toEqual([{ path: TIMELINE, passive: true }]);
  html = live();
  expect(html, 'the poll keeps the page').toContain('Page 2 of 3');
  expect(html).toContain('>reason-101</td>');
  expect(html).not.toContain('>reason-1</td>');
  expect(html).toContain('<dt>Tool calls</dt><dd>4100</dd>');
  api({ [TIMELINE]: { status: 503, body: { request_id: requestId } } });
  expect(await hooks.polls[0].fn(), 'a failed read backs off').toBe(false);
  expect(live(), 'and keeps what it showed').toContain('<dt>Tool calls</dt><dd>4100</dd>');
  api({ [TIMELINE]: { body: timeline(events(300), { run: runView({ state: 'succeeded', ended_at: at }), totals: { ...TOTALS, tool_calls: 4200 } }) } });
  expect(await hooks.polls[0].fn()).toBe(true);
  live();
  html = live();
  expect(html).toContain('<dt>Tool calls</dt><dd>4200</dd>');
  expect(html).toContain('Page 2 of 3');
  expect(html).not.toContain('End as');
  reads = api();
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(reads, 'an ended run is not polled').toEqual([]);
  hooks.slots = [];
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { assign, pathname: `/operate/runs/${RUN}`, search: '?page=2' } });
  live();
  api({ [TIMELINE]: { status: 401, body: {} } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(assign).toHaveBeenCalledWith(`/auth/login?return=%2Foperate%2Fruns%2F${RUN}%3Fpage%3D2`);
});

test('timeline strings render as text', async () => {
  api({ [TIMELINE]: { body: timeline([event(1, 'tool.invoke', { reason: '<script>alert(1)</script>', capability: '<b>cap</b>' })],
    { run: runView({ agent_name: '<i>Copilot</i>', purpose: '<u>p</u>' }) }) } });
  const html = await detail();
  expect(html).not.toContain('<script>');
  expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  expect(html).toContain('&lt;b&gt;cap&lt;/b&gt;');
  expect(html).toContain('&lt;i&gt;Copilot&lt;/i&gt;');
  expect(html).not.toContain('internal detail text');
  expect(html).not.toContain('style=');
  expect(eventBadge('tool.invoke', 'denied')).toEqual({ status: 'denied', label: 'Denied' });
  expect(eventBadge('tool.invoke', 'flagged')).toEqual({ status: 'held', label: 'Flagged' });
  expect(eventBadge('kill.engaged', 'engaged')).toEqual({ status: 'killed', label: 'Engaged' });
  expect(eventBadge('run.started', null)).toEqual({ status: 'pending', label: 'Run started' });
  expect(eventBadge('run.new_kind', null)).toEqual({ status: 'pending', label: 'run.new_kind' });
  expect(eventBadge('tool.invoke', 'sideways')).toEqual({ status: 'pending', label: 'sideways' });
});

test('approval and kill events link to their pages', async () => {
  const linked = timeline([event(1, 'approval.requested', { outcome: 'pending', approval_id: 'ap-1/x', request_id: requestId }),
    event(2, 'kill.engaged', { outcome: 'engaged', kill_id: 'k-1' })]);
  api({ [TIMELINE]: { body: linked } }, ADMIN, APPROVAL_PACKS);
  let html = await detail();
  expect(html).toContain('href="/operate/approvals/ap-1%2Fx">Approval</a>');
  expect(html).toContain('href="/operate/kills/k-1">Kill</a>');
  expect(html).toContain(`<code class="ag-code">${requestId}</code>`);
  expect(html).toContain('Approval requested');
  expect(html).toContain('Waiting');
  api({ [TIMELINE]: { body: linked } });
  html = await detail();
  expect(html, 'approvals are off without their packs').not.toContain('/operate/approvals/');
  expect(html).toContain('<code class="ag-code">ap-1/x</code>');
  expect(html).toContain('href="/operate/kills/k-1">Kill</a>');
  api({ [TIMELINE]: { body: linked } }, AUDITOR, APPROVAL_PACKS);
  html = await detail();
  expect(html).not.toContain('/operate/approvals/');
  expect(html).not.toContain('/operate/kills/');
  expect(html).toContain('<code class="ag-code">ap-1/x</code>');
  expect(html).toContain('<code class="ag-code">k-1</code>');
});

test('end offers three states for an attached running run, and failed or cancelled for taint_lost', async () => {
  const actions = (capabilities: string[], state: string, attached: boolean) => runActions({ capabilities }, { state, attached });
  expect(actions(ADMIN, 'running', true)).toEqual({ end: ['succeeded', 'failed', 'cancelled'], resume: false });
  expect(actions(ADMIN, 'running', false)).toEqual({ end: [], resume: false });
  expect(actions(ADMIN, 'taint_lost', false)).toEqual({ end: ['failed', 'cancelled'], resume: true });
  expect(actions(OPERATOR, 'taint_lost', true)).toEqual({ end: ['failed', 'cancelled'], resume: true });
  expect(actions(OWNER, 'taint_lost', false)).toEqual({ end: ['failed', 'cancelled'], resume: false });
  expect(actions(OWNER, 'running', true)).toEqual({ end: ['succeeded', 'failed', 'cancelled'], resume: false });
  expect(actions(AUDITOR, 'taint_lost', true)).toEqual({ end: [], resume: false });
  expect(actions(ADMIN, 'succeeded', true)).toEqual({ end: [], resume: false });
  const ended = runView({ state: 'cancelled', ended_at: at });
  const sent = browser([new TypeError('down'), new TypeError('down'), Response.json(ended), failure(409)]);
  let props = control();
  let html = render(<RunActionsView {...props} />);
  for (const label of ['End as succeeded', 'End as failed', 'End as cancelled']) expect(html).toContain(`>${label}</button>`);
  expect(html).not.toContain('Resume run');
  props.onEnd('cancelled');
  props = control();
  html = render(<RunActionsView {...props} />);
  expect(html).toContain('End this run as cancelled?');
  expect(html).toContain('Run of <strong>Support Copilot</strong>');
  await props.onConfirm();
  expect(sent).toHaveLength(2);
  expect(sent[0]).toMatchObject({ method: 'POST', path: `/v1/agents/${AGENT}/runs/${RUN}/end`, csrf: 'c1', body: { state: 'cancelled' } });
  expect(sent[0].key).toMatch(/^[0-9a-f-]{36}$/);
  expect(sent[1].key, 'the retry inside one click replays the key').toBe(sent[0].key);
  props = control();
  expect(props.state.notice?.result.kind).toBe('failed');
  expect(hooks.refresh).not.toHaveBeenCalled();
  props.onEnd('cancelled');
  await control().onConfirm();
  expect(sent[2].key, 'a second click after no answer replays the key').toBe(sent[0].key);
  props = control();
  expect(props.state.notice).toEqual({ action: 'end', result: { kind: 'ok', run: ended } });
  expect(render(<RunActionsView {...props} />)).toContain(ENDED_TEXT);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  html = afterRefresh(parseTimeline(timeline(events(3), { run: ended }))!);
  expect(html, 'the notice outlives the refresh that ends the run').toContain(ENDED_TEXT);
  expect(html).not.toContain('End as');
  props.onEnd('cancelled');
  await control().onConfirm();
  expect(sent[3].key, 'an answered end starts the next one with a new key').not.toBe(sent[0].key);
  props = control();
  expect(props.state.notice).toEqual({ action: 'end', result: { kind: 'changed' } });
  html = render(<RunActionsView {...props} />);
  expect(html).toContain(CHANGED_TEXT);
  expect(html).not.toContain('internal detail text');
  expect(hooks.refresh).toHaveBeenCalledTimes(2);
  const pending = browser([null]);
  hooks.slots = [];
  control().onEnd('failed');
  void control().onConfirm();
  props = control();
  expect(props.state.busy).toBe(true);
  void props.onConfirm();
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(pending, 'a second confirm while busy sends nothing').toHaveLength(1);
  html = render(<RunActionsView {...props} />);
  expect(html).toContain('disabled="">End as failed</button>');
});

test('resume needs one to four classifications and valid labels, with none preselected', async () => {
  expect(resumeProblems([], '')).toEqual(['classification']);
  expect(resumeProblems(['confidential'], '')).toEqual([]);
  expect(resumeProblems(['public', 'internal', 'confidential', 'secret'], 'finance, payroll')).toEqual([]);
  expect(resumeProblems(['public', 'internal', 'confidential', 'secret', 'public'], '')).toEqual(['classification']);
  expect(resumeProblems(['top'], '')).toEqual(['classification']);
  for (const labels of ['Finance', 'a'.repeat(33), '1abc', 'fin_ance', 'secret-docs', 'api-key', 'session-token', 'sk-abcdefghijkl', 'xakiaabcdefghijkl',
    Array.from({ length: 17 }, (_, n) => `l${n}`).join(',')]) {
    expect(resumeProblems(['internal'], labels), labels).toEqual(['labels']);
  }
  expect(resumeProblems(['internal'], 'desk-abcdefghijkl, sk-abcdefghijk'), 'the secret shape needs sk- first and 12 more').toEqual([]);
  expect(resumeProblems(['internal'], Array.from({ length: 16 }, (_, n) => `l${n}`).join(','))).toEqual([]);
  expect(resumeLabels(' finance, ,payroll ')).toEqual(['finance', 'payroll']);
  const lost = parseRun(runView({ state: 'taint_lost', attached: false }))!;
  const sent = browser([Response.json(runView())]);
  let props = control(lost, ADMIN, ['pii', 'finance']);
  let html = render(<RunActionsView {...props} />);
  expect(html).toContain('>Resume run</button>');
  expect(html).not.toContain('checked=""');
  expect(html).toContain('<span class="ag-badge-label">pii</span>');
  expect(html).toContain('ag-status-tainted');
  props.onResume();
  props = control(lost, ADMIN, ['pii', 'finance']);
  html = render(<RunActionsView {...props} />);
  expect(html).toContain(CLASSIFICATION_PROBLEM);
  expect(props.state.asking).toBeNull();
  props.onToggle('confidential');
  props.onToggle('internal');
  props.onToggle('secret');
  props.onToggle('secret');
  props.onLabels('Finance');
  props = control(lost, ADMIN, ['pii', 'finance']);
  props.onResume();
  props = control(lost, ADMIN, ['pii', 'finance']);
  expect(render(<RunActionsView {...props} />)).toContain(LABELS_PROBLEM);
  expect(props.state.classification).toEqual(['internal', 'confidential']);
  props.onLabels('finance');
  props = control(lost, ADMIN, ['pii', 'finance']);
  props.onResume();
  props = control(lost, ADMIN, ['pii', 'finance']);
  html = render(<RunActionsView {...props} />);
  expect(html).toContain('Resume this run as Internal, Confidential, with the labels finance?');
  expect(html).not.toContain(LABELS_PROBLEM);
  expect(sent).toHaveLength(0);
  await props.onConfirm();
  expect(sent).toHaveLength(1);
  expect(sent[0]).toMatchObject({ method: 'POST', path: `/v1/agents/${AGENT}/runs/${RUN}/taint-resume`, csrf: 'c1',
    body: { classification: ['internal', 'confidential'], labels: ['finance'] } });
  expect(sent[0].key).toMatch(/^[0-9a-f-]{36}$/);
  props = control(lost, ADMIN, ['pii', 'finance']);
  expect(render(<RunActionsView {...props} />)).toContain(RESUMED_TEXT);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  html = afterRefresh(parseTimeline(timeline(events(3), { run: runView({ attached: false }) }))!);
  expect(html, 'a resumed run that is not attached offers nothing, and still says it resumed').toContain(RESUMED_TEXT);
  expect(html).not.toContain('Resume run');
  expect(html).not.toContain('End as');
  hooks.slots = [];
  expect(render(<RunActionsView {...control(lost, OWNER)} />), 'resume needs kill.engage').not.toContain('Resume run');
});

test('resume 412 says it cannot be resumed and suggests ending', async () => {
  const lost = parseRun(runView({ state: 'taint_lost', attached: false }))!;
  for (const status of [412, 409]) {
    browser([failure(status)]);
    expect(await resumeRun(lost, ['internal'], [], 'k1'), String(status)).toEqual({ kind: 'cannot_resume' });
  }
  browser([failure(412)]);
  hooks.slots = [];
  let props = control(lost);
  props.onToggle('internal');
  control(lost).onResume();
  await control(lost).onConfirm();
  props = control(lost);
  expect(props.state.notice).toEqual({ action: 'resume', result: { kind: 'cannot_resume' } });
  let html = render(<RunActionsView {...props} />);
  expect(html).toContain(CANNOT_RESUME_TEXT);
  expect(CANNOT_RESUME_TEXT).toContain('end it instead');
  expect(html).toContain('role="alert"');
  expect(html).not.toContain('internal detail text');
  expect(html, 'End stays on offer').toContain('>End as failed</button>');
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  browser([failure(403)]);
  props.onResume();
  await control(lost).onConfirm();
  html = render(<RunActionsView {...control(lost)} />);
  expect(html).toContain('<code class="ag-code">kill.engage</code>');
  browser([failure(400, ['field:labels'])]);
  control(lost).onResume();
  await control(lost).onConfirm();
  html = render(<RunActionsView {...control(lost)} />);
  expect(html).toContain(REFUSED_TEXT);
  expect(html).not.toContain('internal detail text');
});

test('an auditor sees the timeline without agent links or actions', async () => {
  const lost = timeline(events(3), { run: runView({ state: 'taint_lost', attached: true }) });
  let reads = api({ [TIMELINE]: { body: lost } }, AUDITOR);
  let html = await detail();
  expect(html).toContain('Support Copilot');
  expect(html).not.toContain('/operate/agents/');
  expect(html).not.toContain('End as');
  expect(html).not.toContain('Resume run');
  expect(html).toContain('>reason-1</td>');
  expect(paths(reads)).toEqual(['/auth/session', '/api/v1/packs', TIMELINE, `/v1/agent-runs/${RUN}/tree`]);
  reads = api({ [TIMELINE]: { body: lost }, [`/v1/agent-runs/${RUN}/tree`]: { status: 412, body: { details: [] } } }, AUDITOR);
  html = await detail();
  expect(html).toContain(PART_OF_TREE_TEXT);
  expect(html).toContain('>reason-1</td>');
  api({ [TIMELINE]: { body: lost } }, ADMIN);
  html = await detail();
  expect(html).toContain(`href="/operate/agents/${AGENT}">Support Copilot</a>`);
  expect(html).toContain('>End as failed</button>');
  expect(html).toContain('>Resume run</button>');
});

test('the tree reads from the root and shows taint labels', async () => {
  const child = uuid(5);
  const tree = { root_run_id: ROOT, totals: TOTALS, truncated: true, nodes: [
    node(ROOT, 0, { agent_name: 'Planner' }),
    node(RUN, 1, { state: 'taint_lost', peer_call_id: uuid(9), peer_call_state: 'suspended', taint_labels: ['finance', 'pii'] }),
    node(child, null, { agent_name: 'Helper', state: 'succeeded' }),
  ] };
  const reads = api({
    [TIMELINE]: { body: timeline(events(3), { run: runView({ state: 'taint_lost', attached: false }) }) },
    [OWN_READ]: { body: { id: RUN, state: 'taint_lost', parent_run_id: ROOT, root_run_id: ROOT } },
    [`/v1/agent-runs/${ROOT}/tree`]: { body: tree },
  });
  const html = await detail();
  expect(paths(reads)).toEqual(['/auth/session', '/api/v1/packs', TIMELINE, OWN_READ, `/v1/agent-runs/${ROOT}/tree`]);
  expect(html).toContain(`href="/operate/runs/${ROOT}">Planner</a>`);
  expect(html).toContain('Support Copilot (this run)');
  expect(html).toContain(`href="/operate/runs/${child}">Helper</a>`);
  expect(html).toContain('Unknown');
  expect(html).toContain('Suspended by a kill');
  expect(html.match(/ag-status-tainted"><svg[^]*?<span class="ag-badge-label">(finance|pii)<\/span>/g)).toHaveLength(4);
  expect(html).toContain(TREE_TRUNCATED_TEXT);
  api({ [`/v1/agent-runs/${RUN}/tree`]: { status: 503, body: { request_id: requestId } } });
  const failed = await detail();
  expect(failed).toContain(requestId);
  expect(failed).toContain('>reason-1</td>');
});

test('the runs list keeps agent_id and state in the URL and refuses a bad cursor', async () => {
  expect(runListPage(new URLSearchParams(`agent_id=${AGENT}&state=taint_lost&cursor=${RUN}`)))
    .toEqual({ cursor: RUN, filters: { agent_id: AGENT, state: 'taint_lost' }, invalid: false });
  expect(runListPage(new URLSearchParams())).toEqual({ filters: {}, invalid: false });
  for (const bad of ['cursor=abc', `cursor=${RUN.toUpperCase()}`, 'agent_id=abc', `agent_id=${AGENT}&agent_id=${RUN}`, 'state=open',
    'state=running&state=failed']) {
    expect(runListPage(new URLSearchParams(bad)).invalid, bad).toBe(true);
  }
  let reads = api({ '/v1/agent-runs': { body: { items: [runView()], next_cursor: ROOT } } });
  let html = await list({ agent_id: AGENT, state: 'taint_lost' });
  expect(paths(reads)).toContain(`/v1/agent-runs?agent_id=${AGENT}&state=taint_lost&limit=50`);
  expect(html).toContain(`href="/operate/runs?agent_id=${AGENT}&amp;state=taint_lost&amp;cursor=${ROOT}">Next page</a>`);
  expect(html).toContain(`href="/operate/runs/${RUN}">triage</a>`);
  expect(html).toContain(`href="/operate/agents/${AGENT}">Support Copilot</a>`);
  expect(html).toContain('href="/operate/runs">Show every agent&#x27;s runs</a>');
  expect(html).toContain('<option value="taint_lost" selected="">Taint lost</option>');
  expect(html, 'the filter form keeps the agent').toContain('name="agent_id"');
  expect(html).toContain(`<option value="${AGENT}" selected="">Support Copilot</option>`);
  expect(html).toContain('>Refresh</button>');
  reads = api();
  html = await list({ cursor: RUN });
  expect(paths(reads)).toContain(`/v1/agent-runs?limit=50&cursor=${RUN}`);
  expect(html, 'no agent filter without one in the address').not.toContain('name="agent_id"');
  for (const bad of [{ cursor: 'abc' }, { agent_id: 'abc' }, { state: 'open' }] as Record<string, string>[]) {
    reads = api();
    html = await list(bad);
    expect(html, JSON.stringify(bad)).toContain('This list address is not valid');
    expect(paths(reads).some(read => read.startsWith('/v1/agent-runs'))).toBe(false);
  }
  api({}, AUDITOR);
  html = await list();
  expect(html).not.toContain('/operate/agents/');
  expect(html).toContain('Support Copilot');
});

test('a role without a run reader capability gets PermissionDenied and reads no run', async () => {
  for (const page of [() => list(), () => detail()]) {
    let reads = api({}, CHECKER);
    let html = await page();
    expect(html).toContain('You do not have permission');
    expect(html).toContain('<code class="ag-code">agent.manage</code>');
    expect(paths(reads)).toEqual(['/auth/session', '/api/v1/packs']);
    reads = api({}, ADMIN, []);
    html = await page();
    expect(html).toContain('Not found');
    expect(paths(reads)).toEqual(['/auth/session', '/api/v1/packs']);
  }
});

test('a malformed timeline or run page is retry', async () => {
  const good = timeline();
  expect(parseTimeline(good)).not.toBeNull();
  for (const body of [null, [], { ...good, truncated: 'no' }, { ...good, events: {} }, { ...good, events: [{ ...event(1), kind: 3 }] },
    { ...good, events: [{ ...event(1), risk_score: '5' }] }, { ...good, events: [{ ...event(1), approval_id: 7 }] },
    { ...good, totals: { ...TOTALS, denied: -1 } }, { ...good, totals: { ...TOTALS, cost_micros: undefined } },
    { ...good, run: { ...runView(), attached: 'yes' } }, { ...good, run: { ...runView(), id: '' } }]) {
    expect(parseTimeline(body), JSON.stringify(body)?.slice(0, 80)).toBeNull();
  }
  expect(parseRunPage({ items: [runView()], next_cursor: 5 })).toBeNull();
  expect(parseRunPage({ items: [runView(), { id: 'x' }], next_cursor: null })).toBeNull();
  api({ [TIMELINE]: { body: { ...good, truncated: 'no' } } });
  expect(await detail()).toContain(`href="/operate/runs/${RUN}">Try again</a>`);
  api({ [TIMELINE]: { status: 503, body: { request_id: requestId } } });
  expect(await detail()).toContain(requestId);
  api({ [TIMELINE]: { status: 404, body: {} } });
  expect(await detail()).toContain('Not found');
  api({ [TIMELINE]: { status: 403, body: {} } });
  expect(await detail()).toContain('<code class="ag-code">agent.manage</code>');
  api({ '/v1/agent-runs': { body: { items: [{ id: 'x' }], next_cursor: null } } });
  expect(await list()).toContain('href="/operate/runs">Try again</a>');
});

// Follows every value import (static, side-effect, re-export and dynamic, single or double quoted) from the run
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

test('the run controls import nothing server only', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const entries = ['areas/operate/RunLive.tsx', 'areas/operate/RunActions.tsx'].map(file => path.join(root, file));
  for (const entry of entries) expect(readFileSync(entry, 'utf8').startsWith("'use client';\n"), entry).toBe(true);
  const actionSource = readFileSync(path.join(root, 'areas/operate/actions-runs.ts'), 'utf8');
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
  expect([...boundaries], 'the only server action is the timeline poll').toEqual(['areas/operate/actions-runs.ts']);
  const files = [...seen].map(relative);
  for (const reached of ['areas/operate/runs.ts', 'lib/api/mutate.ts', 'lib/session/live.ts', 'lib/session/poll.ts']) {
    expect(files, `the walk follows imports to ${reached}`).toContain(reached);
  }
  for (const server of ['lib/api/request.ts', 'lib/session/session.ts', 'lib/shell/reads.ts', 'lib/nav.ts']) {
    expect(files, `the controls reach ${server}`).not.toContain(server);
  }
  for (const forbidden of ['next/headers', 'server-only']) expect([...bare]).not.toContain(forbidden);
});

test('a run id that is not a UUID renders not found with no read', async () => {
  for (const id of ['run-7', `${RUN}x`, 'a/b']) {
    const reads = api();
    const html = render(await RunPage({ params: Promise.resolve({ id }), searchParams: Promise.resolve({}) }));
    expect(html, id).toContain('Not found');
    expect(paths(reads), id).toEqual(['/auth/session', '/api/v1/packs']);
  }
});
