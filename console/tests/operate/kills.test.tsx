import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import KillPage from '../../app/(console)/operate/kills/[id]/page';
import EngageKillPage from '../../app/(console)/operate/kills/new/page';
import KillsPage from '../../app/(console)/operate/kills/page';
import { EngageKill, EngageKillView } from '../../areas/operate/EngageKill';
import { INITIAL_RECOVERY, KillRecovery, KillRecoveryView } from '../../areas/operate/KillRecovery';
import {
  ACKNOWLEDGED_TEXT, CHANGED_TEXT, ENGAGE_CONFLICT_TEXT, ENGAGE_REFUSED_TEXT, ENGAGE_RETRY_TEXT, ENGAGED_TEXT, EXPIRED_TEXT, EXPIRY_CHOICES, PROBLEM_TEXT,
  REENABLE_HELP, REENABLED_TEXT, TARGET_NOT_FOUND_TEXT, TENANT_WARNING, acknowledgeKill, engageKill, engageProblems, engageTarget, expiresAt,
  killActions, parseKill, reenableKill,
} from '../../areas/operate/kills';
import { MAKER_REFUSED_TEXT, PROPOSE_HELP, PROPOSE_LABEL, PROPOSED_TEXT, ProposeKillRecovery, ProposeKillRecoveryView } from '../../areas/govern/ProposeKillRecovery';
import { refreshKills } from '../../areas/operate/actions-kills';
import { KillDetailView, KillLive, KillsLive } from '../../areas/operate/KillsLive';
import type { KillView } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
// With `slots` set, useState keeps its values here in call order, so a test can call a control as a function and drive
// its handlers; `index` restarts at every call (one call is one render). usePoll records each call.
const hooks = vi.hoisted(() => ({
  slots: null as unknown[] | null, index: 0, refresh: vi.fn(), push: vi.fn(),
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
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh, push: hooks.push }) }));
afterEach(() => {
  hooks.slots = null; hooks.polls = []; hooks.refresh.mockClear(); hooks.push.mockClear();
  vi.useRealTimers(); vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs();
});

const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const KILL = uuid(1);
const AGENT = uuid(2);
const VERSION = uuid(3);
const SHADOW = uuid(5);
const ME = uuid(7);
const TENANT = uuid(8);
const OTHER = uuid(9);
const EXECUTOR = '00000000-0000-7000-8000-000000004173';
const at = '2026-12-01T10:00:00Z';
const later = '2026-12-01T10:02:05Z';
const requestId = '01890000-0000-7000-8000-000000000001';
const V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const OPERATOR = ['agent.manage', 'approval.decide', 'kill.engage', 'kill.manage'];
const OWNER = ['agent.manage'];
const AUDITOR = ['audit.read', 'directory.read'];
const ACME = { tenantId: TENANT, tenantName: 'Acme Labs' };

function killView(overrides: Record<string, unknown> = {}) {
  return { id: KILL, scope: 'agent', scope_id: AGENT, reason: 'runaway tool loop', expires_at: null, ack_at: null, mttk_ms: null,
    status: 'engaged', created_at: at, actor_principal_id: OTHER, ack_principal_id: null, ...overrides };
}
const POINTS = [
  { point: 'toolgw', applies: true, status: 'current', last_poll_at: at },
  { point: 'modelgw', applies: true, status: 'stale', last_poll_at: at },
  { point: 'a2a', applies: false, status: 'never_reported', last_poll_at: null },
];
const detailBody = (overrides: Record<string, unknown> = {}) => ({ ...killView(overrides), audit_event_id: 'ev-1', enforced_at: POINTS });
const record = (id = KILL) => ({ id, tenant_id: TENANT, scope: 'agent', scope_id: AGENT, reason: 'runaway tool loop', expires_at: null,
  actor_principal_id: ME, created_at: at });
function session(capabilities: string[], tenantName: string | undefined = 'Acme Labs') {
  return { principal_id: ME, tenant_id: TENANT, ...(tenantName ? { tenant_name: tenantName } : {}), display_name: 'Avery Stone', role: 'operator',
    capabilities, bootstrap_admin: false, groups: [], idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z' };
}
const AGENTS = { items: [
  { id: AGENT, name: 'Support Copilot', origin: 'hosted', attachment_mode: 'hosted' },
  { id: SHADOW, name: 'Shadow Bot', origin: 'discovered', attachment_mode: 'discovered' },
] };
const VERSIONS = { items: [{ id: uuid(4), agent_id: AGENT, ordinal: 1 }, { id: VERSION, agent_id: AGENT, ordinal: 2 }] };

type Answer = { status?: number; body: unknown };
type Read = { path: string; passive: boolean };

/** The control API as the pages read it: answers by path (with its query), and records each read. */
function api(overrides: Record<string, Answer> = {}, capabilities = OPERATOR, packs = ['agp.core'], tenantName?: string) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const answers: Record<string, Answer> = {
    '/auth/session': { body: session(capabilities, tenantName) },
    '/api/v1/packs': { body: { packs: packs.map(pack_id => ({ pack_id, enabled: true })) } },
    '/v1/kill': { body: { items: [killView()], next_cursor: null } },
    [`/v1/kill/${KILL}`]: { body: detailBody() },
    '/v1/agents': { body: AGENTS },
    [`/v1/agents/${AGENT}/versions`]: { body: VERSIONS },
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
const SESSION_READS = ['/auth/session', '/api/v1/packs'];

async function list(query: Record<string, string | string[]> = {}) {
  return render(await KillsPage({ searchParams: Promise.resolve(query) }));
}
async function detail(id = KILL) {
  return render(await KillPage({ params: Promise.resolve({ id }) }));
}
async function engagePage(query: Record<string, string | string[]> = {}) {
  return render(await EngageKillPage({ searchParams: Promise.resolve(query) }));
}

const failure = (status: number, details: string[] = []) =>
  Response.json({ code: 'X', message: 'internal detail text', request_id: requestId, details }, { status });

type Sent = { method: string; path: string; key: string; csrf: string; body: unknown };

/** The browser for the client writes: relative fetches, the CSRF cookie and window.location. */
function browser(responses: (Response | Error | null)[]) {
  vi.stubGlobal('window', { location: { assign: vi.fn(), pathname: '/operate/kills/new', search: '' } });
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

type EngageProps = Parameters<typeof EngageKillView>[0];
type RecoveryProps = Parameters<typeof KillRecoveryView>[0];
const AGENT_TARGET = { scope: 'agent' as const, scopeId: AGENT, targetName: 'Support Copilot', tenant: ACME };

function engage(props: Parameters<typeof EngageKill>[0] = AGENT_TARGET) {
  hooks.slots ??= [];
  hooks.index = 0;
  return EngageKill(props).props as EngageProps;
}
function recovery(view = parseKill(killView({ status: 'acknowledged', ack_at: at, ack_principal_id: ME }))!, capabilities = OPERATOR) {
  hooks.slots ??= [];
  hooks.index = 0;
  return KillRecovery({ view, actions: killActions({ capabilities }, view), target: 'Support Copilot' }).props as RecoveryProps;
}
const CONTEXT = { principalId: ME, agents: { [AGENT]: 'Support Copilot' }, tenant: 'Acme Labs' };
const MAKER = [...OPERATOR, 'kill.recover.make'];
const CHANGE_PACKS = ['agp.core', 'agp.identity', 'exec.temporal'];
const CHANGE = uuid(10);
type ProposeProps = Parameters<typeof ProposeKillRecoveryView>[0];
function propose(view: KillView) {
  hooks.slots ??= [];
  hooks.index = 0;
  return ProposeKillRecovery({ kill: view, offered: true, target: 'crm.update' }).props as ProposeProps;
}

/** KillLive on the kill `router.refresh()` brings, with the KillRecovery state `recovery()` drove: the notice must outlive it. */
function afterRefresh(initial: KillView) {
  const actionSlots = hooks.slots!;
  const liveSlots: unknown[] = [];
  const live = () => { hooks.slots = liveSlots; hooks.index = 0; return render(KillLive({ initial, capabilities: OPERATOR, context: CONTEXT })); };
  live();
  const slot = liveSlots.indexOf(INITIAL_RECOVERY);
  hooks.slots = actionSlots;
  expect(slot, 'the recovery control stays mounted after the refresh').toBeGreaterThanOrEqual(0);
  liveSlots[slot] = actionSlots[0];
  liveSlots[slot + 1] = actionSlots[1];
  const html = live();
  hooks.slots = actionSlots;
  return html;
}

test('engage keeps one key across a retry and a second click, and a changed reason gets a new key', async () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-12-01T10:00:00.000Z'));
  const sent = browser([new Error('offline'), new Error('offline'), new Error('offline'), Response.json(record(), { status: 201 }),
    Response.json(record(uuid(11)), { status: 201 })]);
  engage().onExpiry('1h');
  engage().onEngage();
  let props = engage();
  expect(props.state.asking).toBe(true);
  const dialog = render(<EngageKillView {...props} />);
  expect(dialog).toContain('Engage this kill?');
  expect(dialog).toContain('Agent <strong>Support Copilot</strong>');
  expect(dialog, 'the reason is required').toContain('required=""');
  expect(dialog).toContain('ag-button-danger');
  await engage().onConfirm('runaway tool loop');
  props = engage();
  expect(props.state.result).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(sent, 'one engage tries twice').toHaveLength(2);
  expect(hooks.push).not.toHaveBeenCalled();
  vi.setSystemTime(new Date('2026-12-01T10:00:05.000Z'));
  engage().onEngage();
  const first = engage().onConfirm('runaway tool loop');
  const second = engage().onConfirm('runaway tool loop');
  await Promise.all([first, second]);
  expect(sent, 'the click while the first is in flight sends nothing').toHaveLength(4);
  expect(sent[0].key).toMatch(V4);
  expect(new Set(sent.map(write => write.key)).size, 'every attempt of one intended kill sends one key').toBe(1);
  expect(sent[0]).toMatchObject({ method: 'POST', path: '/v1/kill', csrf: 'c1',
    body: { scope: 'agent', scope_id: AGENT, reason: 'runaway tool loop', expires_at: '2026-12-01T11:00:00.000Z' } });
  expect(sent.map(write => write.body), 'the retried body keeps its expiry instant').toEqual(Array(4).fill(sent[0].body));
  expect(hooks.push).toHaveBeenCalledWith(`/operate/kills/${KILL}`);
  engage().onEngage();
  await engage().onConfirm('runaway loop in the billing tool');
  expect(sent).toHaveLength(5);
  expect(sent[4].key).toMatch(V4);
  expect(sent[4].key, 'a changed reason is another kill').not.toBe(sent[0].key);
  expect(sent[4].body).toMatchObject({ reason: 'runaway loop in the billing tool' });
  expect(hooks.push).toHaveBeenLastCalledWith(`/operate/kills/${uuid(11)}`);
});

test('a 200 replay lands on the recorded kill like a 201', async () => {
  const body = { scope: 'agent' as const, scope_id: AGENT, reason: 'runaway tool loop' };
  for (const status of [201, 200]) {
    browser([Response.json(record(), { status })]);
    expect(await engageKill(body, 'k1'), String(status)).toEqual({ kind: 'engaged', id: KILL });
  }
  browser([Response.json({ id: 'not-an-id' }, { status: 200 })]);
  expect(await engageKill(body, 'k1')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  const sent = browser([Response.json(record(), { status: 200 })]);
  hooks.slots = [];
  engage().onEngage();
  await engage().onConfirm('runaway tool loop');
  const props = engage();
  expect(sent).toHaveLength(1);
  expect(props.state.result).toEqual({ kind: 'engaged', id: KILL });
  expect(hooks.push).toHaveBeenCalledTimes(1);
  expect(hooks.push).toHaveBeenCalledWith(`/operate/kills/${KILL}`);
  const html = render(<EngageKillView {...props} />);
  expect(html).toContain(ENGAGED_TEXT);
  expect(html).not.toContain('role="alert"');
});

test('an engage refusal maps to fixed copy', async () => {
  const cases: [Response, string, boolean][] = [
    [failure(400, ['field:scope_id']), ENGAGE_REFUSED_TEXT, true], [failure(404), TARGET_NOT_FOUND_TEXT, true], [failure(409), ENGAGE_CONFLICT_TEXT, true],
    [failure(403), '<code class="ag-code">kill.manage</code>', true], [failure(503), requestId, false],
  ];
  for (const [response, copy, fresh] of cases) {
    hooks.slots = [];
    const sent = browser([response, Response.json(record(), { status: 201 })]);
    engage().onEngage();
    await engage().onConfirm('runaway tool loop');
    const html = render(<EngageKillView {...engage()} />);
    expect(html, copy).toContain(copy);
    expect(html).not.toContain('internal detail text');
    expect(hooks.push).not.toHaveBeenCalled();
    if (!fresh) {
      // No answer: fixed copy and the request ID, and no link back to the first step that would drop the held key.
      expect(html).toContain(ENGAGE_RETRY_TEXT);
      expect(html).not.toContain('href="/operate/kills/new"');
    }
    engage().onEngage();
    await engage().onConfirm('runaway tool loop');
    // A 503 records nothing and reads as no answer, so the next attempt replays its key; any other answer starts afresh.
    expect(sent[1].key === sent[0].key, copy).toBe(!fresh);
    hooks.push.mockClear();
  }
  hooks.slots = [];
  browser([failure(401)]);
  engage().onEngage();
  await engage().onConfirm('runaway tool loop');
  expect(window.location.assign).toHaveBeenCalledWith('/auth/login?return=%2Foperate%2Fkills%2Fnew');
  expect(render(<EngageKillView {...engage()} />)).not.toContain('role="alert"');
});

test('the whole-organisation scope needs the organisation name typed', async () => {
  expect(engageProblems({ scope: 'tenant', confirmText: '' }, ACME)).toEqual(['confirm']);
  expect(engageProblems({ scope: 'tenant', confirmText: 'acme labs' }, ACME)).toEqual(['confirm']);
  expect(engageProblems({ scope: 'tenant', confirmText: 'Acme Labs ' }, ACME)).toEqual(['confirm']);
  expect(engageProblems({ scope: 'tenant', confirmText: 'Acme Labs' }, ACME)).toEqual([]);
  expect(engageProblems({ scope: 'tenant', confirmText: TENANT }, { tenantId: TENANT }), 'without a name, its id').toEqual([]);
  expect(engageProblems({ confirmText: '' }, ACME)).toEqual(['scope']);
  expect(engageProblems({ scope: 'agent', scopeId: 'nope', confirmText: '' }, ACME)).toEqual(['target']);
  expect(engageProblems({ scope: 'agent', scopeId: AGENT, reason: '  ', confirmText: '' }, ACME)).toEqual(['reason']);
  expect(engageProblems({ scope: 'agent', scopeId: AGENT, reason: 'a'.repeat(501), confirmText: '' }, ACME)).toEqual(['reason']);
  expect(engageProblems({ scope: 'agent', scopeId: AGENT, reason: 'two\nlines', confirmText: '' }, ACME)).toEqual(['reason']);
  expect(engageProblems({ scope: 'agent', scopeId: AGENT, reason: 'a'.repeat(500), confirmText: '' }, ACME)).toEqual([]);
  const reads = api();
  const html = await engagePage({ scope: 'tenant' });
  expect(html).toContain(TENANT_WARNING);
  expect(html).toContain('Type <strong>Acme Labs</strong> to confirm');
  expect(paths(reads)).toEqual(SESSION_READS);
  // The page always passes the session's tenant; the body must name it whatever the target says.
  const target = { scope: 'tenant' as const, scopeId: '', targetName: 'Acme Labs', tenant: ACME };
  const sent = browser([Response.json(record(), { status: 201 })]);
  hooks.slots = [];
  engage(target).onEngage();
  let props = engage(target);
  expect(props.state).toMatchObject({ asking: false, problems: ['confirm'] });
  expect(render(<EngageKillView {...props} />)).toContain(PROBLEM_TEXT.confirm);
  props.onConfirmText('Acme Labs');
  engage(target).onEngage();
  expect(engage(target).state).toMatchObject({ asking: true, problems: [] });
  await engage(target).onConfirm('credential leak');
  expect(sent).toHaveLength(1);
  expect(sent[0].body).toEqual({ scope: 'tenant', scope_id: TENANT, reason: 'credential leak' });
});

test('engageTarget refuses a malformed scope_id for each scope', async () => {
  const target = (query: string) => engageTarget(new URLSearchParams(query));
  expect(target('')).toEqual({ invalid: false });
  expect(target(`scope=agent&scope_id=${AGENT}`)).toEqual({ scope: 'agent', scopeId: AGENT, invalid: false });
  expect(target(`scope=agent_version&agent=${AGENT}`)).toEqual({ scope: 'agent_version', agentId: AGENT, invalid: false });
  expect(target(`scope=agent_version&scope_id=${VERSION}`)).toEqual({ scope: 'agent_version', scopeId: VERSION, invalid: false });
  expect(target('scope=tool&scope_id=tickets.read')).toEqual({ scope: 'tool', scopeId: 'tickets.read', invalid: false });
  expect(target('scope=purpose&scope_id=support')).toEqual({ scope: 'purpose', scopeId: 'support', invalid: false });
  expect(target('scope=purpose&scope_id=support.triage')).toMatchObject({ invalid: false });
  expect(target('scope=tool&scope_id=')).toEqual({ scope: 'tool', invalid: false });
  expect(target('scope=tenant')).toEqual({ scope: 'tenant', invalid: false });
  for (const bad of ['scope=agent&scope_id=nope', `scope=agent&scope_id=${AGENT.toUpperCase()}`, 'scope=agent_version&scope_id=v2',
    'scope=agent_version&agent=nope', `scope=agent&agent=${AGENT}`, 'scope=tool&scope_id=tickets', 'scope=tool&scope_id=Tickets.read',
    'scope=tool&scope_id=tickets..read', `scope=tool&scope_id=a.${'b'.repeat(127)}`, 'scope=purpose&scope_id=Support',
    'scope=purpose&scope_id=support..triage', `scope=purpose&scope_id=${'p'.repeat(65)}`, `scope=tenant&scope_id=${TENANT}`,
    `scope=tenant&agent=${AGENT}`, 'scope=everything', 'scope=agent&scope=tool', `scope_id=${AGENT}`,
    `scope=agent&scope_id=${AGENT}&scope_id=${OTHER}`]) {
    expect(target(bad), bad).toEqual({ invalid: true });
  }
  const reads = api();
  const html = await engagePage({ scope: 'tool', scope_id: 'Bad Name' });
  expect(html).toContain('This list address is not valid');
  expect(html).toContain('href="/operate/kills/new"');
  expect(paths(reads)).toEqual(SESSION_READS);
});

test('expiresAt gives a future UTC Z instant, and none gives undefined', async () => {
  const now = new Date('2026-12-01T10:00:00.000Z');
  expect(EXPIRY_CHOICES).toEqual(['none', '15m', '1h', '4h', '24h', '7d']);
  expect(expiresAt('none', now)).toBeUndefined();
  expect(EXPIRY_CHOICES.filter(choice => choice !== 'none').map(choice => expiresAt(choice, now))).toEqual([
    '2026-12-01T10:15:00.000Z', '2026-12-01T11:00:00.000Z', '2026-12-01T14:00:00.000Z', '2026-12-02T10:00:00.000Z', '2026-12-08T10:00:00.000Z']);
  api();
  const html = await engagePage({ scope: 'agent', scope_id: AGENT });
  expect(html).toContain('<option value="none" selected="">Until re-enabled</option>');
  expect(html).toContain('<option value="7d">7 days</option>');
  const sent = browser([Response.json(record(), { status: 201 })]);
  hooks.slots = [];
  engage().onEngage();
  await engage().onConfirm('runaway tool loop');
  expect(sent[0].body, 'no expiry sends none').toEqual({ scope: 'agent', scope_id: AGENT, reason: 'runaway tool loop' });
});

test('acknowledge shows only while engaged, re-enable only once acknowledged, and neither once expired', async () => {
  expect(killActions({ capabilities: OPERATOR }, { status: 'engaged' })).toEqual(['acknowledge']);
  expect(killActions({ capabilities: OPERATOR }, { status: 'acknowledged' })).toEqual(['reenable']);
  expect(killActions({ capabilities: OPERATOR }, { status: 'reenabled' })).toEqual([]);
  expect(killActions({ capabilities: OPERATOR }, { status: 'expired' })).toEqual([]);
  expect(killActions({ capabilities: OWNER }, { status: 'engaged' })).toEqual([]);
  api();
  let html = await detail();
  expect(html).toContain('>Acknowledge</button>');
  expect(html).not.toContain('>Re-enable</button>');
  api({ [`/v1/kill/${KILL}`]: { body: detailBody({ status: 'acknowledged', ack_at: later, ack_principal_id: ME, mttk_ms: 125000 }) } });
  html = await detail();
  expect(html).toContain('>Re-enable</button>');
  expect(html).toContain(REENABLE_HELP);
  expect(html).not.toContain('>Acknowledge</button>');
  for (const status of ['expired', 'reenabled']) {
    api({ [`/v1/kill/${KILL}`]: { body: detailBody({ status, ack_at: later, ack_principal_id: ME, mttk_ms: 125000 }) } });
    html = await detail();
    expect(html, status).not.toContain('>Acknowledge</button>');
    expect(html, status).not.toContain('>Re-enable</button>');
  }
});

test('re-enable sends the displayed scope and scope_id with the optional evidence', async () => {
  let sent = browser([new Error('offline'), new Error('offline'), Response.json(killView({ status: 'reenabled' }))]);
  hooks.slots = [];
  recovery().onAsk('reenable');
  const dialog = render(<KillRecoveryView {...recovery()} />);
  expect(dialog).toContain('Re-enable this kill?');
  expect(dialog).toContain('Kill on <strong>Support Copilot</strong>');
  expect(dialog).toContain('Reason (optional)');
  expect(dialog).toContain('ag-button-danger');
  await recovery().onConfirm('root cause fixed');
  expect(recovery().state.notice).toEqual({ action: 'reenable', result: { kind: 'failed', outcome: { kind: 'retry' } } });
  expect(hooks.refresh).not.toHaveBeenCalled();
  recovery().onAsk('reenable');
  await recovery().onConfirm('root cause fixed');
  expect(sent).toHaveLength(3);
  expect(sent[0]).toMatchObject({ method: 'POST', path: `/v1/kill/${KILL}/reenable`, csrf: 'c1',
    body: { scope: 'agent', scope_id: AGENT, evidence: 'root cause fixed' } });
  expect(sent[0].key).toMatch(V4);
  expect(new Set(sent.map(write => write.key)).size, 'a retried re-enable replays its key').toBe(1);
  expect(render(<KillRecoveryView {...recovery()} />)).toContain(REENABLED_TEXT);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  const answeredKey = sent[0].key;
  sent = browser([Response.json(killView({ status: 'reenabled' }))]);
  recovery().onAsk('reenable');
  await recovery().onConfirm('root cause fixed');
  expect(sent[0].key, 'an answered write starts the next with a fresh key, even for the same evidence').not.toBe(answeredKey);
  sent = browser([Response.json(killView({ status: 'reenabled' }))]);
  recovery().onAsk('reenable');
  await recovery().onConfirm(undefined);
  expect(sent[0].body, 'no evidence sends none').toEqual({ scope: 'agent', scope_id: AGENT });
  sent = browser([Response.json(killView({ status: 'reenabled' }))]);
  recovery().onAsk('reenable');
  await recovery().onConfirm('restarted the worker\r\nconfirmed benign');
  expect(sent[0].body, 'a note on several lines is sent on one').toEqual({ scope: 'agent', scope_id: AGENT, evidence: 'restarted the worker confirmed benign' });
  sent = browser([Response.json(killView({ status: 'acknowledged' }))]);
  hooks.slots = [];
  const engaged = parseKill(killView())!;
  recovery(engaged).onAsk('acknowledge');
  const ask = render(<KillRecoveryView {...recovery(engaged)} />);
  expect(ask).toContain('Acknowledge this kill?');
  expect(ask).not.toContain('Reason');
  await recovery(engaged).onConfirm(undefined);
  expect(sent[0]).toMatchObject({ method: 'POST', path: `/v1/kill/${KILL}/ack`, body: {} });
  expect(render(<KillRecoveryView {...recovery(engaged)} />)).toContain(ACKNOWLEDGED_TEXT);
});

test('re-enable 409 says it changed and offers reload', async () => {
  const view = parseKill(killView({ status: 'acknowledged' }))!;
  for (const status of [409, 412, 400]) {
    browser([failure(status)]);
    expect(await reenableKill(view, undefined, 'k1'), String(status)).toEqual({ kind: 'changed' });
  }
  browser([failure(409)]);
  hooks.slots = [];
  recovery().onAsk('reenable');
  await recovery().onConfirm('root cause fixed');
  const html = render(<KillRecoveryView {...recovery()} />);
  expect(html).toContain(CHANGED_TEXT);
  expect(html).toContain('role="alert"');
  expect(html).toContain(`<a href="/operate/kills/${KILL}">Reload</a>`);
  expect(html).not.toContain('internal detail text');
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  browser([failure(403)]);
  recovery().onAsk('reenable');
  await recovery().onConfirm(undefined);
  expect(render(<KillRecoveryView {...recovery()} />)).toContain('<code class="ag-code">kill.manage</code>');
});

test('acknowledge 412 shows the expired state', async () => {
  browser([failure(412)]);
  expect(await acknowledgeKill(KILL, 'k1')).toEqual({ kind: 'expired' });
  browser([failure(412)]);
  hooks.slots = [];
  const engaged = parseKill(killView())!;
  recovery(engaged).onAsk('acknowledge');
  await recovery(engaged).onConfirm(undefined);
  const props = recovery(engaged);
  expect(props.state).toEqual({ asking: null, busy: false, notice: { action: 'acknowledge', result: { kind: 'expired' } } });
  const html = render(<KillRecoveryView {...props} />);
  expect(html).toContain(EXPIRED_TEXT);
  expect(html).toContain('role="status"');
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  const expired = afterRefresh(parseKill(detailBody({ status: 'expired', expires_at: at }))!);
  expect(expired, 'the notice outlives the refresh').toContain(EXPIRED_TEXT);
  expect(expired).toContain('Expired');
  expect(expired).not.toContain('>Acknowledge</button>');
});

test('the detail stops polling once re-enabled', async () => {
  api();
  hooks.slots = [];
  const initial = parseKill(detailBody({ status: 'acknowledged', ack_at: later, ack_principal_id: ME, mttk_ms: 125000 }))!;
  const live = () => { hooks.index = 0; hooks.polls = []; return render(KillLive({ initial, capabilities: OPERATOR, context: CONTEXT })); };
  let html = live();
  expect(hooks.polls).toHaveLength(1);
  expect(hooks.polls[0].opts).toEqual({ intervalMs: 10_000 });
  expect(html).toContain('>Re-enable</button>');
  let reads = api({ [`/v1/kill/${KILL}`]: { status: 503, body: { request_id: requestId } } });
  expect(await hooks.polls[0].fn(), 'a failed read backs off').toBe(false);
  expect(reads).toEqual([{ path: `/v1/kill/${KILL}`, passive: true }]);
  expect(live()).toContain('>Re-enable</button>');
  reads = api({ [`/v1/kill/${KILL}`]: { body: detailBody({ status: 'reenabled', ack_at: later, ack_principal_id: ME, mttk_ms: 125000,
    reenabled_at: later, reenable_principal_id: OTHER }) } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(reads).toEqual([{ path: `/v1/kill/${KILL}`, passive: true }]);
  live();
  html = live();
  expect(html).toContain('Re-enabled');
  expect(html).toContain(`<code class="ag-code">${OTHER}</code>`);
  expect(html).not.toContain('>Re-enable</button>');
  reads = api();
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(reads, 'a re-enabled kill is not polled').toEqual([]);
  hooks.slots = [];
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { assign, pathname: `/operate/kills/${KILL}`, search: '' } });
  live();
  api({ [`/v1/kill/${KILL}`]: { status: 401, body: {} } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(assign).toHaveBeenCalledWith(`/auth/login?return=%2Foperate%2Fkills%2F${KILL}`);
});

test('a malformed cursor or unknown status renders the bad-address state', async () => {
  const queries: Record<string, string | string[]>[] = [{ status: 'held' }, { status: ['engaged', 'expired'] }, { cursor: 'a b' }, { cursor: 'abc.def' },
    { cursor: 'c'.repeat(161) }, { cursor: ['abc', 'def'] }];
  for (const query of queries) {
    const reads = api();
    const html = await list(query);
    expect(html, JSON.stringify(query)).toContain('This list address is not valid');
    expect(paths(reads), JSON.stringify(query)).toEqual(SESSION_READS);
    expect(hooks.polls, 'a bad address has nothing to poll').toEqual([]);
  }
  const reads = api({ '/v1/kill?status=engaged&limit=50&cursor=c_-9': { body: { items: [], next_cursor: null } } });
  expect(await list({ status: 'engaged', cursor: 'c_-9' })).toContain('No kills');
  expect(paths(reads)).toContain('/v1/kill?status=engaged&limit=50&cursor=c_-9');
  expect(hooks.polls).toHaveLength(1);
});

test("an auditor's deep link renders PermissionDenied naming kill.manage and makes no kill read", async () => {
  for (const capabilities of [AUDITOR, OWNER]) {
    for (const page of [() => list(), () => detail(), () => engagePage({ scope: 'tenant' })]) {
      const reads = api({}, capabilities);
      const html = await page();
      expect(html).toContain('You do not have permission');
      expect(html).toContain('<code class="ag-code">kill.manage</code>');
      expect(paths(reads), 'no API read beyond the session and packs').toEqual(SESSION_READS);
    }
  }
  api({ [`/v1/kill/${KILL}`]: { status: 403, body: { message: 'internal detail text', details: [] } } });
  const html = await detail();
  expect(html).toContain('<code class="ag-code">kill.manage</code>');
  expect(html).not.toContain('internal detail text');
  const reads = api();
  expect(await detail('not-a-kill')).toContain('Not found');
  expect(paths(reads), 'a malformed id is not read').toEqual(SESSION_READS);
});

test('the kill list shows who engaged each kill, its target and when it expires', async () => {
  const items = [
    killView({ reason: '<b>loop</b>' }),
    killView({ id: uuid(12), scope: 'agent_version', scope_id: VERSION, agent_id: AGENT, actor_principal_id: ME, expires_at: later, status: 'acknowledged' }),
    killView({ id: uuid(13), scope: 'tool', scope_id: 'tickets.read', status: 'expired' }),
    killView({ id: uuid(14), scope: 'tenant', scope_id: TENANT, status: 'reenabled' }),
    killView({ id: uuid(15), scope: 'agent', scope_id: SHADOW }),
  ];
  let reads = api({ '/v1/kill': { body: { items, next_cursor: 'next_page-1' } } });
  let html = await list();
  expect(paths(reads)).toEqual([...SESSION_READS, '/v1/kill?limit=50', '/v1/agents']);
  expect(html).toContain('<h1>Kill switch</h1>');
  expect(html).toContain('href="/operate/kills/new">Engage a kill</a>');
  expect(html).toContain('&lt;b&gt;loop&lt;/b&gt;');
  expect(html).not.toContain('<b>loop</b>');
  expect(html).toContain('>Support Copilot</td>');
  expect(html).toContain(`A version of Support Copilot <span class="ag-copyable"><code class="ag-code">${VERSION}</code>`);
  expect(html).toContain('>tickets.read</td>');
  expect(html).toContain('>Acme Labs</td>');
  expect(html).toContain('>Shadow Bot</td>');
  expect(html).toContain('>You</td>');
  expect(html).toContain(`<code class="ag-code">${OTHER}</code>`);
  expect(html).toContain('>Never</td>');
  for (const label of ['Engaged', 'Acknowledged', 'Expired', 'Re-enabled']) expect(html).toContain(label);
  expect(html).toContain(`href="/operate/kills/${KILL}"`);
  expect(html).toContain('href="/operate/kills?cursor=next_page-1"');
  reads = api({ '/v1/kill': { body: { items, next_cursor: null } } }, OPERATOR, []);
  html = await list({ status: 'engaged' });
  expect(paths(reads), 'without the Agents gate no agent is read').toEqual([...SESSION_READS, '/v1/kill?status=engaged&limit=50']);
  expect(html).toContain(`<code class="ag-code">${AGENT}</code>`);
  expect(html).not.toContain('Support Copilot');
  expect(html).toContain('<option value="engaged" selected="">Engaged</option>');
  api({ '/v1/kill': { body: { items: [killView({ status: 'paused' })], next_cursor: null } } });
  expect(await list()).toContain('Something went wrong');
});

test('the kill list polls passively and keeps its status and page', async () => {
  api();
  hooks.slots = [];
  const initial = { rows: [parseKill(killView())!], nextCursor: null };
  const page = { filters: { status: 'engaged' }, cursor: 'c_-9', invalid: false };
  const live = () => { hooks.index = 0; hooks.polls = []; return render(KillsLive({ initial, query: 'status=engaged&cursor=c_-9', page, context: CONTEXT })); };
  let html = live();
  expect(hooks.polls).toHaveLength(1);
  expect(hooks.polls[0].opts).toEqual({ intervalMs: 10_000 });
  expect(html).toContain('runaway tool loop');
  let reads = api({ '/v1/kill': { body: { items: [killView({ id: uuid(12), reason: 'new incident' })], next_cursor: null } } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(reads).toEqual([{ path: '/v1/kill?status=engaged&limit=50&cursor=c_-9', passive: true }]);
  html = live();
  expect(html).toContain('new incident');
  reads = api({ '/v1/kill': { status: 503, body: { request_id: requestId } } });
  expect(await hooks.polls[0].fn(), 'a failed read backs off').toBe(false);
  expect(live(), 'and keeps what it showed').toContain('new incident');
  reads = api();
  expect(await refreshKills('status=held'), 'the poll checks its query again').toEqual({ kind: 'failed' });
  expect(reads).toEqual([]);
  hooks.slots = [];
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { assign, pathname: '/operate/kills', search: '?status=engaged' } });
  live();
  api({ '/v1/kill': { status: 401, body: {} } });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(assign).toHaveBeenCalledWith('/auth/login?return=%2Foperate%2Fkills%3Fstatus%3Dengaged');
});

test('the detail shows who acknowledged and re-enabled it, its time to acknowledge and its enforcement', async () => {
  const reads = api({ [`/v1/kill/${KILL}`]: { body: detailBody({ scope: 'agent_version', scope_id: VERSION, agent_id: AGENT, status: 'reenabled',
    expires_at: later, ack_at: later, ack_principal_id: ME, mttk_ms: 125000, reenabled_at: later, reenable_principal_id: EXECUTOR }) } });
  const html = await detail();
  expect(paths(reads)).toEqual([...SESSION_READS, `/v1/kill/${KILL}`, '/v1/agents']);
  expect(html).toContain('<h1>Kill</h1>');
  expect(html).toContain('Agent version kill');
  expect(html).toContain(`<code class="ag-code">${KILL}</code>`);
  expect(html).toContain('<dt>Target</dt><dd>A version of Support Copilot');
  expect(html).toContain('<dt>Reason</dt><dd>runaway tool loop</dd>');
  expect(html).toContain(`<dt>Engaged by</dt><dd><span class="ag-copyable"><code class="ag-code">${OTHER}</code>`);
  expect(html).toContain('<dt>Acknowledged by</dt><dd>You</dd>');
  expect(html).toContain('<dt>Time to acknowledge</dt><dd>2 min 5 s</dd>');
  expect(html).toContain('<dt>Re-enabled by</dt><dd>An approved change request</dd>');
  expect(html).toContain('>Tool gateway</td>');
  expect(html).toContain('>Agent-to-agent calls</td>');
  expect(html).toContain('>No</td>');
  expect(html).toContain('Stale');
  expect(html).toContain('Never reported');
  api({ [`/v1/kill/${KILL}`]: { body: detailBody({ mttk_ms: 12_400 }) } });
  const engaged = await detail();
  expect(engaged).toContain('<dt>Time to acknowledge</dt><dd>12 s</dd>');
  expect(engaged).toContain('<dt>Acknowledged by</dt><dd>Nobody yet</dd>');
  expect(engaged).toContain('<dt>Target</dt><dd>Support Copilot</dd>');
  api({ [`/v1/kill/${KILL}`]: { body: { ...detailBody(), enforced_at: [{ point: 'toolgw', applies: 'yes', status: 'current', last_poll_at: null }] } } });
  expect(await detail(), 'a malformed coverage entry is retry').toContain('Something went wrong');
});

test('the engage page walks scope, agent and version in the address', async () => {
  let reads = api();
  let html = await engagePage();
  expect(html).toContain('<h1>Engage a kill</h1>');
  expect(html).toContain('name="scope"');
  for (const label of ['Agent version', 'Agent', 'Tool', 'Purpose', 'Whole organisation']) expect(html).toContain(`>${label}</option>`);
  expect(paths(reads)).toEqual(SESSION_READS);
  reads = api();
  html = await engagePage({ scope: 'agent_version' });
  expect(html).toContain('<input type="hidden" name="scope" value="agent_version"/>');
  expect(html).toContain(`<select class="ag-input" id="field-agent" name="agent"><option value="${AGENT}">Support Copilot</option></select>`);
  expect(html, 'a discovered agent cannot be killed').not.toContain('Shadow Bot');
  expect(paths(reads)).toEqual([...SESSION_READS, '/v1/agents']);
  reads = api();
  html = await engagePage({ scope: 'agent_version', agent: AGENT });
  expect(html).toContain(`<input type="hidden" name="agent" value="${AGENT}"/>`);
  expect(html).toContain(`<option value="${VERSION}">Version 2</option><option value="${uuid(4)}">Version 1</option>`);
  expect(paths(reads)).toEqual([...SESSION_READS, '/v1/agents', `/v1/agents/${AGENT}/versions`]);
  // An agent the address names is used only when a kill can stop it: a discovered or unknown agent, or a version that
  // is not the agent's, is a bad address, and no versions are read for it.
  const refused: Record<string, string>[] = [{ scope: 'agent_version', agent: SHADOW }, { scope: 'agent_version', agent: OTHER }, { scope: 'agent', scope_id: SHADOW },
    { scope: 'agent', scope_id: OTHER }, { scope: 'agent_version', agent: SHADOW, scope_id: VERSION }];
  for (const query of refused) {
    reads = api();
    html = await engagePage(query);
    expect(html, JSON.stringify(query)).toContain('This list address is not valid');
    expect(html, JSON.stringify(query)).not.toContain('Engage kill');
    expect(paths(reads), JSON.stringify(query)).toEqual([...SESSION_READS, '/v1/agents']);
  }
  reads = api();
  html = await engagePage({ scope: 'agent_version', agent: AGENT, scope_id: uuid(4) });
  expect(html).toContain('<dt>Target</dt><dd>A version of Support Copilot</dd>');
  reads = api();
  html = await engagePage({ scope: 'agent_version', agent: AGENT, scope_id: OTHER });
  expect(html, 'a version that is not the agent\'s').toContain('This list address is not valid');
  expect(paths(reads)).toEqual([...SESSION_READS, '/v1/agents', `/v1/agents/${AGENT}/versions`]);
  // With the Agents gate shut no agent can be checked, so the agent steps stop with the note and read nothing.
  const shut: Record<string, string>[] = [{ scope: 'agent_version', agent: AGENT }, { scope: 'agent', scope_id: AGENT },
    { scope: 'agent_version', agent: AGENT, scope_id: VERSION }];
  for (const query of shut) {
    reads = api({}, OPERATOR, []);
    html = await engagePage(query);
    expect(html, JSON.stringify(query)).toContain('No agents can be listed here');
    expect(html, JSON.stringify(query)).not.toContain('Engage kill');
    expect(paths(reads), JSON.stringify(query)).toEqual(SESSION_READS);
  }
  api();
  html = await engagePage({ scope: 'agent_version', agent: AGENT, scope_id: VERSION });
  expect(html).toContain('<dt>Target</dt><dd>A version of Support Copilot</dd>');
  expect(html).toContain('>Engage kill</button>');
  api();
  html = await engagePage({ scope: 'agent', scope_id: AGENT });
  expect(html, 'the agent page links here with the target').toContain('<dt>Target</dt><dd>Support Copilot</dd>');
  // The kill API needs no agent list, so a failed agents read still lets the agent page's link engage, naming the
  // agent by its ID; the steps that choose from the list, and a version chosen through its agent, still stop.
  const down = { '/v1/agents': { status: 503, body: { code: 'X', message: 'internal detail text', request_id: requestId } } };
  reads = api(down);
  html = await engagePage({ scope: 'agent', scope_id: AGENT });
  expect(html, 'a failed agents read names the agent by its ID').toContain(`<dt>Target</dt><dd>${AGENT}</dd>`);
  expect(html).toContain('>Engage kill</button>');
  expect(paths(reads)).toEqual([...SESSION_READS, '/v1/agents']);
  const listed: Record<string, string>[] = [{ scope: 'agent' }, { scope: 'agent_version', agent: AGENT }, { scope: 'agent_version', agent: AGENT, scope_id: VERSION }];
  for (const query of listed) {
    api(down);
    html = await engagePage(query);
    expect(html, JSON.stringify(query)).not.toContain('Engage kill');
    expect(html, JSON.stringify(query)).not.toContain('internal detail text');
  }
  api();
  html = await engagePage({ scope: 'agent' });
  expect(html).toContain('id="field-scope_id" name="scope_id"');
  api();
  html = await engagePage({ scope: 'tool' });
  expect(html).toContain('id="field-scope_id" name="scope_id"');
  expect(html).toContain('lower-case words joined by dots');
  api();
  html = await engagePage({ scope: 'purpose', scope_id: 'support.triage' });
  expect(html).toContain('<dt>Target</dt><dd>support.triage</dd>');
  reads = api({}, OPERATOR, []);
  html = await engagePage({ scope: 'agent' });
  expect(html).toContain('No agents can be listed here');
  expect(paths(reads)).toEqual(SESSION_READS);
});

test('every step of the engage page sends its answer in the address', async () => {
  const steps: [Record<string, string>, string][] = [[{}, 'Choose what to kill'], [{ scope: 'tool' }, 'Name the target'],
    [{ scope: 'agent' }, 'Choose the agent'], [{ scope: 'agent_version', agent: AGENT }, 'Choose the version']];
  for (const [query, label] of steps) {
    api();
    expect(await engagePage(query)).toMatch(new RegExp(`<form [^>]*aria-label="${label}"[^>]* method="get"`));
  }
});

test('parseKill keeps only the fields the console shows and refuses a malformed kill', () => {
  const view = parseKill({ ...detailBody({ agent_id: AGENT }), tenant_id: TENANT, idempotency_key: 'k' })!;
  expect(Object.keys(view).sort()).toEqual(['ack_at', 'ack_principal_id', 'actor_principal_id', 'agent_id', 'created_at', 'enforced_at', 'expires_at',
    'id', 'mttk_ms', 'reason', 'scope', 'scope_id', 'status'].sort());
  expect(parseKill(killView())).not.toHaveProperty('enforced_at');
  for (const bad of [{ scope: 'galaxy' }, { status: 'paused' }, { created_at: 'yesterday' }, { mttk_ms: -1 }, { mttk_ms: 1.5 },
    { ack_principal_id: 7 }, { actor_principal_id: '' }, { expires_at: 'soon' }, { reenabled_at: null }, { agent_id: 3 }, { scope_id: '' },
    { enforced_at: 'all' }]) {
    expect(parseKill(killView(bad)), JSON.stringify(bad)).toBeNull();
  }
  expect(parseKill(null)).toBeNull();
});

// Follows every value import (static, side-effect, re-export and dynamic, single or double quoted) from the kill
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

test('the kill controls import nothing server only', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const entries = ['areas/operate/KillsLive.tsx', 'areas/operate/KillRecovery.tsx', 'areas/operate/EngageKill.tsx', 'areas/govern/ProposeKillRecovery.tsx']
    .map(file => path.join(root, file));
  for (const entry of entries) expect(readFileSync(entry, 'utf8').startsWith("'use client';\n"), entry).toBe(true);
  const actionSource = readFileSync(path.join(root, 'areas/operate/actions-kills.ts'), 'utf8');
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
  expect([...boundaries], 'the only server action is the kill poll').toEqual(['areas/operate/actions-kills.ts']);
  const files = [...seen].map(relative);
  for (const reached of ['areas/operate/kills.ts', 'lib/api/mutate.ts', 'lib/session/live.ts', 'lib/session/poll.ts']) {
    expect(files, `the walk follows imports to ${reached}`).toContain(reached);
  }
  for (const server of ['lib/api/request.ts', 'lib/session/session.ts', 'lib/shell/reads.ts', 'lib/nav.ts', 'areas/operate/kill-reads.ts', 'areas/operate/agents.ts',
    'areas/govern/change-requests.ts']) {
    expect(files, `the controls reach ${server}`).not.toContain(server);
  }
  for (const forbidden of ['next/headers', 'server-only']) expect([...bare]).not.toContain(forbidden);
});

test('propose re-enable shows only to kill.recover.make on an acknowledged kill', async () => {
  const acknowledged = { [`/v1/kill/${KILL}`]: { body: detailBody({ status: 'acknowledged', ack_at: later, ack_principal_id: ME, mttk_ms: 125000 }) } };
  api(acknowledged, MAKER, CHANGE_PACKS);
  const html = await detail();
  expect(html).toContain(`>${PROPOSE_LABEL}</button>`);
  expect(html).toContain(PROPOSE_HELP);
  expect(html, 'the one-person re-enable stays').toContain('>Re-enable</button>');
  for (const [capabilities, packs] of [[OPERATOR, CHANGE_PACKS], [MAKER, ['agp.core', 'agp.identity']], [MAKER, ['agp.core', 'exec.temporal']]]) {
    api(acknowledged, capabilities, packs);
    expect(await detail(), `${capabilities.join(' ')} with ${packs.join(' ')}`).not.toContain(PROPOSE_LABEL);
  }
  for (const status of ['engaged', 'reenabled', 'expired']) {
    api({ [`/v1/kill/${KILL}`]: { body: detailBody({ status, ack_at: later, ack_principal_id: ME, mttk_ms: 125000 }) } }, MAKER, CHANGE_PACKS);
    expect(await detail(), status).not.toContain(PROPOSE_LABEL);
  }
});

test('propose re-enable sends the kill scope and scope id and links to the request', async () => {
  const view = parseKill(killView({ scope: 'tool', scope_id: 'crm.update', status: 'acknowledged', ack_at: at, ack_principal_id: ME }))!;
  const sent = browser([new Error('offline'), Response.json({ id: CHANGE, state: 'pending' }, { status: 201 })]);
  hooks.slots = [];
  propose(view).onAsk();
  const ask = render(<ProposeKillRecoveryView {...propose(view)} />);
  expect(ask).toContain('Propose re-enabling this kill?');
  expect(ask).toContain('Kill on <strong>crm.update</strong>');
  await propose(view).onConfirm();
  expect(sent, 'a proposal is never retried').toHaveLength(1);
  expect(propose(view).state.result).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  propose(view).onAsk();
  await propose(view).onConfirm();
  expect(sent).toHaveLength(2);
  expect(sent[0]).toMatchObject({ method: 'POST', path: '/v1/change-requests', csrf: 'c1',
    body: { kind: 'kill_recovery', payload: { kill_id: KILL, scope: 'tool', scope_id: 'crm.update' } } });
  expect(sent[0].key).toMatch(V4);
  expect(sent[1].key, 'the second click replays the key').toBe(sent[0].key);
  const done = render(<ProposeKillRecoveryView {...propose(view)} />);
  expect(done).toContain(PROPOSED_TEXT);
  expect(done).toContain(`<a href="/govern/change-requests/${CHANGE}">View the change request</a>`);
  expect(done, 'no second proposal from the same page').not.toContain(`>${PROPOSE_LABEL}</button>`);
  browser([failure(403, ['conflicting_roles'])]);
  hooks.slots = [];
  propose(view).onAsk();
  await propose(view).onConfirm();
  let html = render(<ProposeKillRecoveryView {...propose(view)} />);
  expect(html).toContain(MAKER_REFUSED_TEXT);
  expect(html).not.toContain('internal detail text');
  browser([failure(403)]);
  propose(view).onAsk();
  await propose(view).onConfirm();
  html = render(<ProposeKillRecoveryView {...propose(view)} />);
  expect(html).toContain('<code class="ag-code">kill.recover.make</code>');
});

const REQUEST_LIST = '/v1/change-requests';
function recoveryRequest(overrides: Record<string, unknown> = {}) {
  return { id: CHANGE, kind: 'kill_recovery', state: 'pending', subject: `kill:${KILL}`, payload: { kill_id: KILL, scope: 'agent', scope_id: AGENT },
    maker_principal_id: OTHER, created_at: at, expires_at: '2999-01-01T00:00:00Z', approver_principal_ids: [], approvals_required: 1, ...overrides };
}
const ACKNOWLEDGED = { [`/v1/kill/${KILL}`]: { body: detailBody({ status: 'acknowledged', ack_at: later, ack_principal_id: ME, mttk_ms: 125000 }) } };

test('a waiting re-enable request shows in place of Propose', async () => {
  const filed = { ...ACKNOWLEDGED, [REQUEST_LIST]: { body: { items: [recoveryRequest()], names: {} } } };
  for (const capabilities of [MAKER, [...OPERATOR, 'change_request.decide']]) {
    const reads = api(filed, capabilities, CHANGE_PACKS);
    const html = await detail();
    expect(paths(reads)).toContain(`${REQUEST_LIST}?state=pending&kind=kill_recovery`);
    expect(html).toContain('Re-enable is waiting for approval.');
    expect(html).toContain(`<a href="/govern/change-requests/${CHANGE}">View the change request</a>`);
    expect(html).not.toContain(`>${PROPOSE_LABEL}</button>`);
  }
  for (const items of [[], [recoveryRequest({ payload: { kill_id: uuid(77), scope: 'agent', scope_id: AGENT } })], [recoveryRequest({ expires_at: '2020-01-01T00:00:00Z' })]]) {
    api({ ...ACKNOWLEDGED, [REQUEST_LIST]: { body: { items, names: {} } } }, MAKER, CHANGE_PACKS);
    const html = await detail();
    expect(html).toContain(`>${PROPOSE_LABEL}</button>`);
    expect(html).not.toContain('waiting for approval');
  }
  const over = api({ [`/v1/kill/${KILL}`]: { body: detailBody({ status: 'reenabled', ack_at: later, ack_principal_id: ME, mttk_ms: 125000 }) } }, MAKER, CHANGE_PACKS);
  await detail();
  expect(paths(over), 'a kill that is over is not looked up').not.toContain(`${REQUEST_LIST}?state=pending&kind=kill_recovery`);
});

test('a request list that failed or is full says the check could not be made', async () => {
  const others = Array.from({ length: 200 }, (_, n) => recoveryRequest({ id: uuid(1000 + n), payload: { kill_id: uuid(5000 + n), scope: 'agent', scope_id: AGENT } }));
  for (const answer of [{ status: 503, body: {} }, { body: { items: [{ id: 'broken' }] } }, { body: { items: others } }]) {
    api({ ...ACKNOWLEDGED, [REQUEST_LIST]: answer }, MAKER, CHANGE_PACKS);
    const html = await detail();
    expect(html).toContain('Whether a re-enable is already waiting for approval could not be checked. Look in Change requests before you propose one.');
    expect(html, 'Propose stays').toContain(`>${PROPOSE_LABEL}</button>`);
  }
  api({ ...ACKNOWLEDGED, [REQUEST_LIST]: { body: { items: others.slice(1) } } }, MAKER, CHANGE_PACKS);
  expect(await detail(), '199 requests are all of them').not.toContain('could not be checked');
});

test('a proposal keeps its notice when the refresh finds the request and a failed one gives way to it', async () => {
  const view = parseKill(killView({ scope: 'tool', scope_id: 'crm.update', status: 'acknowledged', ack_at: at, ack_principal_id: ME }))!;
  const waiting = { kind: 'waiting' as const, id: CHANGE };
  browser([Response.json({ id: CHANGE, state: 'pending' }, { status: 201 })]);
  hooks.slots = [];
  propose(view).onAsk();
  await propose(view).onConfirm();
  const done = render(<ProposeKillRecoveryView {...propose(view)} request={waiting} />);
  expect(done).toContain(PROPOSED_TEXT);
  expect(done.split('View the change request'), 'one link to it').toHaveLength(2);
  browser([new Error('offline')]);
  hooks.slots = [];
  propose(view).onAsk();
  await propose(view).onConfirm();
  expect(render(<ProposeKillRecoveryView {...propose(view)} />)).toContain('role="alert"');
  const landed = render(<ProposeKillRecoveryView {...propose(view)} request={waiting} />);
  expect(landed).toContain('Re-enable is waiting for approval.');
  expect(landed).not.toContain('role="alert"');
  propose(view).onAsk();
  expect(render(<ProposeKillRecoveryView {...propose(view)} request={waiting} />), 'an open dialog closes').not.toContain('role="dialog"');
});

test('the waiting line goes once the kill is over', () => {
  const request = { kind: 'waiting' as const, id: CHANGE };
  const shown = (status: string, canPropose: boolean) => render(<KillDetailView capabilities={MAKER} context={CONTEXT} canPropose={canPropose} request={request}
    view={parseKill(detailBody({ status, ack_at: later, ack_principal_id: ME, mttk_ms: 125000 }))!} />);
  for (const canPropose of [true, false]) {
    expect(shown('acknowledged', canPropose)).toContain('Re-enable is waiting for approval.');
    for (const over of ['reenabled', 'expired']) expect(shown(over, canPropose), `${over} ${canPropose}`).not.toContain('waiting for approval');
  }
});

test('the kill page refreshes when the window comes back', async () => {
  api(ACKNOWLEDGED);
  expect(await detail()).toContain('<button type="button" class="ag-button">Refresh</button>');
});
