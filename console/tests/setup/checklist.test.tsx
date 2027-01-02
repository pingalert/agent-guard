import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import SetupChecklistPage from '../../app/(console)/setup/checklist/page';
import {
  ALREADY_FINISHED, BOOTSTRAP_WRITES, FINISH_FAILED, FINISHED, NO_COUNT_TEXT, NO_GROUPS, NO_OPTIONAL_TEXT, NO_SETUP_PERMISSION, NOBODY_WRITES, STEP_FAILED,
  STEP_NOT_READY, STEP_ORDER, type SetupView, canWrite, checklistStamp, finishMessage, finishSetup, markStep, nextStep, parseSetup, stepMessage,
} from '../../areas/setup/checklist';
import {
  FINISH_TITLE, FinishSetup, FinishSetupView, INITIAL_FINISH, SCIM_POLL_MS, ScimCounts, ScimCountsView, StepActions,
  StepActionsView, shownFinish,
} from '../../areas/setup/ChecklistControls';
import { MappingEditor } from '../../areas/setup/MappingEditor';
import { SHOWN_ONCE, ScimTokens } from '../../areas/setup/ScimTokens';
import type { ConsoleSession } from '../../lib/session/session';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
// With `slots` set, useState keeps its values here in call order, so a test can call a control as a function and
// drive its handlers; `index` restarts at every call (one call is one render). usePoll records each call.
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
const at = '2026-12-01T10:00:00Z';
const requestId = '01890000-0000-7000-8000-000000000001';
const SIGN_IN = '/auth/login?return=%2Fsetup%2Fchecklist';
const step = (status: string, when: string | null = null, by: string | null = null) => ({ status, at: when, by });
const SETUP = {
  open: true, bootstrap_group_configured: true, scim_enabled: true,
  steps: { identity: step('pending'), scim: step('pending'), role_mapping: step('pending'), licence: step('pending'), optional: step('pending') },
  finished_at: null, finished_by: null,
};
const SESSION = {
  principal_id: uuid(7), tenant_id: uuid(8), tenant_name: 'North', display_name: 'Avery Stone', user_name: 'avery@example.org',
  groups: ['admin', 'sre'], role: 'admin', capabilities: ['directory.read', 'entitlement.manage'], bootstrap_admin: true,
  idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z',
};
const OSS = { edition: 'oss', status: 'oss', features: [{ id: 'siem.sinks', enabled: false }] };
const USERS = '/v1/principals?kind=user&limit=200';
const GROUPS = '/v1/principals?kind=group&limit=200';

type Read = { path: string; passive: boolean };
type Answer = { status?: number; body: unknown };

/** The control API as the page reads it: answers by path (with its query), and records each read. */
function api(overrides: Record<string, Answer> = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const answers: Record<string, Answer> = {
    '/auth/session': { body: SESSION },
    '/v1/setup': { body: SETUP },
    '/v1/identity/scim-tokens': { body: { items: [{ id: uuid(1), label: 'Okta', created_at: at, last_used_at: null, revoked_at: null }] } },
    [USERS]: { body: { items: [{ principal_id: uuid(20), display_name: 'Priya Nair' }], next_cursor: null } },
    [GROUPS]: { body: { items: Array.from({ length: 200 }, (_, n) => ({ principal_id: uuid(100 + n), display_name: `team-${n}` })), next_cursor: uuid(299) } },
    '/v1/identity/role-mapping': { body: { revision: 0, document: null, source: null, change_id: null, created_by: null, created_at: null, bootstrap_admin_group: 'admin' } },
    '/v1/edition': { body: OSS },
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

async function page() {
  return render(await SetupChecklistPage());
}

const failure = (status: number, details: string[] = []) =>
  Response.json({ code: 'X', message: 'internal detail text', request_id: requestId, details }, { status });

/** The browser for the client writes: relative fetches, the CSRF cookie and window.location. */
function browser(responses: (Response | Error | null)[]) {
  vi.stubGlobal('window', { location: { assign: vi.fn(), pathname: '/setup/checklist', search: '' } });
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  // A fetch the test did not plan for never answers, so it cannot settle a write by accident.
  const fetch = vi.fn<typeof globalThis.fetch>(() => new Promise<Response>(() => undefined));
  for (const response of responses) {
    if (response instanceof Error) fetch.mockRejectedValueOnce(response);
    else if (response === null) fetch.mockReturnValueOnce(new Promise<Response>(() => undefined));
    else fetch.mockResolvedValueOnce(response);
  }
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

function session(overrides: Partial<ConsoleSession> = {}): ConsoleSession {
  return { principalId: uuid(7), tenantId: uuid(8), displayName: 'Avery Stone', role: 'admin', capabilities: ['entitlement.manage'],
    bootstrapAdmin: true, groups: ['admin'], idleExpiresAt: at, absoluteExpiresAt: at, ...overrides };
}

function view(overrides: Partial<SetupView> = {}, steps: Partial<Record<string, string>> = {}): SetupView {
  const parsed = parseSetup({ ...SETUP, steps: { ...SETUP.steps, ...Object.fromEntries(Object.entries(steps).map(([k, v]) => [k, step(v!)])) } });
  return { ...parsed!, ...overrides };
}

type FinishProps = Parameters<typeof FinishSetupView>[0];
type StepProps = Parameters<typeof StepActionsView>[0];

function finishControl(stamp = 'A') {
  hooks.slots ??= [];
  hooks.index = 0;
  return FinishSetup({ organisation: { id: uuid(8), name: 'North' }, stamp }).props as FinishProps;
}

function stepControl(name: 'scim' | 'licence' | 'optional' = 'scim') {
  hooks.slots ??= [];
  hooks.index = 0;
  return StepActions({ step: name, actions: [{ status: 'done', label: 'Mark done' }] }).props as StepProps;
}

const settle = () => new Promise(resolve => setTimeout(resolve, 0));

test('nextStep walks STEP_ORDER and returns finish', () => {
  expect(STEP_ORDER).toEqual(['identity', 'scim', 'role_mapping', 'licence', 'optional']);
  expect(nextStep(view())).toBe('identity');
  expect(nextStep(view({}, { identity: 'done' }))).toBe('scim');
  expect(nextStep(view({}, { identity: 'done', scim: 'skipped' }))).toBe('role_mapping');
  expect(nextStep(view({}, { identity: 'done', scim: 'done', role_mapping: 'done' }))).toBe('licence');
  expect(nextStep(view({}, { identity: 'done', scim: 'done', role_mapping: 'done', licence: 'skipped' }))).toBe('optional');
  expect(nextStep(view({}, { identity: 'done', scim: 'done', role_mapping: 'done', licence: 'skipped', optional: 'done' }))).toBe('finish');
  expect(nextStep(view({}, { scim: 'done', role_mapping: 'done', licence: 'done', optional: 'done' }))).toBe('identity');
  expect(nextStep(view({ open: false }, { identity: 'done', scim: 'done', role_mapping: 'done', licence: 'done', optional: 'done' }))).toBeNull();
  expect(nextStep(view({ open: false }))).toBeNull();
});

test('canWrite is false for a non-bootstrap admin, after finish, or with no bootstrap group', () => {
  expect(canWrite(session(), view())).toBe(true);
  expect(canWrite(session({ bootstrapAdmin: false }), view())).toBe(false);
  expect(canWrite(session(), view({ open: false }))).toBe(false);
  expect(canWrite(session(), view({ bootstrap_group_configured: false }))).toBe(false);
  // Groups never grant writing, whatever they hold.
  expect(canWrite(session({ bootstrapAdmin: false, groups: ['admin', '__proto__', 'bootstrap'] }), view())).toBe(false);
  expect(canWrite(session({ bootstrapAdmin: 'true' as unknown as boolean }), view())).toBe(false);
  expect(canWrite(session(), { ...view(), open: 'true' as unknown as boolean })).toBe(false);
});

test('the checklist stamp changes when only a step time changes', () => {
  const first = { ...SETUP, steps: { ...SETUP.steps, scim: step('done', '2026-12-01T10:00:00Z', uuid(7)) } };
  const later = { ...SETUP, steps: { ...SETUP.steps, scim: step('done', '2026-12-01T11:00:00Z', uuid(7)) } };
  const stamp = checklistStamp(parseSetup(first)!);
  expect(checklistStamp(parseSetup(first)!)).toBe(stamp);
  expect(checklistStamp(parseSetup(later)!)).not.toBe(stamp);
});

test('a fresh finish refusal after a change still shows', async () => {
  browser([failure(412, ['setup_incomplete', 'step:scim']), failure(412, ['setup_incomplete', 'step:role_mapping'])]);
  finishControl('A').onAsk();
  finishControl('A').onConfirm();
  await vi.waitFor(() => expect(render(<FinishSetupView {...finishControl('A')} />)).toContain('Not done: Connect SCIM.'));
  finishControl('B').onAsk();
  finishControl('B').onConfirm();
  await vi.waitFor(() => expect(render(<FinishSetupView {...finishControl('B')} />)).toContain('Not done: Map groups to roles.'));
});

test('a finish message clears when the checklist changes', async () => {
  const stamp = checklistStamp(view());
  expect(checklistStamp(view())).toBe(stamp);
  expect(checklistStamp(view({}, { identity: 'done' }))).not.toBe(stamp);
  expect(checklistStamp(view({}, { optional: 'skipped' }))).not.toBe(stamp);
  browser([failure(412, ['setup_incomplete', 'step:scim'])]);
  finishControl('A').onAsk();
  finishControl('A').onConfirm();
  await vi.waitFor(() => expect(render(<FinishSetupView {...finishControl('A')} />)).toContain('Not done: Connect SCIM.'));
  const changed = render(<FinishSetupView {...finishControl('B')} />);
  expect(changed).not.toContain('Setup cannot be finished yet');
  expect(changed).toContain('>Finish setup</button>');
  expect(shownFinish({ ...INITIAL_FINISH, result: { kind: 'missing', steps: ['scim'] } }, 'A', 'B').result).toBeNull();

  const body = { ...SETUP, steps: { ...SETUP.steps, scim: step('done', at) } };
  api({ '/v1/setup': { body } });
  expect(propsOf(await SetupChecklistPage(), FinishSetup)[0].stamp).toBe(checklistStamp(parseSetup(body)!));
});

test('finish 412 lists missing steps in checklist order', async () => {
  const fetch = browser([failure(412, ['setup_incomplete', 'step:optional', 'step:identity', 'step:__proto__', 'step:constructor', 'step:licence'])]);
  const result = await finishSetup();
  expect(result).toEqual({ kind: 'missing', steps: ['identity', 'licence', 'optional'] });
  expect(fetch.mock.calls[0]![0]).toBe('/v1/setup/finish');
  expect(fetch.mock.calls[0]![1]!.method).toBe('POST');
  expect(fetch.mock.calls[0]![1]!.body).toBeUndefined();
  expect((fetch.mock.calls[0]![1]!.headers as Record<string, string>)['X-CSRF-Token']).toBe('c1');
  expect(finishMessage(result)).toBe('Setup cannot be finished yet. Not done: Confirm identity, Licence, Optional connections.');
  expect(finishMessage({ kind: 'missing', steps: [] })).toBe('Setup cannot be finished yet. Some steps are not done.');
  const html = render(<FinishSetupView organisation={{ id: uuid(8) }} state={{ ...INITIAL_FINISH, result }}
    onAsk={() => undefined} onConfirm={() => undefined} onCancel={() => undefined} />);
  expect(html).toContain('role="alert"');
  expect(html).toContain('Not done: Confirm identity, Licence, Optional connections.');
  expect(html).not.toContain('internal detail text');
  expect(html).toContain('>Finish setup</button>');

  // Through the control: the missing steps show, the button stays, and the page reloads its statuses.
  browser([failure(412, ['setup_incomplete', 'step:role_mapping', 'step:scim'])]);
  finishControl().onAsk();
  finishControl().onConfirm();
  await vi.waitFor(() => expect(finishControl().state.result).toEqual({ kind: 'missing', steps: ['scim', 'role_mapping'] }));
  expect(finishControl().state.busy).toBe(false);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
});

test('finish 409 shows the finished state', async () => {
  browser([failure(409, ['setup_finished'])]);
  const result = await finishSetup();
  expect(result).toEqual({ kind: 'already_finished' });
  expect(finishMessage(result)).toBe(ALREADY_FINISHED);
  const html = render(<FinishSetupView organisation={{ id: uuid(8) }} state={{ ...INITIAL_FINISH, confirming: true, result }}
    onAsk={() => undefined} onConfirm={() => undefined} onCancel={() => undefined} />);
  expect(html).toContain('role="status"');
  expect(html).not.toContain('role="alert"');
  expect(html).toContain(ALREADY_FINISHED);
  expect(html, 'no finish button and no dialog once finished').not.toContain('Finish setup');
  // A 409 for another reason is not the finished state.
  browser([failure(409, ['role_mapping_conflict'])]);
  expect((await finishSetup()).kind).toBe('failed');

  browser([failure(409, ['setup_finished'])]);
  finishControl().onAsk();
  finishControl().onConfirm();
  await vi.waitFor(() => expect(finishControl().state.result).toEqual({ kind: 'already_finished' }));
  expect(hooks.refresh).toHaveBeenCalledTimes(1);

  // The finished page shows when and by whom, and offers nothing to change.
  api({ '/v1/setup': { body: { ...SETUP, open: false, finished_at: at, finished_by: uuid(9),
    steps: { identity: step('done', at, uuid(7)), scim: step('done', at, uuid(7)), role_mapping: step('done', at, uuid(7)),
      licence: step('skipped', at, uuid(7)), optional: step('skipped', at, uuid(7)) } } } });
  const finished = await page();
  expect(finished).toContain('Setup is finished. Every role change now needs two people.');
  expect(finished).toContain('title="2026-12-01 10:00:00 UTC"');
  expect(finished.split(uuid(9)), 'finished_by is named once').toHaveLength(2);
  expect(finished).toContain(`<code class="ag-code">${uuid(9)}</code>`);
  expect(finished).not.toMatch(/<button[^>]*>(Finish setup|Mark done|Skip|Continue with the open-source edition|Generate token|Save mapping)<\/button>/);
  expect(finished).toContain('<span class="ag-badge-label">Skipped</span>');
});

test('the finish button is disabled while busy', async () => {
  const busy = render(<FinishSetupView organisation={{ id: uuid(8), name: 'North' }} state={{ busy: true, confirming: true, result: null }}
    onAsk={() => undefined} onConfirm={() => undefined} onCancel={() => undefined} />);
  expect(busy.match(/<button type="button" class="ag-button ag-button-(primary|danger)" disabled="">Finish setup<\/button>/g)).toHaveLength(2);
  const idle = render(<FinishSetupView organisation={{ id: uuid(8), name: 'North' }} state={{ busy: false, confirming: true, result: null }}
    onAsk={() => undefined} onConfirm={() => undefined} onCancel={() => undefined} />);
  expect(idle).toContain('<button type="button" class="ag-button ag-button-primary">Finish setup</button>');
  expect(idle).toContain(FINISH_TITLE);
  expect(idle).toContain('Every later role change will need two people');
  expect(idle).toContain('Organisation <strong>North</strong>');
  expect(idle).toContain(`<code class="ag-code">${uuid(8)}</code>`);
  const unnamed = render(<FinishSetupView organisation={{ id: uuid(8) }} state={{ ...INITIAL_FINISH, confirming: true }}
    onAsk={() => undefined} onConfirm={() => undefined} onCancel={() => undefined} />);
  expect(unnamed).toContain(`Organisation <strong>${uuid(8)}</strong>`);

  // A second confirm, a cancel or a new ask while the first finish is unanswered sends nothing more.
  const fetch = browser([null]);
  finishControl().onAsk();
  expect(finishControl().state.confirming).toBe(true);
  finishControl().onConfirm();
  expect(finishControl().state.busy).toBe(true);
  finishControl().onConfirm();
  finishControl().onCancel();
  finishControl().onAsk();
  await settle();
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(finishControl().state).toEqual({ busy: true, confirming: true, result: null });
});

test('finish maps 401, 403 and failure to their own copy', async () => {
  browser([Response.json(SETUP)]);
  expect(await finishSetup()).toEqual({ kind: 'finished' });
  expect(finishMessage({ kind: 'finished' })).toBe(FINISHED);
  for (const [response, kind] of [[failure(401), 'unauthenticated'], [failure(403), 'forbidden'], [failure(503), 'retry'],
    [failure(400), 'field'], [failure(404), 'not_found'], [new TypeError('network down'), 'retry']] as const) {
    browser([response, response]);
    const result = await finishSetup();
    expect(result.kind === 'failed' && result.outcome.kind).toBe(kind);
  }
  const failed = (outcome: Parameters<typeof finishMessage>[0] & { kind: 'failed' }) => finishMessage(outcome);
  expect(failed({ kind: 'failed', outcome: { kind: 'unauthenticated' } })).toBeNull();
  expect(failed({ kind: 'failed', outcome: { kind: 'forbidden' } })).toBe(NO_SETUP_PERMISSION);
  expect(failed({ kind: 'failed', outcome: { kind: 'retry', requestId } })).toBe(FINISH_FAILED);
  expect(failed({ kind: 'failed', outcome: { kind: 'conflict', reason: 'role_mapping_conflict' } })).toBe(FINISH_FAILED);

  // Through the control: finished reloads the page; 401 goes to sign-in without a reload.
  browser([Response.json({ ...SETUP, open: false })]);
  finishControl().onAsk();
  finishControl().onConfirm();
  await vi.waitFor(() => expect(finishControl().state.result).toEqual({ kind: 'finished' }));
  expect(render(<FinishSetupView {...finishControl()} />)).toContain(FINISHED);
  expect(hooks.refresh).toHaveBeenCalledTimes(1);
  hooks.slots = null;
  hooks.refresh.mockClear();
  browser([failure(401)]);
  finishControl().onAsk();
  finishControl().onConfirm();
  await vi.waitFor(() => expect(window.location.assign).toHaveBeenCalledWith(SIGN_IN));
  expect(window.location.assign).toHaveBeenCalledTimes(1);
  expect(hooks.refresh).not.toHaveBeenCalled();
  hooks.slots = null;
  browser([failure(403)]);
  finishControl().onAsk();
  finishControl().onConfirm();
  await vi.waitFor(() => expect(finishControl().state.result?.kind).toBe('failed'));
  const denied = render(<FinishSetupView {...finishControl()} />);
  expect(denied).toContain(NO_SETUP_PERMISSION);
  expect(denied).toContain('role="alert"');
  expect(denied).not.toContain('internal detail text');
});

test('412 setup_step_not_ready on SCIM says no user has arrived', async () => {
  const fetch = browser([failure(412, ['setup_step_not_ready'])]);
  const result = await markStep('scim', 'done');
  expect(result).toEqual({ kind: 'refused', reason: 'setup_step_not_ready' });
  expect(fetch.mock.calls[0]![0]).toBe('/v1/setup/steps/scim');
  expect(fetch.mock.calls[0]![1]!.method).toBe('POST');
  expect(JSON.parse(String(fetch.mock.calls[0]![1]!.body))).toEqual({ status: 'done' });
  expect(stepMessage('scim', result)).toBe(STEP_NOT_READY.scim);
  expect(STEP_NOT_READY.scim).toContain('No user has arrived by SCIM yet.');
  expect(stepMessage('licence', result)).toBe(STEP_NOT_READY.licence);
  expect(stepMessage('optional', result)).toBe('This step is not ready to be marked done yet.');

  browser([failure(412, ['setup_step_not_ready'])]);
  stepControl().onMark('done');
  expect(stepControl().state.busy).toBe(true);
  await vi.waitFor(() => expect(stepControl().state).toEqual({ busy: false, message: STEP_NOT_READY.scim }));
  const html = render(<StepActionsView {...stepControl()} />);
  expect(html).toContain('role="alert"');
  expect(html).toContain('No user has arrived by SCIM yet.');
  expect(html).not.toContain('internal detail text');
  expect(hooks.refresh).not.toHaveBeenCalled();
});

test('a step write maps every outcome to copy', async () => {
  const sent = browser([Response.json(SETUP)]);
  expect(await markStep('optional', 'skipped')).toEqual({ kind: 'ok' });
  expect(sent.mock.calls[0]![0]).toBe('/v1/setup/steps/optional');
  expect(JSON.parse(String(sent.mock.calls[0]![1]!.body))).toEqual({ status: 'skipped' });
  expect(stepMessage('optional', { kind: 'ok' })).toBeNull();
  for (const [reason, copy] of [['setup_finished', 'Setup is already finished.'], ['setup_step_not_skippable', 'This step cannot be skipped.'],
    ['setup_step_needs_save', 'Save the role mapping before marking this step done.']]) {
    browser([failure(reason === 'setup_finished' ? 409 : 412, [reason])]);
    const result = await markStep('identity', 'skipped');
    expect(result).toEqual({ kind: 'refused', reason });
    expect(stepMessage('identity', result)).toBe(copy);
  }
  expect(stepMessage('scim', { kind: 'failed', outcome: { kind: 'unauthenticated' } })).toBeNull();
  expect(stepMessage('scim', { kind: 'failed', outcome: { kind: 'forbidden' } })).toBe(NO_SETUP_PERMISSION);
  expect(stepMessage('scim', { kind: 'failed', outcome: { kind: 'retry' } })).toBe(STEP_FAILED);
  browser([failure(412, ['some_new_reason'])]);
  expect(await markStep('scim', 'done')).toEqual({ kind: 'failed', outcome: { kind: 'conflict', reason: 'some_new_reason' } });

  // Through the control: done reloads; a second click while busy sends nothing; 401 goes to sign-in.
  const fetch = browser([null]);
  stepControl().onMark('done');
  stepControl().onMark('done');
  await settle();
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(render(<StepActionsView {...stepControl()} />)).toContain('<button type="button" class="ag-button ag-button-primary" disabled="">Mark done</button>');
  hooks.slots = null;
  browser([Response.json(SETUP)]);
  stepControl().onMark('done');
  await vi.waitFor(() => expect(hooks.refresh).toHaveBeenCalledTimes(1));
  expect(stepControl().state).toEqual({ busy: false, message: null });
  hooks.slots = null;
  browser([failure(409, ['setup_finished'])]);
  stepControl().onMark('done');
  await vi.waitFor(() => expect(hooks.refresh).toHaveBeenCalledTimes(2));
  hooks.slots = null;
  browser([failure(401)]);
  stepControl().onMark('done');
  await vi.waitFor(() => expect(window.location.assign).toHaveBeenCalledWith(SIGN_IN));
  expect(hooks.refresh).toHaveBeenCalledTimes(2);
  hooks.slots = null;
  browser([failure(403)]);
  stepControl().onMark('done');
  await vi.waitFor(() => expect(stepControl().state.message).toBe(NO_SETUP_PERMISSION));
});

test('the SCIM step polls passively and stops when done', async () => {
  const reads = api();
  const html = await page();
  expect(hooks.polls).toHaveLength(1);
  expect(hooks.polls[0]!.opts).toEqual({ intervalMs: 10_000 });
  expect(SCIM_POLL_MS).toBe(10_000);
  expect(html).toContain('<dt>Users arrived</dt><dd>1</dd>');
  expect(html).toContain('<dt>Groups arrived</dt><dd>200+</dd>');
  for (const path of [USERS, GROUPS]) expect(reads.filter(read => read.path === path && read.passive).length).toBeGreaterThan(0);

  // The poll itself: passive reads, new counts, and a failed read keeps what was shown.
  hooks.slots = [];
  hooks.index = 0;
  ScimCounts({ initial: { users: 1, usersMore: false, groups: 200, groupsMore: true } });
  const poll = hooks.polls.at(-1)!.fn;
  const later = api({ [USERS]: { body: { items: Array.from({ length: 200 }, (_, n) => ({ principal_id: uuid(400 + n), display_name: '' })), next_cursor: uuid(599) } },
    [GROUPS]: { body: { items: [{ principal_id: uuid(30), display_name: 'sre' }], next_cursor: null } } });
  expect(await poll()).toBe(true);
  expect(later.map(read => read.path).sort()).toEqual([GROUPS, USERS]);
  expect(later.every(read => read.passive)).toBe(true);
  expect(render(<ScimCountsView counts={hooks.slots[0] as never} />)).toBe(render(<ScimCountsView counts={{ users: 200, usersMore: true, groups: 1, groupsMore: false }} />));
  const brokenReads: Record<string, Answer>[] = [{ [USERS]: { status: 503, body: { request_id: requestId } } }, { [GROUPS]: { body: { items: 'x', next_cursor: null } } },
    { [USERS]: { body: { items: [], next_cursor: 5 } } }];
  for (const broken of brokenReads) {
    api(broken);
    expect(await poll()).toBe(false);
    expect(hooks.slots[0]).toEqual({ users: 200, usersMore: true, groups: 1, groupsMore: false });
  }
  vi.stubGlobal('fetch', async () => { throw new TypeError('network down'); });
  expect(await poll()).toBe(false);
  expect(hooks.slots[0]).toEqual({ users: 200, usersMore: true, groups: 1, groupsMore: false });
  expect(render(<ScimCountsView counts={null} />)).toContain('<dd>Not known yet</dd>');

  // Done, skipped or SCIM off: no poll, no count read.
  hooks.slots = null;
  for (const scim of [step('done', at, uuid(7)), step('skipped', at, uuid(7))]) {
    hooks.polls = [];
    const quiet = api({ '/v1/setup': { body: { ...SETUP, steps: { ...SETUP.steps, scim } } } });
    await page();
    expect(hooks.polls).toHaveLength(0);
    expect(quiet.some(read => read.path === USERS)).toBe(false);
    expect(quiet.some(read => read.path === '/v1/identity/scim-tokens')).toBe(false);
  }
  hooks.polls = [];
  const off = api({ '/v1/setup': { body: { ...SETUP, scim_enabled: false, steps: { ...SETUP.steps, scim: step('skipped') } } } });
  expect(await page()).toContain('SCIM is off for this install, so this step does not apply.');
  expect(hooks.polls).toHaveLength(0);
  expect(off.some(read => read.path === USERS || read.path === '/v1/identity/scim-tokens')).toBe(false);
});

test('the licence step offers skip only without a valid licence', async () => {
  api();
  const open = await page();
  const licence = open.slice(open.indexOf('aria-label="4. Licence"'), open.indexOf('aria-label="5. Optional connections"'));
  expect(licence).toContain('Install or renew a licence');
  expect(licence).toContain('<span class="ag-badge-label">Open source</span>');
  expect(licence).toContain('>Continue with the open-source edition</button>');
  expect(licence).not.toContain('>Mark done</button>');
  for (const status of ['active', 'grace']) {
    api({ '/v1/edition': { body: { ...OSS, edition: 'enterprise', status } } });
    const html = await page();
    const valid = html.slice(html.indexOf('aria-label="4. Licence"'), html.indexOf('aria-label="5. Optional connections"'));
    expect(valid).toContain('>Mark done</button>');
    expect(valid).not.toContain('Continue with the open-source edition');
  }
  for (const status of ['expired', 'invalid', 'not_yet_valid']) {
    api({ '/v1/edition': { body: { ...OSS, edition: 'enterprise', status } } });
    expect(await page()).toContain('>Continue with the open-source edition</button>');
  }
  const failed = api({ '/v1/edition': { status: 503, body: { request_id: requestId } } });
  const html = await page();
  expect(failed.some(read => read.path === '/v1/edition')).toBe(true);
  expect(html).toContain(requestId);
  expect(html).toContain('>Continue with the open-source edition</button>');
  api({ '/v1/edition': { body: { edition: 'oss' } } });
  const malformed = await page();
  expect(malformed).toContain('href="/setup/checklist">Try again</a>');
  expect(malformed).not.toContain('Install or renew a licence');
  const done = api({ '/v1/setup': { body: { ...SETUP, steps: { ...SETUP.steps, licence: step('done') } } } });
  const after = await page();
  expect(done.some(read => read.path === '/v1/edition')).toBe(false);
  expect(after).not.toContain('Continue with the open-source edition');
  // A step that is no longer pending still leads to the edition, without reading it; not once setup is finished.
  const SEE_EDITION = '<a href="/setup/edition">See the edition and its features</a>';
  expect(after.split(SEE_EDITION)).toHaveLength(2);
  expect(open).not.toContain('href="/setup/edition"');
  api({ '/v1/setup': { body: { ...SETUP, open: false, steps: { ...SETUP.steps, licence: step('done') } } } });
  expect(await page()).not.toContain('href="/setup/edition"');
});

test('an empty groups claim shows the warning', async () => {
  api();
  const html = await page();
  expect(html).toContain('<dt>Name</dt><dd>Avery Stone</dd>');
  expect(html).toContain('<dt>Sign-in name</dt><dd>avery@example.org</dd>');
  expect(html).toContain('<dt>Groups</dt><dd>admin, sre</dd>');
  expect(html).not.toContain(NO_GROUPS);
  for (const groups of [[], undefined, 'admin', { 0: 'admin' }, [1, null, {}]]) {
    api({ '/auth/session': { body: { ...SESSION, groups, user_name: undefined, display_name: '' } } });
    const empty = await page();
    expect(empty).toContain('<dt>Groups</dt><dd>None</dd>');
    expect(empty).toContain('<dt>Sign-in name</dt><dd>Not given by your identity provider</dd>');
    expect(empty).toContain('<dt>Name</dt><dd>Not given by your identity provider</dd>');
    expect(empty).toMatch(new RegExp(`role="alert"[^]*${NO_GROUPS}`));
  }
  api({ '/auth/session': { body: { ...SESSION, groups: ['<b>ops</b>'] } } });
  const escaped = await page();
  expect(escaped).toContain('&lt;b&gt;ops&lt;/b&gt;');
  expect(escaped).not.toContain('<b>ops</b>');
});

test('the page is read only for anyone who cannot write and says who can', async () => {
  const BUTTONS = /<button[^>]*>(Finish setup|Mark done|Skip|Continue with the open-source edition|Generate token|Save mapping|Rotate|Revoke)<\/button>/;
  api({ '/auth/session': { body: { ...SESSION, bootstrap_admin: false } } });
  const reader = await page();
  expect(reader).toContain(BOOTSTRAP_WRITES);
  expect(reader).not.toMatch(BUTTONS);
  expect(reader).toContain('Okta');
  expect(reader).toContain('Groups and their roles');
  expect(reader).not.toContain('aria-label="Edit the role mapping"');

  api({ '/v1/setup': { body: { ...SETUP, bootstrap_group_configured: false } } });
  const nobody = await page();
  expect(nobody).toContain(NOBODY_WRITES);
  expect(nobody).toContain('idp.bootstrapAdminGroup');
  expect(nobody).not.toMatch(BUTTONS);

  api({ '/auth/session': { body: { ...SESSION, bootstrap_admin: 'true', groups: ['admin', '__proto__'] } } });
  expect(await page()).not.toMatch(BUTTONS);

  const operator = api({ '/auth/session': { body: { ...SESSION, role: 'operator', capabilities: ['directory.read'] } } });
  const denied = await page();
  expect(denied).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(operator.map(read => read.path)).toEqual(['/auth/session']);

  api();
  const writer = await page();
  expect(writer).not.toContain(BOOTSTRAP_WRITES);
  expect(writer).not.toContain(NOBODY_WRITES);
  expect(writer).toContain('>Finish setup</button>');
});

test('the page embeds the token panel, the mapping editor and the edition summary', async () => {
  const reads = api();
  const html = await page();
  expect(html).toContain('<h1>Setup checklist</h1>');
  expect(html).toContain('Next: Confirm identity.');
  for (const n of ['1. Confirm identity', '2. Connect SCIM', '3. Map groups to roles', '4. Licence', '5. Optional connections']) {
    expect(html).toContain(`aria-label="${n}"`);
  }
  expect(html).toContain('>Generate token</button>');
  expect(html).toContain('<caption class="ag-table-caption">SCIM tokens</caption>');
  expect(html).toContain('aria-label="Edit the role mapping"');
  expect(html).toContain('<tr><td>admin</td><td>admin</td><td class="ag-cell-wrap">Always admin, set at install</td></tr>');
  expect(html).toContain('<option value="team-0"></option>');
  expect(html).toContain('>Save mapping</button>');
  expect(html).not.toContain('href="/setup/roles"');
  expect(html).toContain('Install or renew a licence');
  expect(html).toContain(NO_OPTIONAL_TEXT);
  expect(html.match(/>Skip<\/button>/g)).toHaveLength(1);
  for (const path of ['/v1/setup', '/v1/identity/scim-tokens', '/v1/identity/role-mapping', '/v1/edition', USERS, GROUPS]) {
    expect(reads.map(read => read.path)).toContain(path);
  }
  // A done step is not read again and shows who did it and when.
  const doneSteps = { identity: step('done', at, uuid(7)), scim: step('done', at, uuid(9)), role_mapping: step('done', at, uuid(7)),
    licence: step('skipped', at, uuid(7)), optional: step('done', at, uuid(7)) };
  const quiet = api({ '/v1/setup': { body: { ...SETUP, steps: doneSteps } } });
  const done = await page();
  expect(quiet.map(read => read.path)).toEqual(['/auth/session', '/v1/setup']);
  expect(done).toContain('Every step is done or skipped. Finish setup to close it.');
  expect(done).toContain(' by you');
  expect(done).toContain(`<code class="ag-code">${uuid(9)}</code>`);
  expect(done).not.toMatch(/<button[^>]*>(Mark done|Skip|Generate token|Save mapping)<\/button>/);
  expect(done).toContain('>Finish setup</button>');
  // Finish can still name a step the page shows as closed, so each such step keeps a way to act on it.
  const CHANGE_MAPPING = 'You can change the mapping on <a href="/setup/roles">Groups and roles</a>.';
  expect(done).toContain(CHANGE_MAPPING);
  api({ '/v1/setup': { body: { ...SETUP, bootstrap_group_configured: false, steps: doneSteps } } });
  expect(await page()).not.toContain('href="/setup/roles"');
  const skippedScim = { ...doneSteps, scim: step('skipped', at, uuid(7)) };
  const scimPanel = (markup: string) => markup.slice(markup.indexOf('aria-label="2. Connect SCIM"'), markup.indexOf('aria-label="3. Map groups to roles"'));
  api({ '/v1/setup': { body: { ...SETUP, steps: skippedScim } } });
  expect(scimPanel(await page())).toContain('>Mark done</button>');
  api({ '/v1/setup': { body: { ...SETUP, scim_enabled: false, steps: skippedScim } } });
  expect(scimPanel(await page())).not.toContain('>Mark done</button>');
  // A failed token read keeps the step and its retry link.
  api({ '/v1/identity/scim-tokens': { status: 503, body: { request_id: requestId } } });
  const failed = await page();
  expect(failed).toContain(requestId);
  expect(failed).toContain('href="/setup/checklist">Try again</a>');
  expect(failed).toContain('<dt>Users arrived</dt>');
  // A stored mapping this console cannot read is never edited from scratch.
  api({ '/v1/identity/role-mapping': { body: { revision: 2, document: { groups: { ops: 'superuser' }, precedence: [] }, bootstrap_admin_group: 'admin' } } });
  const unreadable = await page();
  expect(unreadable).not.toContain('>Save mapping</button>');
  expect(unreadable).toContain('href="/setup/checklist">Try again</a>');
});

test('a malformed setup body is retry', async () => {
  for (const body of [null, [], { ...SETUP, open: 'yes' }, { ...SETUP, scim_enabled: undefined }, { ...SETUP, bootstrap_group_configured: 1 },
    { ...SETUP, steps: [] }, { ...SETUP, steps: { ...SETUP.steps, optional: undefined } }, { ...SETUP, steps: { ...SETUP.steps, scim: step('started') } },
    { ...SETUP, steps: { ...SETUP.steps, licence: step('done', 'yesterday') } }, { ...SETUP, steps: { ...SETUP.steps, identity: step('done', at, 7 as never) } },
    { ...SETUP, finished_at: 'soon' }, { ...SETUP, finished_by: 1 }, { ...SETUP, steps: JSON.parse('{"__proto__": {"status": "done", "at": null, "by": null}}') }]) {
    expect(parseSetup(body)).toBeNull();
  }
  expect(parseSetup({ ...SETUP, extra: 1, steps: { ...SETUP.steps, extra: step('done') } })).toEqual(SETUP);
  api({ '/v1/setup': { body: { ...SETUP, steps: {} } } });
  expect(await page()).toContain('href="/setup/checklist">Try again</a>');
  api({ '/v1/setup': { status: 503, body: { request_id: requestId } } });
  const failed = await page();
  expect(failed).toContain(requestId);
  expect(failed).toContain('href="/setup/checklist">Try again</a>');
  api({ '/v1/setup': { status: 403, body: {} } });
  expect(await page()).toContain('<code class="ag-code">entitlement.manage</code>');
});

// Follows every value import (static, side-effect, re-export and dynamic, single or double quoted) from the controls,
// at any depth. A module that starts with 'use server' is a server action boundary: the bundler sends only a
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

test('the checklist controls import nothing server only', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const entry = path.join(root, 'areas/setup/ChecklistControls.tsx');
  expect(readFileSync(entry, 'utf8').startsWith("'use client';\n")).toBe(true);
  const actionSource = readFileSync(path.join(root, 'areas/setup/checklist-actions.ts'), 'utf8');
  expect(actionSource.startsWith("'use server';\n")).toBe(true);
  // A server action module may export only async functions (and types); Next refuses anything else at build.
  expect(actionSource).not.toMatch(/^export\s+(?!async\s+function\b|type\b)/m);
  const seen = new Set<string>();
  const bare = new Set<string>();
  const boundaries = new Set<string>();
  const unresolved: string[] = [];
  const queue = [entry];
  const relative = (file: string) => path.relative(root, file).split(path.sep).join('/');
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    const source = readFileSync(file, 'utf8');
    if (file !== entry && /^\s*['"]use server['"]/.test(source)) { boundaries.add(relative(file)); continue; }
    seen.add(file);
    for (const specifier of valueImports(source)) {
      if (!specifier.startsWith('.')) { bare.add(specifier); continue; }
      const next = resolveImport(file, specifier);
      if (next) queue.push(next);
      else unresolved.push(`${relative(file)}: ${specifier}`);
    }
  }
  expect(unresolved, 'every relative import resolves').toEqual([]);
  expect([...boundaries], 'the only server action is the counts read').toEqual(['areas/setup/checklist-actions.ts']);
  const files = [...seen].map(relative);
  for (const reached of ['areas/setup/checklist.ts', 'lib/api/mutate.ts', 'lib/session/poll.ts']) {
    expect(files, `the walk follows imports to ${reached}`).toContain(reached);
  }
  for (const server of ['lib/api/request.ts', 'lib/session/session.ts', 'areas/setup/identity.ts', 'lib/shell/reads.ts']) {
    expect(files, `the controls reach ${server}`).not.toContain(server);
  }
  for (const forbidden of ['next/headers', 'server-only']) expect([...bare]).not.toContain(forbidden);
});

/** The props of every element of one component in the page's tree, in page order. */
function propsOf(node: unknown, type: unknown): Record<string, unknown>[] {
  if (Array.isArray(node)) return node.flatMap(child => propsOf(child, type));
  if (!node || typeof node !== 'object' || !('props' in node)) return [];
  const element = node as unknown as { type: unknown; props: Record<string, unknown> };
  return [...(element.type === type ? [element.props] : []), ...propsOf(element.props.children, type)];
}

test('the page wires each control to its own step and target', async () => {
  const revision = { revision: 3, document: { groups: { ops: 'operator' }, precedence: [] }, bootstrap_admin_group: 'admin' };
  api({ '/v1/identity/role-mapping': { body: revision } });
  const tree = await SetupChecklistPage();
  const writes = (nodes: unknown) => propsOf(nodes, StepActions).map(props =>
    [props.step, (props.actions as { status: string; label: string }[]).map(action => `${action.status}:${action.label}`)]);
  expect(writes(tree)).toEqual([['identity', ['done:Mark done']], ['scim', ['done:Mark done']],
    ['licence', ['skipped:Continue with the open-source edition']], ['optional', ['done:Mark done', 'skipped:Skip']]]);
  expect(propsOf(tree, FinishSetup)).toEqual([{ organisation: { id: uuid(8), name: 'North' }, stamp: checklistStamp(parseSetup(SETUP)!) }]);
  expect(propsOf(tree, MappingEditor)[0]!.base).toMatchObject({ revision: 3 });
  api({ '/v1/setup': { body: { ...SETUP, steps: { ...SETUP.steps, scim: step('skipped') } } } });
  expect(writes(await SetupChecklistPage())[1]).toEqual(['scim', ['done:Mark done']]);
  api({ '/auth/session': { body: { ...SESSION, bootstrap_admin: false } }, '/v1/identity/role-mapping': { body: revision } });
  expect(await page()).toContain('<tr><td>admin</td><td>admin</td><td class="ag-cell-wrap">Always admin, set at install</td></tr>');
});

const PACKS = '/api/v1/packs';
const CONNECTORS = '/v1/shadow/connector-configs?limit=100';
const EVENTS = '/v1/event-subscriptions';
const packs = (...ids: string[]) => ({ body: { packs: ids.map(pack_id => ({ pack_id, enabled: true })) } });
const MANAGER = { '/auth/session': { body: { ...SESSION, capabilities: [...SESSION.capabilities, 'agent.manage'] } } };
const optionalPanel = (html: string) => html.slice(html.indexOf('aria-label="5. Optional connections"'), html.indexOf('aria-label="Finish setup"'));

test('the optional step links only to what is on', async () => {
  const both = { ...MANAGER, [PACKS]: packs('agp.core', 'agp.shadow'), [CONNECTORS]: { body: { items: [{}, {}], next_cursor: null } }, [EVENTS]: { body: { items: [] } } };
  const reads = api(both);
  const html = optionalPanel(await page());
  expect(html).toContain('<li><a href="/setup/connectors">Connectors</a>: 2 set up</li>');
  expect(html).toContain('<li><a href="/setup/events">Event subscriptions</a>: none set up yet</li>');
  for (const path of [CONNECTORS, EVENTS]) expect(reads.filter(read => read.path === path)).toHaveLength(1);
  const coreOnly = api({ ...both, [PACKS]: packs('agp.core') });
  const events = optionalPanel(await page());
  expect(events).not.toContain('href="/setup/connectors"');
  expect(events).toContain('href="/setup/events"');
  expect(coreOnly.some(read => read.path === CONNECTORS)).toBe(false);
  expect(events).toContain('<p>No connection is needed to finish setup: mark this step done or skip it. You can add one at any time under Set up.</p>');
  // More than one page: the number is a lower bound.
  api({ ...both, [CONNECTORS]: { body: { items: [{}, {}], next_cursor: uuid(50) } } });
  expect(optionalPanel(await page())).toContain('Connectors</a>: 2+ set up</li>');
  const off = api({ ...both, [PACKS]: packs() });
  const none = optionalPanel(await page());
  expect(none).toContain(NO_OPTIONAL_TEXT);
  expect(none).not.toContain('<a ');
  expect(off.some(read => read.path === CONNECTORS || read.path === EVENTS)).toBe(false);
  // Someone who cannot read connectors is not sent to a page that refuses them.
  api({ ...both, '/auth/session': { body: SESSION } });
  expect(optionalPanel(await page())).not.toContain('href="/setup/connectors"');
});

test('a failed count does not fail the checklist', async () => {
  for (const broken of [{ status: 503, body: { request_id: requestId } }, { status: 403, body: {} }, { body: { items: 'x' } }]) {
    api({ ...MANAGER, [PACKS]: packs('agp.core', 'agp.shadow'), [CONNECTORS]: broken, [EVENTS]: { body: { items: [{}] } } });
    const html = await page();
    expect(optionalPanel(html)).toContain(`<a href="/setup/connectors">Connectors</a>: ${NO_COUNT_TEXT}</li>`);
    expect(optionalPanel(html)).toContain('Event subscriptions</a>: 1 set up</li>');
    expect(html).toContain('>Finish setup</button>');
    expect(html).not.toContain(requestId);
  }
});

/** Where an element sits in the tree: React keeps its state across a refresh only while this stays the same. */
function placeOf(node: unknown, type: unknown, place = ''): string | null {
  if (Array.isArray(node)) {
    for (const [index, child] of node.entries()) {
      const found = placeOf(child, type, `${place}/${index}`);
      if (found !== null) return found;
    }
    return null;
  }
  if (!node || typeof node !== 'object' || !('props' in node)) return null;
  const element = node as unknown as { type: unknown; key: string | null; props: Record<string, unknown> };
  return element.type === type ? `${place}#${element.key ?? ''}` : placeOf(element.props.children, type, `${place}.`);
}

test("a failed token read after another step's Mark done keeps the token on screen", async () => {
  const SECRET = 'agscim_only-shown-once';
  api();
  const before = placeOf(await SetupChecklistPage(), ScimTokens);
  const marked = { '/v1/setup': { body: { ...SETUP, steps: { ...SETUP.steps, identity: step('done', at, uuid(7)) } } } };
  api({ ...marked, '/v1/identity/scim-tokens': { status: 503, body: { request_id: requestId } } });
  const tree = await SetupChecklistPage();
  expect(before).not.toBeNull();
  expect(placeOf(tree, ScimTokens)).toBe(before);
  const props = propsOf(tree, ScimTokens)[0] as Parameters<typeof ScimTokens>[0];
  hooks.slots = [{ shown: { token: SECRET }, busy: false, message: null }];
  hooks.index = 0;
  const html = render(<ScimTokens {...props} />);
  expect(html).toContain(SECRET);
  expect(html).toContain(SHOWN_ONCE);
  expect(html).toContain('>I have saved the token</button>');
  expect(html).toContain(requestId);
  expect(html).not.toContain('No SCIM tokens yet');
  hooks.slots = null;
  expect(render(<ScimTokens {...props} />)).not.toContain('>Generate token</button>');
});

test('a token on screen stays when the SCIM step itself is closed', async () => {
  const SECRET = 'agscim_only-shown-once';
  api();
  const before = placeOf(await SetupChecklistPage(), ScimTokens);
  expect(before).not.toBeNull();
  const scim = (status: string, more = {}) => ({ '/v1/setup': { body: { ...SETUP, ...more, steps: { ...SETUP.steps, scim: step(status, at, uuid(7)) } } } });
  for (const closed of [scim('done'), scim('skipped'), scim('done', { open: false, finished_at: at, finished_by: uuid(7) })]) {
    hooks.slots = null;
    const reads = api(closed);
    const tree = await SetupChecklistPage();
    expect(placeOf(tree, ScimTokens)).toBe(before);
    expect(reads.some(read => read.path === '/v1/identity/scim-tokens')).toBe(false);
    const props = propsOf(tree, ScimTokens)[0] as Parameters<typeof ScimTokens>[0];
    // With no token on screen a closed step shows nothing new: no form, table or button.
    expect(render(<ScimTokens {...props} />)).toBe('');
    hooks.slots = [{ shown: { token: SECRET }, busy: false, message: null }];
    hooks.index = 0;
    const html = render(<ScimTokens {...props} />);
    expect(html).toContain(SECRET);
    expect(html).toContain('>I have saved the token</button>');
    expect(html).not.toContain('<form');
  }
  hooks.slots = null;
  api(scim('done', { scim_enabled: false }));
  expect(placeOf(await SetupChecklistPage(), ScimTokens)).toBeNull();
});

test('a skipped SCIM step says where to generate a token', async () => {
  const scimPanel = (markup: string) => markup.slice(markup.indexOf('aria-label="2. Connect SCIM"'), markup.indexOf('aria-label="3. Map groups to roles"'));
  const LINK = 'To connect SCIM after all, generate a token on <a href="/setup/identity">Identity provider</a>.';
  const scim = (status: string, more = {}) => ({ '/v1/setup': { body: { ...SETUP, ...more, steps: { ...SETUP.steps, scim: step(status, at, uuid(7)) } } } });
  api(scim('skipped'));
  expect(scimPanel(await page())).toContain(LINK);
  for (const other of [scim('done'), scim('skipped', { scim_enabled: false }), scim('skipped', { open: false })]) {
    api(other);
    expect(scimPanel(await page())).not.toContain(LINK);
  }
});
