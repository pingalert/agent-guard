import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import DraftPage from '../../app/(console)/govern/policies/drafts/[id]/page';
import NewDraftPage from '../../app/(console)/govern/policies/new/page';
import PoliciesPage from '../../app/(console)/govern/policies/page';
import VersionPage from '../../app/(console)/govern/policies/versions/[n]/page';
import { ActionNoticeView, DraftActions, DraftActionsView, INITIAL_ACTIONS } from '../../areas/govern/DraftActions';
import { DraftEditor, DraftEditorView, initialEditor, isDirty } from '../../areas/govern/DraftEditor';
import { sourcesOf } from '../../areas/govern/NewDraft';
import {
  CHANGED_TEXT, CUT_TEXT, DIRTY_TEXT, JSON_PROBLEM_TEXT, POINTER_PROBLEM_TEXT, PROPOSED_TEXT, PUBLISH_FAILURE_FALLBACK, REOPENED_TEXT, RETRY_TEXT,
  ROLLBACK_TEXT, STUDIO_TEXT, UNREADABLE_TEXT, againstOf, changeClosed, createDraft, documentProblems, draftActions, jsonText, newDraftInput,
  parseJsonField, pointerProblems, proposeDraft, publishFailureText, saveDraft, studioText, testDraft,
} from '../../areas/govern/policies';
import { JsonBlock } from '../../areas/govern/PolicyPanels';
import { Rollback, RollbackView } from '../../areas/govern/Rollback';
import type { DraftView, TestRunView, VersionView } from '../../lib/api/calls';
import { errorOutcome } from '../../lib/api/errors';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
// With `slots` set, useState keeps its values here in call order, so a test can call a control as a function and drive
// its handlers; `index` restarts at every call (one call is one render).
const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0, refresh: [] as number[], push: [] as string[] }));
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
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => { hooks.refresh.push(1); }, push: (href: string) => { hooks.push.push(href); } }) }));
afterEach(() => {
  hooks.slots = null; hooks.refresh = []; hooks.push = [];
  vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs();
});

const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const DRAFT = uuid(1);
const CHANGE = uuid(2);
const ME = uuid(3);
const OTHER = uuid(4);
const TENANT = uuid(5);
const RUN = uuid(6);
const requestId = '01890000-0000-7000-8000-000000000001';
const at = '2026-12-31T10:00:00Z';
const ADMIN = ['agent.manage', 'audit.read', 'policy.draft', 'policy.propose', 'entitlement.manage'];
const OPERATOR = ['agent.manage', 'policy.draft', 'policy.propose', 'kill.manage'];
const OWNER = ['agent.manage', 'policy.draft'];
const AUDITOR = ['audit.read'];
const CHECKER = ['change_request.decide'];
const LEAD = ['break_glass.approve_beyond_cap'];
const ALL = ['agp.core', 'agp.policy', 'agp.identity', 'exec.temporal'];
const without = (pack: string) => ALL.filter(entry => entry !== pack);
const SESSION_READS = ['/auth/session', '/api/v1/packs'];
const DRAFT_PATH = `/v1/policy/drafts/${DRAFT}`;
const BAD_ADDRESS = 'This list address is not valid';

function who(capabilities: string[]) {
  return { principalId: ME, tenantId: TENANT, displayName: 'Avery Stone', role: 'operator', bootstrapAdmin: false, groups: [],
    idleExpiresAt: '', absoluteExpiresAt: '', capabilities };
}
function run(overrides: Partial<TestRunView> = {}): TestRunView {
  return {
    passed: true, ran_at: at, content_digest: 'sha256:c', cases_digest: 'sha256:k', current: true,
    template_tests: [{ name: 'test_allows_listed_tool', outcome: 'pass' }],
    cases: [{ name: 'crm read allowed', status: 'passed', expected_outcome: 'allow', actual: { outcome: 'allow', reasons: [], obligations: [] } }],
    template_failed: 0, cases_failed: 0, timed_out: false, source: 'cases', ...overrides,
  };
}
function draft(overrides: Partial<DraftView> = {}): DraftView {
  return {
    id: DRAFT, template_id: 'tool-access', template_digest: 'sha256:t', overlay: { tools: ['crm.read'] }, overlay_digest: 'sha256:o',
    content_digest: 'sha256:c', test_cases: [{ name: 'crm read allowed', input: { tool: 'crm.read' }, expected_outcome: 'allow' }],
    cases_digest: 'sha256:k', test_run: run(), base_version: 7, source_version: 0, state: 'draft', change_request_id: null,
    published_version: null, publish_failure: null, can_propose: true, document: null, revision: 3, created_by: ME, updated_by: ME,
    created_at: at, updated_at: at, ...overrides,
  };
}
function version(n: number, overrides: Partial<VersionView> = {}): VersionView {
  return {
    version: n, template_id: 'tool-access', template_digest: 'sha256:t', overlay: { tools: ['crm.read'] }, overlay_digest: 'sha256:o',
    content_digest: `sha256:v${n}`, signing_key_id: 'policy-2026', signature: 'c2ln', signature_status: 'verified', change_request_id: CHANGE,
    draft_id: DRAFT, source_version: null, published_at: at, published_by: OTHER, approved_by: ME, current: n === 7, ...overrides,
  };
}
function listed(n: number, current: boolean) {
  const { overlay, signature_status, ...rest } = version(n);
  return { ...rest, current };
}
function diffView(from = 7) {
  return {
    from: { version: from, draft_id: null, template_id: 'tool-access', template_digest: 'sha256:t', content_digest: 'sha256:v7' },
    to: { version: 0, draft_id: DRAFT, template_id: 'tool-access', template_digest: 'sha256:t', content_digest: 'sha256:c' },
    identical: false, template_changed: false, summary: 'tools: 1 added',
    sections: [{ property: 'tools', kind: 'set', added: ['crm.write'], removed: [], changed: [] }],
  };
}
function change(state: string, overrides: Record<string, unknown> = {}) {
  return { id: CHANGE, kind: 'policy_change', state, execution_state: 'waiting', decided_at: null, ...overrides };
}
function session(capabilities: string[]) {
  return { principal_id: ME, tenant_id: TENANT, tenant_name: 'Acme Labs', display_name: 'Avery Stone', role: 'operator', capabilities,
    bootstrap_admin: false, groups: [], idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z' };
}

type Answer = { status?: number; body: unknown };

/** The control API as the pages read it: answers by path (with its query), and records each read. */
function api(overrides: Record<string, Answer> = {}, capabilities = ADMIN, packs = ALL) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const answers: Record<string, Answer> = {
    '/auth/session': { body: session(capabilities) },
    '/api/v1/packs': { body: { packs: packs.map(pack_id => ({ pack_id, enabled: true })) } },
    '/v1/policy/drafts': { body: { items: [draft()] } },
    [DRAFT_PATH]: { body: draft() },
    [`${DRAFT_PATH}/diff`]: { body: diffView() },
    '/v1/policy/templates': { body: { items: [
      { id: 'tool-access', title: 'Tool access', description: 'Which tools each agent may call.', version: 1, digest: 'sha256:t' },
      { id: 'tool-steer', title: 'Tool steering', description: 'Steer calls to a safer tool.', version: 1, digest: 'sha256:s' },
    ] } },
    '/v1/policy/templates/tool-access': { body: { id: 'tool-access', title: 'Tool access', description: 'Which tools each agent may call.', version: 1, digest: 'sha256:t' } },
    '/v1/policy/versions': { body: { items: [listed(8, false), listed(7, true), listed(6, false)] } },
    '/v1/policy/versions/current': { body: { source: 'tenant', version: listed(7, true) } },
    '/v1/policy/versions/7': { body: version(7) },
    '/v1/policy/versions/6': { body: version(6) },
    '/v1/policy/versions/6/diff/7': { body: diffView(6) },
    '/v1/policy/versions/5/diff/6': { body: diffView(5) },
    [`/v1/change-requests/${CHANGE}`]: { body: change('pending') },
    ...overrides,
  };
  const reads: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname, search } = new URL(url);
    reads.push(pathname + search);
    const answer = answers[pathname + search] ?? answers[pathname];
    if (!answer) return new Response(null, { status: 404 });
    return Response.json(answer.body, { status: answer.status ?? 200 });
  });
  return reads;
}
const query = (record: Record<string, string | string[]>) => Promise.resolve(record);
const listPage = async (search: Record<string, string | string[]> = {}) => render(await PoliciesPage({ searchParams: query(search) }));
const draftPage = async (id = DRAFT) => render(await DraftPage({ params: Promise.resolve({ id }) }));
const versionPage = async (n: string, search: Record<string, string | string[]> = {}) =>
  render(await VersionPage({ params: Promise.resolve({ n }), searchParams: query(search) }));
const newPage = async () => render(await NewDraftPage());

const failure = (status: number, details: string[] = []) =>
  Response.json({ code: 'X', message: 'internal detail text', request_id: requestId, details }, { status });

type Sent = { method: string; path: string; key: string; body: unknown };

/** The browser for the client writes: relative fetches and the CSRF cookie. */
function browser(responses: (Response | Error)[]) {
  vi.stubGlobal('window', { location: { assign: vi.fn(), pathname: `/govern/policies/drafts/${DRAFT}`, search: '' } });
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const sent: Sent[] = [];
  const planned = [...responses];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    const headers = init.headers as Record<string, string>;
    sent.push({ method: init.method ?? 'GET', path: url, key: headers['Idempotency-Key'],
      body: init.body === undefined ? undefined : JSON.parse(String(init.body)) });
    const next = planned.shift();
    if (next === undefined) return new Promise<Response>(() => undefined);
    if (next instanceof Error) throw next;
    return next;
  }));
  return sent;
}

type EditorProps = Parameters<typeof DraftEditorView>[0];
type ActionsProps = Parameters<typeof DraftActionsView>[0];
function editor(actions: EditorProps['actions'] = ['save', 'test', 'propose', 'delete']) {
  hooks.slots ??= [];
  hooks.index = 0;
  return DraftEditor({ draft: draft(), title: 'Tool access', actions }).props as EditorProps;
}
function actions(list: ActionsProps['actions'] = ['test', 'propose', 'delete']) {
  hooks.slots ??= [];
  hooks.index = 0;
  return DraftActions({ draftId: DRAFT, title: 'Tool access', actions: list }).props as ActionsProps;
}
function rollback(n = 6) {
  hooks.slots ??= [];
  hooks.index = 0;
  return Rollback({ version: n }).props as Parameters<typeof RollbackView>[0];
}
const editorHtml = (props: EditorProps) => render(<DraftEditorView {...props} />);

test('the policies list shows drafts and versions with the current version on top', async () => {
  let reads = api();
  let html = await listPage();
  expect(reads).toEqual([...SESSION_READS, '/v1/policy/drafts']);
  expect(html).toContain(`<a href="/govern/policies/drafts/${DRAFT}">tool-access</a>`);
  expect(html).toContain('<span class="ag-badge-label">Draft</span>');
  expect(html).toContain('<td>Version 7</td>');
  expect(html).toContain('<span class="ag-badge-label">Passed</span>');
  expect(html).toContain('<td>You</td>');
  expect(html).toContain('<a class="ag-button ag-button-primary" href="/govern/policies/new">New draft</a>');
  expect(html).toContain('<a class="ag-rail-link" href="/govern/policies" aria-current="page">Drafts</a>');
  expect(html).toContain('<a class="ag-rail-link" href="/govern/policies?view=versions">Versions</a>');
  expect(html).toContain('<a class="ag-rail-link" href="/govern/policies/advisor">Advisor</a>');
  reads = api();
  await listPage({ state: 'proposed' });
  expect(reads).toEqual([...SESSION_READS, '/v1/policy/drafts?state=proposed']);
  reads = api();
  html = await listPage({ view: 'versions' });
  expect(reads).toEqual([...SESSION_READS, '/v1/policy/versions']);
  const order = ['>Version 7</a>', '>Version 8</a>', '>Version 6</a>'].map(text => html.indexOf(text));
  expect(order.every(index => index > 0)).toBe(true);
  expect(order).toEqual([...order].sort((a, b) => a - b));
  expect(html).toContain('<span class="ag-badge-label">In force</span>');
  api({ '/v1/policy/drafts': { body: { items: [draft(), { id: DRAFT }] } } });
  expect(await listPage()).toContain('Something went wrong');
  for (const caps of [AUDITOR, CHECKER]) {
    api({}, caps);
    html = await listPage();
    expect(html, caps[0]).not.toContain('New draft');
    expect(html.includes('href="/govern/policies/advisor"'), caps[0]).toBe(caps === AUDITOR);
  }
  api({}, CHECKER);
  expect(await listPage()).not.toContain('Advisor');
});

test('a policies address with an unknown view a cursor or a state on versions renders the bad-address state', async () => {
  const searches: Record<string, string | string[]>[] = [{ view: 'later' }, { view: 'advisor' }, { view: ['drafts', 'versions'] }, { view: 'versions', state: 'draft' },
    { cursor: 'abc' }, { state: 'Draft' }];
  for (const search of searches) {
    const reads = api();
    expect(await listPage(search), JSON.stringify(search)).toContain(BAD_ADDRESS);
    expect(reads, JSON.stringify(search)).toEqual(SESSION_READS);
  }
});

test('with agp.policy off the deep link renders not found and makes no read', async () => {
  for (const [name, open] of [['list', () => listPage()], ['draft', () => draftPage()], ['version', () => versionPage('7')], ['new', () => newPage()]] as const) {
    const reads = api({}, ADMIN, without('agp.policy'));
    const html = await open();
    expect(html, name).toContain('Not found');
    expect(reads, name).toEqual(SESSION_READS);
  }
  let reads = api({}, LEAD);
  expect(await listPage()).toContain('This needs the capability <code class="ag-code">agent.manage</code>');
  expect(reads).toEqual(SESSION_READS);
  reads = api({}, CHECKER);
  expect(await newPage()).toContain('This needs the capability <code class="ag-code">policy.draft</code>');
  expect(reads).toEqual(SESSION_READS);
  reads = api();
  expect(await draftPage('not-a-uuid')).toContain('Not found');
  expect(reads).toEqual(SESSION_READS);
});

test('an agent-owner can save and test but not propose', async () => {
  expect(draftActions(who(OWNER), draft())).toEqual(['save', 'test', 'delete']);
  expect(draftActions(who(OPERATOR), draft())).toEqual(['save', 'test', 'propose', 'delete']);
  expect(draftActions(who(['policy.propose', 'agent.manage']), draft())).toEqual([]);
  api({}, OWNER);
  const html = await draftPage();
  expect(html).toContain('>Save draft</button>');
  expect(html).toContain('>Test</button>');
  expect(html).toContain('>Delete draft</button>');
  expect(html).not.toContain('>Propose</button>');
  const sent = browser([Response.json(draft({ test_run: run() })), Response.json(draft({ test_run: run({ passed: false }) })), Response.json(draft({ revision: 4 }))]);
  expect(await testDraft(DRAFT, undefined, 'k1')).toEqual({ kind: 'tested', passed: true });
  expect(await testDraft(DRAFT, RUN, 'k2')).toEqual({ kind: 'tested', passed: false });
  expect(await saveDraft({ id: DRAFT, revision: 3 }, { tools: [] }, [], 'k3')).toEqual({ kind: 'saved', draft: draft({ revision: 4 }) });
  expect(sent).toEqual([
    { method: 'POST', path: `${DRAFT_PATH}/test`, key: 'k1', body: {} },
    { method: 'POST', path: `${DRAFT_PATH}/testruns`, key: 'k2', body: { source: 'run', run_id: RUN } },
    { method: 'PUT', path: DRAFT_PATH, key: 'k3', body: { revision: 3, overlay: { tools: [] }, test_cases: [] } },
  ]);
});

test('a change-approver and an auditor see drafts and versions read-only', async () => {
  for (const caps of [AUDITOR, CHECKER]) {
    expect(draftActions(who(caps), draft()), caps[0]).toEqual([]);
    let reads = api({}, caps);
    const html = await draftPage();
    expect(reads, caps[0]).toEqual([...SESSION_READS, DRAFT_PATH, '/v1/policy/templates/tool-access', `${DRAFT_PATH}/diff`]);
    expect(html, caps[0]).not.toContain('<textarea');
    expect(html, caps[0]).not.toContain('Save draft');
    expect(html, caps[0]).not.toContain('>Test</button>');
    expect(html, caps[0]).toContain('<pre class="ag-code ag-pre" aria-label="Settings">');
    reads = api({}, caps);
    expect(await versionPage('6'), caps[0]).not.toContain('Roll back to this version');
    expect(await listPage({ view: 'versions' }), caps[0]).toContain('>Version 6</a>');
  }
});

test('propose is hidden once the content changes after the last test run', async () => {
  expect(draftActions(who(OPERATOR), draft({ can_propose: false }))).toEqual(['save', 'test', 'delete']);
  api({}, OPERATOR);
  expect(await draftPage()).toContain('>Propose</button>');
  api({ [DRAFT_PATH]: { body: draft({ can_propose: false, test_run: run({ current: false }) }) } }, OPERATOR);
  const stale = await draftPage();
  expect(stale).not.toContain('>Propose</button>');
  expect(stale).toContain('<span class="ag-badge-label">Out of date</span>');
  const clean = initialEditor(draft());
  expect(isDirty(clean)).toBe(false);
  const props = { draft: draft(), title: 'Tool access', actions: ['save', 'test', 'propose', 'delete'] as const, onOverlay: () => undefined,
    onCases: () => undefined, onSave: async () => undefined };
  expect(editorHtml({ ...props, state: clean })).toContain('>Propose</button>');
  const edited = { ...clean, overlay: '{"tools": ["crm.write"]}' };
  expect(isDirty(edited)).toBe(true);
  const html = editorHtml({ ...props, state: edited });
  expect(html).not.toContain('>Propose</button>');
  expect(html).not.toContain('>Test</button>');
  expect(html).toContain(DIRTY_TEXT);
  expect(html).toContain('>Delete draft</button>');
});

test('a second save answered 409 keeps the text and offers reload', async () => {
  const sent = browser([failure(409, ['revision_conflict'])]);
  editor().onOverlay('{"tools": ["crm.write"]}');
  await editor().onSave();
  expect(sent).toHaveLength(1);
  expect(sent[0]).toMatchObject({ method: 'PUT', path: DRAFT_PATH, body: { revision: 3, overlay: { tools: ['crm.write'] } } });
  const props = editor();
  expect(props.state.result).toEqual({ kind: 'changed' });
  expect(props.state.overlay).toBe('{"tools": ["crm.write"]}');
  const html = editorHtml(props);
  expect(html).toContain(CHANGED_TEXT);
  expect(html).toContain(`<a href="/govern/policies/drafts/${DRAFT}">Reload</a>`);
  expect(html).toContain('{&quot;tools&quot;: [&quot;crm.write&quot;]}</textarea>');
  expect(hooks.refresh).toEqual([]);
});

test('a save after a test run sends the revision the server holds', async () => {
  const sent = browser([Response.json(draft({ revision: 5, overlay: { tools: ['crm.write'] } })), failure(409, ['revision_conflict'])]);
  hooks.slots = [];
  const view = (revision: number) => {
    hooks.index = 0;
    return DraftEditor({ draft: draft({ revision }), title: 'Tool access', actions: ['save', 'test', 'propose', 'delete'] }).props as EditorProps;
  };
  expect(view(3).state.saved.revision).toBe(3);
  view(4);
  expect(view(4).state.saved.revision).toBe(4);
  view(4).onOverlay('{"tools": ["crm.write"]}');
  await view(4).onSave();
  expect(sent).toHaveLength(1);
  expect(sent[0]).toMatchObject({ method: 'PUT', path: DRAFT_PATH, body: { revision: 4, overlay: { tools: ['crm.write'] } } });
  view(5);
  expect(view(5).state.result).toMatchObject({ kind: 'saved' });
  // A dirty editor keeps its text when the server's revision moves on, so another person's save still answers 409.
  view(5).onOverlay('{"tools": ["crm.delete"]}');
  expect(view(6).state.overlay).toBe('{"tools": ["crm.delete"]}');
  await view(6).onSave();
  expect(sent[1]).toMatchObject({ method: 'PUT', path: DRAFT_PATH, body: { revision: 5, overlay: { tools: ['crm.delete'] } } });
  expect(view(6).state.result).toEqual({ kind: 'changed' });
});

test('the saved notice stays through the refresh the save starts', async () => {
  browser([Response.json(draft({ revision: 4, overlay: { tools: ['crm.write'] } }))]);
  hooks.slots = [];
  const view = (revision: number, overrides: Partial<DraftView> = {}) => {
    hooks.index = 0;
    return DraftEditor({ draft: draft({ revision, ...overrides }), title: 'Tool access', actions: ['save', 'test', 'propose', 'delete'] }).props as EditorProps;
  };
  view(3).onOverlay('{"tools": ["crm.write"]}');
  await view(3).onSave();
  expect(hooks.refresh).toEqual([1]);
  // The answer causes a render before the refresh lands, while the page still holds revision 3.
  view(3);
  expect(view(3).state.result).toMatchObject({ kind: 'saved' });
  // The refresh brings the revision the save made.
  view(4, { overlay: { tools: ['crm.write'] } });
  const props = view(4, { overlay: { tools: ['crm.write'] } });
  expect(props.state.result).toMatchObject({ kind: 'saved' });
  expect(editorHtml(props)).toContain('Draft saved. Test it again before you propose it.');
});

test('a proposed draft keeps its proposed notice once it has no actions', () => {
  const view = (state: ActionsProps['state']) => render(<DraftActionsView {...actions([])} state={state} />);
  const proposed = view({ ...INITIAL_ACTIONS, notice: { action: 'propose', result: { kind: 'proposed', changeId: CHANGE } } });
  expect(proposed).toContain(PROPOSED_TEXT);
  expect(proposed).toContain(`<a href="/govern/change-requests/${CHANGE}">Open the change request</a>`);
  expect(proposed).not.toContain('>Test</button>');
  expect(proposed).not.toContain('>Propose</button>');
  expect(view({ ...INITIAL_ACTIONS, notice: { action: 'reopen', result: { kind: 'done' } } })).toContain(REOPENED_TEXT);
  expect(view(INITIAL_ACTIONS)).toBe('');
});

test('the draft actions keep their place whether or not the draft can be edited', () => {
  const lists: EditorProps['actions'][] = [['save', 'test', 'propose', 'delete'], ['reopen'], []];
  const places = lists.map(actions => {
    const section = DraftEditorView({ draft: draft(), title: 'Tool access', actions, state: initialEditor(draft()), onOverlay: () => undefined,
      onCases: () => undefined, onSave: async () => undefined });
    expect(section.type).toBe('section');
    const children = section.props.children as { type?: unknown }[];
    return children.findIndex(child => child?.type === DraftActions);
  });
  expect(places[0]).toBeGreaterThanOrEqual(0);
  expect(places).toEqual([places[0], places[0], places[0]]);
});

test('a save refused as no longer editable offers reload', async () => {
  browser([failure(412, ['draft_not_editable'])]);
  await editor().onSave();
  const props = editor();
  expect(props.state.result).toEqual({ kind: 'refused', reason: 'draft_not_editable' });
  const html = editorHtml(props);
  expect(html).toContain(STUDIO_TEXT.draft_not_editable);
  expect(html).toContain(`<a href="/govern/policies/drafts/${DRAFT}">Reload</a>`);
  expect(html).not.toContain('internal detail text');
});

test('a save answered 200 with a body that does not read asks to retry', async () => {
  browser([Response.json({ id: 'not-a-draft' })]);
  expect(await saveDraft({ id: DRAFT, revision: 3 }, {}, [], 'k1')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
});

test('a run ID that is not a UUID is refused before any request', async () => {
  const sent = browser([failure(404, ['run_not_found'])]);
  actions().onRunId('nope');
  await actions().onTest();
  expect(sent).toEqual([]);
  expect(actions().state.runIdProblem).toBe(true);
});

test('412 test_run_stale says to test again', async () => {
  browser([failure(412, ['test_run_stale']), failure(412, ['no_change'])]);
  const result = await proposeDraft(DRAFT, 'k1');
  expect(result).toEqual({ kind: 'refused', reason: 'test_run_stale' });
  const html = render(<ActionNoticeView draftId={DRAFT} notice={{ action: 'propose', result }} />);
  expect(html).toContain('The draft changed after its last test run. Test it again, then propose it.');
  expect(html).not.toContain('internal detail text');
  expect(await proposeDraft(DRAFT, 'k2')).toEqual({ kind: 'refused', reason: 'no_change' });
});

test('overlay_invalid lists its pointers under the overlay field', async () => {
  expect(pointerProblems(errorOutcome(400, { details: ['overlay_invalid', '/capabilities/0/max_risk', '/mode'] })))
    .toEqual({ field: 'overlay', pointers: ['/capabilities/0/max_risk', '/mode'] });
  expect(pointerProblems({ kind: 'field', fields: {}, reason: 'test_cases_invalid' })).toEqual({ field: 'test_cases', pointers: [] });
  expect(pointerProblems({ kind: 'conflict', reason: 'overlay_invalid' })).toBeNull();
  expect(pointerProblems({ kind: 'field', fields: {}, reason: 'unknown_template' })).toBeNull();
  browser([failure(400, ['overlay_invalid', '/capabilities/0/max_risk', '/mode']), failure(400, ['test_cases_invalid', '/test_cases/1/input'])]);
  await editor().onSave();
  let props = editor();
  expect(props.state.problems).toEqual({ overlay: ['/capabilities/0/max_risk', '/mode'] });
  let html = editorHtml(props);
  const at = (text: string) => html.indexOf(text);
  expect(at('<code class="ag-code">/capabilities/0/max_risk</code>')).toBeGreaterThan(at('id="draft-overlay"'));
  expect(at('<code class="ag-code">/capabilities/0/max_risk</code>')).toBeLessThan(at('id="draft-test_cases"'));
  expect(html).toContain(POINTER_PROBLEM_TEXT);
  expect(html).toContain('aria-describedby="draft-overlay-problem"');
  await editor().onSave();
  props = editor();
  expect(props.state.problems).toEqual({ test_cases: ['/test_cases/1/input'] });
  html = editorHtml(props);
  expect(html.indexOf('<code class="ag-code">/test_cases/1/input</code>')).toBeGreaterThan(html.indexOf('id="draft-test_cases"'));
});

test('malformed JSON is refused before any request', async () => {
  expect(parseJsonField('')).toEqual({ error: 'json' });
  expect(parseJsonField('{"tools": ')).toEqual({ error: 'json' });
  expect(parseJsonField('{"a": 1} x')).toEqual({ error: 'json' });
  expect(parseJsonField('[1]')).toEqual({ value: [1] });
  const sent = browser([]);
  editor().onOverlay('{"tools": ');
  editor().onCases('[');
  await editor().onSave();
  expect(sent).toEqual([]);
  const props = editor();
  expect(props.state.problems).toEqual({ overlay: 'json', test_cases: 'json' });
  expect(editorHtml(props)).toContain(JSON_PROBLEM_TEXT);
});

test('propose and rollback file once never retry and link to the change request', async () => {
  let sent = browser([new Error('offline'), new Error('offline'), Response.json({ id: DRAFT, state: 'proposed', change_request_id: CHANGE })]);
  actions().onAsk('propose');
  expect(render(<DraftActionsView {...actions()} />)).toContain('Propose this draft?');
  await actions().onConfirm();
  expect(sent, 'never retried').toHaveLength(1);
  expect(actions().state.notice).toEqual({ action: 'propose', result: { kind: 'failed', outcome: { kind: 'retry' } } });
  expect(render(<DraftActionsView {...actions()} />)).toContain(RETRY_TEXT);
  actions().onAsk('propose');
  await actions().onConfirm();
  actions().onAsk('propose');
  await actions().onConfirm();
  expect(sent).toHaveLength(3);
  expect(sent.every(item => item.method === 'POST' && item.path === `${DRAFT_PATH}/propose`)).toBe(true);
  expect(new Set(sent.map(item => item.key)).size, 'one key across the clicks').toBe(1);
  let html = render(<DraftActionsView {...actions()} />);
  expect(html).toContain(PROPOSED_TEXT);
  expect(html).toContain(`<a href="/govern/change-requests/${CHANGE}">Open the change request</a>`);
  expect(hooks.refresh).toHaveLength(1);
  hooks.slots = null;
  sent = browser([new Error('offline'), Response.json({ id: uuid(9), state: 'draft', change_request_id: CHANGE }, { status: 201 })]);
  rollback().onAsk();
  await rollback().onConfirm();
  expect(sent).toHaveLength(1);
  rollback().onAsk();
  await rollback().onConfirm();
  expect(sent.map(item => [item.method, item.path, item.body])).toEqual([['POST', '/v1/policy/versions/6/rollback', {}], ['POST', '/v1/policy/versions/6/rollback', {}]]);
  expect(sent[1]!.key).toBe(sent[0]!.key);
  html = render(<RollbackView {...rollback()} />);
  expect(html).toContain(ROLLBACK_TEXT);
  expect(html).toContain(`<a href="/govern/change-requests/${CHANGE}">Open the change request</a>`);
});

test('overlay text renders literally and is cut at 64 KiB with a note', async () => {
  api({ [DRAFT_PATH]: { body: draft({ overlay: { note: '<script>alert(1)</script>' } }) } }, AUDITOR);
  const html = await draftPage();
  expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  expect(html).not.toContain('<script>alert');
  const big = jsonText({ blob: 'x'.repeat(70_000) });
  expect(big.cut).toBe(true);
  expect(big.text).toHaveLength(65_536);
  expect(render(<JsonBlock value={{ blob: 'x'.repeat(70_000) }} label="Settings" />)).toContain(CUT_TEXT);
  expect(jsonText({ blob: 'x'.repeat(65_000) }).cut).toBe(false);
  expect(render(<JsonBlock value={{ tools: [] }} label="Settings" />)).not.toContain(CUT_TEXT);
});

test('a version diff with a bad against renders the bad-address state', async () => {
  for (const against of ['7', '8', '-1', '01', 'abc', '1.5', '', ['1', '2']]) {
    const reads = api();
    expect(await versionPage('7', { against }), String(against)).toContain(BAD_ADDRESS);
    expect(reads, String(against)).toEqual(SESSION_READS);
  }
  for (const n of ['0', '07', 'x', '-1']) {
    const reads = api();
    expect(await versionPage(n), n).toContain('Not found');
    expect(reads, n).toEqual(SESSION_READS);
  }
  let reads = api();
  await versionPage('7');
  expect(reads).toEqual([...SESSION_READS, '/v1/policy/versions/7', '/v1/policy/versions/6/diff/7']);
  reads = api();
  await versionPage('7', { against: '0' });
  expect(reads.at(-1)).toBe('/v1/policy/versions/0/diff/7');
  expect(againstOf(1, new URLSearchParams())).toBe(0);
  expect(againstOf(7, new URLSearchParams('against=6'))).toBe(6);
  expect(againstOf(7, new URLSearchParams('against=7'))).toBeNull();
});

test('an invalid signature shows its badge', async () => {
  api({ '/v1/policy/versions/7': { body: version(7, { signature_status: 'invalid' }) } });
  let html = await versionPage('7');
  expect(html).toContain('<span class="ag-badge ag-status-denied">');
  expect(html).toContain('Signature does not verify');
  api();
  html = await versionPage('7');
  expect(html).toContain('<span class="ag-badge ag-status-allowed">');
  expect(html).toContain('Signature verified');
  expect(html).not.toContain('Roll back to this version');
  api({ '/v1/policy/versions/7': { body: version(7, { overlay: undefined, overlay_unreadable: true, signature_status: 'invalid' }) } });
  expect(await versionPage('7')).toContain(UNREADABLE_TEXT);
  api();
  expect(await versionPage('6')).toContain('>Roll back to this version</button>');
  api({}, OWNER);
  expect(await versionPage('6')).not.toContain('Roll back to this version');
});

test('a new draft starts from a template the version in force an earlier version or a description', async () => {
  const form = { source: 'template' as const, templateId: 'tool-access', version: '', title: '', text: '' };
  expect(newDraftInput(form, ['tool-access'], [6])).toEqual({ input: { source: 'template', templateId: 'tool-access' } });
  expect(newDraftInput({ ...form, templateId: 'gone' }, ['tool-access'], [6])).toEqual({ problems: ['template'] });
  expect(newDraftInput({ ...form, source: 'version', version: '6' }, [], [6])).toEqual({ input: { source: 'version', version: 6 } });
  for (const text of ['7', '06', '', 'x']) expect(newDraftInput({ ...form, source: 'version', version: text }, [], [6]), text).toEqual({ problems: ['version'] });
  expect(newDraftInput({ ...form, source: 'document', title: ' ', text: '' }, [], [])).toEqual({ problems: ['title', 'text'] });
  expect(documentProblems('a'.repeat(120), 'x'.repeat(65_536))).toEqual([]);
  expect(documentProblems('a'.repeat(121), 'é'.repeat(32_769))).toEqual(['title', 'text']);
  const sent = browser([Response.json(draft(), { status: 201 }), Response.json(draft(), { status: 201 }), Response.json(draft(), { status: 201 }),
    Response.json(draft(), { status: 201 }), failure(412, ['no_published_version'])]);
  expect(await createDraft({ source: 'template', templateId: 'tool-access' }, 'k1')).toEqual({ kind: 'created', id: DRAFT });
  await createDraft({ source: 'current' }, 'k2');
  await createDraft({ source: 'version', version: 6 }, 'k3');
  await createDraft({ source: 'document', title: ' Payments ', text: 'Agents may read the CRM.' }, 'k4');
  expect(await createDraft({ source: 'current' }, 'k5')).toEqual({ kind: 'refused', reason: 'no_published_version' });
  expect(sent.slice(0, 4).map(item => [item.path, item.body])).toEqual([
    ['/v1/policy/drafts', { source: 'template', template_id: 'tool-access' }],
    ['/v1/policy/drafts', { source: 'current' }],
    ['/v1/policy/drafts', { source: 'version', version: 6 }],
    ['/v1/policy/drafts/from-document', { title: 'Payments', text: 'Agents may read the CRM.' }],
  ]);
  let reads = api();
  let html = await newPage();
  expect(reads).toEqual([...SESSION_READS, '/v1/policy/templates', '/v1/policy/versions', '/v1/policy/versions/current']);
  expect(html).toContain('<option value="current">The version in force (Version 7)</option>');
  expect(html).toContain('<option value="version">An earlier version</option>');
  expect(html).toContain('<option value="tool-access" selected="">Tool access</option>');
  reads = api({ '/v1/policy/versions': { body: { items: [] } }, '/v1/policy/versions/current': { body: { source: 'platform_default', version: null } } });
  html = await newPage();
  expect(html).not.toContain('value="current"');
  expect(html).not.toContain('value="version"');
  expect(sourcesOf({ current: 7, earlier: [6, 8] })).toEqual(['template', 'current', 'version', 'document']);
});

test('reopen shows only once the change request is closed and delete confirms first', async () => {
  const now = new Date('2026-12-31T12:00:00Z');
  expect(changeClosed(change('rejected'), now)).toBe(true);
  expect(changeClosed(change('expired'), now)).toBe(true);
  expect(changeClosed(change('approved', { execution_state: 'failed' }), now)).toBe(true);
  expect(changeClosed(change('approved', { decided_at: '2026-12-31T11:45:00Z' }), now)).toBe(true);
  expect(changeClosed(change('approved', { decided_at: '2026-12-31T11:46:00Z' }), now)).toBe(false);
  expect(changeClosed(change('approved', { execution_state: 'executed', decided_at: '2026-12-31T10:00:00Z' }), now)).toBe(false);
  expect(changeClosed(change('pending'), now)).toBe(false);
  const proposed = draft({ state: 'proposed', change_request_id: CHANGE, can_propose: false });
  expect(draftActions(who(OWNER), proposed, true)).toEqual(['reopen']);
  expect(draftActions(who(OPERATOR), proposed, false)).toEqual([]);
  expect(draftActions(who(AUDITOR), proposed, true)).toEqual([]);
  expect(draftActions(who(OPERATOR), draft({ state: 'published' }), true)).toEqual([]);
  let reads = api({ [DRAFT_PATH]: { body: proposed }, [`/v1/change-requests/${CHANGE}`]: { body: change('rejected') } }, OPERATOR);
  let html = await draftPage();
  expect(reads.at(-1)).toBe(`/v1/change-requests/${CHANGE}`);
  expect(html).toContain('>Reopen</button>');
  expect(html).toContain(`<a href="/govern/change-requests/${CHANGE}">Open the change request</a>`);
  reads = api({ [DRAFT_PATH]: { body: proposed } }, OPERATOR);
  expect(await draftPage()).not.toContain('>Reopen</button>');
  reads = api({ [DRAFT_PATH]: { body: proposed } }, OPERATOR, without('exec.temporal'));
  expect(await draftPage()).not.toContain('>Reopen</button>');
  expect(reads).not.toContain(`/v1/change-requests/${CHANGE}`);
  const sent = browser([new Response(null, { status: 204 })]);
  actions().onAsk('delete');
  html = render(<DraftActionsView {...actions()} />);
  expect(html).toContain('Delete this draft?');
  expect(sent).toEqual([]);
  await actions().onConfirm();
  expect(sent.map(item => [item.method, item.path, item.body])).toEqual([['DELETE', DRAFT_PATH, undefined]]);
  expect(hooks.push).toEqual(['/govern/policies']);
});

test('studio refusals and publish failures have fixed copy', () => {
  expect(Object.keys(STUDIO_TEXT)).toEqual(['revision_conflict', 'unknown_template', 'overlay_invalid', 'test_cases_invalid', 'draft_not_editable',
    'too_many_drafts', 'no_published_version', 'test_run_missing', 'test_run_stale', 'test_run_failed', 'policy_test_busy', 'policy_sandbox_unavailable',
    'policy_signing_unavailable', 'change_requests_unavailable', 'draft_not_proposed', 'change_request_pending', 'no_change', 'current_version_unverified',
    'source_version_unverified', 'human_principal_required', 'conflicting_roles', 'document_invalid', 'document_too_large', 'policy_model_unavailable',
    'run_not_found', 'run_too_large']);
  for (const [reason, text] of Object.entries(STUDIO_TEXT)) expect(text, reason).toMatch(/^[A-Z][^_<>]*\.$/);
  for (const reason of ['later_reason', 'constructor', '__proto__']) expect(studioText(reason), reason).toBeNull();
  expect(publishFailureText('change_rejected')).toBe('Its change request was rejected.');
  expect(publishFailureText('base_changed')).toBe('Another version was published after it was proposed. Test it again and propose it again.');
  for (const reason of ['later_reason', 'toString']) expect(publishFailureText(reason), reason).toBe(PUBLISH_FAILURE_FALLBACK);
  const forbidden = render(<ActionNoticeView draftId={DRAFT} notice={{ action: 'test', result: { kind: 'failed', outcome: { kind: 'forbidden' } } }} />);
  expect(forbidden).toContain('This needs the capability <code class="ag-code">policy.draft</code>');
  const roles = render(<ActionNoticeView draftId={DRAFT} notice={{ action: 'propose', result: { kind: 'refused', reason: 'conflicting_roles' } }} />);
  expect(roles).toContain(STUDIO_TEXT.conflicting_roles);
  expect(render(<DraftActionsView {...actions()} state={{ ...INITIAL_ACTIONS, runIdProblem: true }} />)).toContain('Enter the ID of an agent run, or leave it empty.');
});

test('a clean editor takes the change another person saved after its own save', async () => {
  browser([Response.json(draft({ revision: 4, overlay: { tools: ['crm.write'] } }))]);
  hooks.slots = [];
  const view = (revision: number, tools: string[]) => {
    hooks.index = 0;
    return DraftEditor({ draft: draft({ revision, overlay: { tools } }), title: 'Tool access', actions: ['save', 'test'] }).props as EditorProps;
  };
  view(3, ['crm.read']).onOverlay('{"tools": ["crm.write"]}');
  await view(3, ['crm.read']).onSave();
  view(4, ['crm.write']);
  view(4, ['crm.write']);
  view(5, ['crm.delete']);
  const props = view(5, ['crm.delete']);
  expect(JSON.parse(props.state.overlay)).toEqual({ tools: ['crm.delete'] });
  expect(props.state.result, 'the saved notice was about revision 4').toBeNull();
});
