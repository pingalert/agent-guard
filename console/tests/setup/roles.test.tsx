import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ChangeRequestPage from '../../app/(console)/govern/change-requests/[id]/page';
import ChangeRequestsPage from '../../app/(console)/govern/change-requests/page';
import RolesPage from '../../app/(console)/setup/roles/page';
import { MappingEditor, MappingEditorView, MappingTable, SETUP_ADMIN_NOTE } from '../../areas/setup/MappingEditor';
import {
  type EditorState, type MappingDocument, type Role, STALE_TEXT, afterSave, documentOf, draftFrom, edited, historyCursor, mappingDiff,
  mappingProblems, saveMapping, saveMode,
} from '../../areas/setup/roles';
import { reasonText } from '../../lib/api/reasons';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined }) }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const at = '2026-12-01T10:00:00Z';
const ADMIN = ['agent.manage', 'audit.read', 'directory.read', 'entitlement.manage', 'session.manage'];
const ALL_PACKS = ['agp.core', 'agp.identity', 'exec.temporal'];
const noop = () => undefined;

function person(bootstrapAdmin: boolean, capabilities = ADMIN) {
  return { principalId: 'me', tenantId: 't', role: 'admin', displayName: 'Person', capabilities, bootstrapAdmin, groups: [],
    idleExpiresAt: at, absoluteExpiresAt: at };
}

function doc(groups: Record<string, Role>, precedence: Role[] = []): MappingDocument {
  return { groups, precedence };
}

const OK = doc({ admins: 'admin', approvers: 'change-approver' });

type Call = { method: string; path: string; body: unknown };

/**
 * The control API as the page and the editor see it. `status` answers a path with that status and `details`;
 * `bodies` replaces the body for a path.
 */
function api(opts: {
  bootstrap?: boolean; packs?: string[]; source?: string; open?: boolean;
  status?: Record<string, [number, string[]?]>; reject?: boolean; bodies?: Record<string, unknown>;
} = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  const bodies: Record<string, unknown> = {
    '/auth/session': { principal_id: 'me', tenant_id: 't', role: 'admin', display_name: 'Person', capabilities: ADMIN,
      bootstrap_admin: opts.bootstrap ?? false, idle_expires_at: at, absolute_expires_at: at },
    '/api/v1/packs': { packs: (opts.packs ?? ALL_PACKS).map(pack_id => ({ pack_id, enabled: true })) },
    '/v1/identity/role-mapping': { revision: 3, document: { groups: { admins: 'admin', approvers: 'change-approver', '<b>ops</b>': 'operator' }, precedence: ['admin'] },
      digest: 'd', source: opts.source ?? 'setup', change_id: null, created_by: 'p-writer', created_at: at, bootstrap_admin_group: 'platform-admins' },
    '/v1/identity/role-mapping/history': { items: [
      { revision: 3, document: { groups: { admins: 'admin' }, precedence: [] }, digest: 'd', source: 'setup', change_id: null, created_by: 'p-writer', created_at: at },
      { revision: 2, document: { groups: {}, precedence: [] }, digest: 'd', source: 'change_request', change_id: 'c-applied', created_by: 'p-checker', created_at: at },
    ], next_cursor: '2' },
    '/v1/setup': { open: opts.open ?? true, steps: {} },
    '/v1/change-requests': { items: [{ id: 'c-pending', kind: 'role_mapping', subject: 'role_mapping', state: 'pending', maker_principal_id: 'other', created_at: at,
      expires_at: at, approver_principal_ids: [], approvals_required: 1,
      payload: { document: { groups: { admins: 'admin', approvers: 'change-approver', auditors: 'auditor' }, precedence: ['admin'] }, base_revision: 3 } }] },
    '/v1/principals': { items: [{ principal_id: 'g1', display_name: 'sre-team' }, { principal_id: 'g2', display_name: '' }], next_cursor: null },
    '/v1/setup/role-mapping': { revision: 4, digest: 'd', setup: {} },
    '/v1/change-requests#POST': { id: 'c-new', state: 'pending' },
    ...opts.bodies,
  };
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, body: init.body === undefined ? undefined : JSON.parse(String(init.body)) });
    if (opts.reject && method !== 'GET') throw new TypeError('network down');
    const answer = opts.status?.[pathname];
    if (answer) return Response.json({ code: 'X', message: 'internal detail text', request_id: '', details: answer[1] ?? [] }, { status: answer[0] });
    return Response.json(bodies[method === 'POST' ? `${pathname}#POST` : pathname] ?? bodies[pathname]);
  });
  return calls;
}

async function page(query: Record<string, string | string[]> = {}) {
  return render(await RolesPage({ searchParams: Promise.resolve(query) }));
}

function view(state: EditorState, mode: 'setup' | 'change_request' = 'setup', confirming = false) {
  return render(<MappingEditorView mode={mode} base={{ revision: 3, document: OK }} bootstrapGroup="platform-admins"
    groupSuggestions={[]} state={state} confirming={confirming} onState={noop} onSave={noop} onConfirm={noop} onCancel={noop} onReload={noop} />);
}

test('the setup editor explains the admin group and lets the bootstrap note wrap', () => {
  const cell = '<td class="ag-cell-wrap">Always admin, set at install</td>';
  const setup = view(draftFrom(OK), 'setup');
  expect(setup).toContain(`<p class="ag-field-hint">${SETUP_ADMIN_NOTE}</p>`);
  expect(setup).toContain(cell);
  expect(view(draftFrom(OK), 'change_request')).not.toContain(SETUP_ADMIN_NOTE);
  expect(render(<MappingEditor mode="setup" base={{ revision: 3, document: OK }} bootstrapGroup={null} groupSuggestions={[]} />)).not.toContain(SETUP_ADMIN_NOTE);
  expect(render(<MappingTable document={OK} bootstrapGroup="admin" caption="Groups" />)).toContain(cell);
});

test('the history By column wraps so the table fits', async () => {
  api();
  expect(await page()).toContain('<td class="ag-cell-wrap"><span class="ag-copyable"><code class="ag-code">p-writer</code>');
});

test('the role order puts each role in its own fixed-width name', () => {
  const html = view(draftFrom(doc(OK.groups, ['admin', 'change-approver'])));
  expect(html).toContain('<li><span class="ag-order-role">admin</span> <button');
  expect(html).toContain('<span class="ag-order-role">change-approver</span>');
});

const RELOAD = '>Reload the latest mapping</button>';

/** Two short groups and 60 groups of 256-byte names: 16384 payload bytes at revision 1 with two quotes in the names. */
function big(special: string): Record<string, Role> {
  const groups: Record<string, Role> = { admins: 'admin', approvers: 'change-approver' };
  for (let i = 0; i < 60; i += 1) {
    const name = 'g' + String(i).padStart(2, '0') + 'x'.repeat(253);
    groups[i < special.length ? name.slice(0, -1) + special[i] : name] = 'auditor';
  }
  return groups;
}

test('mappingProblems mirrors the API rules', () => {
  const many = (n: number) => Object.fromEntries([...Array(n).keys()].map(i => [`g${i}`, i === 0 ? 'admin' : i === 1 ? 'change-approver' : 'auditor'])) as Record<string, Role>;
  const rows: [string, MappingDocument, string | null, 'setup' | 'change_request', number, string[]][] = [
    ['valid', OK, 'platform-admins', 'setup', 1, []],
    ['no admin in setup, even with a bootstrap group', doc({ approvers: 'change-approver' }), 'platform-admins', 'setup', 1, ['no_admin']],
    ['no admin in a change request with a bootstrap group', doc({ approvers: 'change-approver' }), 'platform-admins', 'change_request', 1, []],
    ['no admin in a change request without a bootstrap group', doc({ approvers: 'change-approver' }), null, 'change_request', 1, ['no_admin']],
    ['no checker', doc({ admins: 'admin' }), null, 'change_request', 1, ['no_checker']],
    ['bootstrap group mapped', doc({ ...OK.groups, 'platform-admins': 'admin' }), 'platform-admins', 'setup', 1, ['bootstrap_group']],
    ['200 groups', doc(many(200)), null, 'setup', 1, []],
    ['201 groups', doc(many(201)), null, 'setup', 1, ['too_many']],
    ['blank group', doc({ ...OK.groups, '   ': 'auditor' }), null, 'setup', 1, ['empty_group']],
    ['256-byte group', doc({ ...OK.groups, ['x'.repeat(256)]: 'auditor' }), null, 'setup', 1, []],
    ['257-byte group', doc({ ...OK.groups, ['x'.repeat(257)]: 'auditor' }), null, 'setup', 1, ['group_too_long']],
    ['256 bytes in 128 characters', doc({ ...OK.groups, ['é'.repeat(128)]: 'auditor' }), null, 'setup', 1, []],
    ['258 bytes in 129 characters', doc({ ...OK.groups, ['é'.repeat(129)]: 'auditor' }), null, 'setup', 1, ['group_too_long']],
    ['control character', doc({ ...OK.groups, 'ops\u0007': 'auditor' }), null, 'setup', 1, ['group_invalid']],
    ['repeated precedence', doc(OK.groups, ['admin', 'operator', 'admin']), null, 'setup', 1, ['duplicate_precedence']],
    ['payload of exactly 16384 bytes', doc(big('""'), ['admin']), null, 'setup', 1, []],
    ['payload of 16385 bytes', doc(big('""\\'), ['admin']), null, 'setup', 1, ['too_large']],
    ['the revision counts toward the payload', doc(big('""'), ['admin']), null, 'setup', 10, ['too_large']],
  ];
  for (const [name, input, bootstrap, mode, revision, want] of rows) {
    expect(mappingProblems(input, bootstrap, { mode, revision }).sort(), name).toEqual(want.sort());
  }
  expect(mappingProblems(doc({ approvers: 'change-approver' }), 'platform-admins'), 'the default mode is setup').toEqual(['no_admin']);
  expect(mappingProblems(doc({}), null).sort()).toEqual(['no_admin', 'no_checker']);
});

test('mappingDiff lists added, removed and changed groups', () => {
  const base = doc({ admins: 'admin', ops: 'operator', old: 'auditor' }, ['admin', 'operator']);
  const next = doc({ admins: 'admin', ops: 'reviewer', zeta: 'auditor', alpha: 'agent-owner' }, ['admin', 'operator']);
  expect(mappingDiff(base, next)).toEqual({
    added: [['alpha', 'agent-owner'], ['zeta', 'auditor']], removed: [['old', 'auditor']], changed: [['ops', 'operator', 'reviewer']],
    precedenceChanged: false,
  });
  expect(mappingDiff(base, doc(base.groups, ['operator', 'admin'])).precedenceChanged).toBe(true);
  expect(mappingDiff(base, doc(base.groups, ['admin'])).precedenceChanged).toBe(true);
  expect(mappingDiff(null, doc({ admins: 'admin' }, ['admin']))).toEqual({ added: [['admins', 'admin']], removed: [], changed: [], precedenceChanged: true });
  expect(mappingDiff(base, base)).toEqual({ added: [], removed: [], changed: [], precedenceChanged: false });
});

test('saveMode is setup only for a bootstrap admin while setup is open', async () => {
  expect(saveMode(person(true), { open: true })).toBe('setup');
  expect(saveMode(person(true), { open: false })).toBe('change_request');
  expect(saveMode(person(true), null)).toBe('change_request');
  expect(saveMode(person(false), { open: true })).toBe('change_request');
  let calls = api({ bootstrap: true });
  let html = await page();
  expect(html).toContain('>Save mapping</button>');
  expect(html).toContain('While setup is open you can save the mapping alone.');
  expect(calls.map(call => call.path)).toContain('/v1/setup');
  api({ bootstrap: true, source: 'change_request' });
  expect(await page(), 'an approved change request closes the setup save').toContain('>Propose change</button>');
  api({ bootstrap: true, open: false });
  expect(await page(), 'setup finished').toContain('>Propose change</button>');
  api({ bootstrap: true, status: { '/v1/setup': [503] } });
  expect(await page(), 'setup unreadable').toContain('>Propose change</button>');
  calls = api({ bootstrap: false });
  html = await page();
  expect(html).toContain('>Propose change</button>');
  expect(html).not.toContain('Save mapping');
  expect(calls.map(call => call.path)).not.toContain('/v1/setup');
});

test('a stale save keeps the draft and offers reload', async () => {
  const draft: MappingDocument = doc({ admins: 'admin', approvers: 'change-approver', 'my-new-group': 'auditor' }, ['admin']);
  let calls = api({ status: { '/v1/setup/role-mapping': [409, ['role_mapping_conflict']] } });
  expect(await saveMapping('setup', draft, 3)).toEqual({ kind: 'stale' });
  expect(calls).toHaveLength(1);
  expect(calls[0]).toMatchObject({ method: 'PUT', path: '/v1/setup/role-mapping', body: { document: draft, base_revision: 3 } });
  calls = api({ status: { '/v1/change-requests': [412, ['role_mapping_not_applicable']] } });
  expect(await saveMapping('change_request', draft, 3)).toEqual({ kind: 'stale' });
  expect(calls).toEqual([{ method: 'POST', path: '/v1/change-requests', body: { kind: 'role_mapping', payload: { document: draft, base_revision: 3 } } }]);
  const before = draftFrom(draft);
  const after = afterSave(before, { kind: 'stale' });
  expect(after.rows).toEqual(before.rows);
  expect(after.precedence).toEqual(['admin']);
  expect(after.status).toEqual({ kind: 'stale' });
  const html = view(after);
  expect(html).toContain('value="my-new-group"');
  expect(html).toContain(STALE_TEXT);
  expect(html).toContain(RELOAD);
  expect(html).not.toContain('internal detail text');
  for (const reason of ['setup_finished', 'setup_superseded']) {
    const closed = view(afterSave(before, { kind: 'refused', reason }));
    expect(closed, reason).toContain(reasonText(reason));
    expect(closed, reason).toContain(RELOAD);
    expect(closed, reason).toContain('value="my-new-group"');
  }
  const conflict = view(afterSave(before, { kind: 'failed', outcome: { kind: 'conflict', reason: 'something_new' } }));
  expect(conflict, 'an unknown conflict').toContain(RELOAD);
  expect(conflict).not.toContain('href="/setup/roles"');
  expect(view(afterSave(before, { kind: 'refused', reason: 'role_mapping_no_admin' })), 'a refusal a reload cannot fix').not.toContain(RELOAD);
});

test('412 role_mapping_no_admin shows its fixed copy', async () => {
  api({ status: { '/v1/setup/role-mapping': [412, ['role_mapping_no_admin']] } });
  const result = await saveMapping('setup', OK, 3);
  expect(result).toEqual({ kind: 'refused', reason: 'role_mapping_no_admin' });
  const html = view(afterSave(draftFrom(OK), result));
  expect(html).toContain(reasonText('role_mapping_no_admin'));
  expect(html).not.toContain('internal detail text');
  api({ status: { '/v1/setup/role-mapping': [409, ['setup_superseded']] } });
  expect(await saveMapping('setup', OK, 3)).toEqual({ kind: 'refused', reason: 'setup_superseded' });
  api({ status: { '/v1/setup/role-mapping': [400, ['role_mapping_too_large']] } });
  expect(await saveMapping('setup', OK, 3)).toEqual({ kind: 'refused', reason: 'role_mapping_too_large' });
  api({ status: { '/v1/setup/role-mapping': [409, ['something_new']] } });
  expect(await saveMapping('setup', OK, 3)).toEqual({ kind: 'failed', outcome: { kind: 'conflict', reason: 'something_new' } });
  api();
  expect(await saveMapping('setup', OK, 3)).toEqual({ kind: 'saved', revision: 4 });
  expect(await saveMapping('change_request', OK, 3)).toEqual({ kind: 'proposed', changeId: 'c-new' });
});

test('the bootstrap group row cannot be edited', () => {
  const html = render(<MappingEditor mode="setup" base={{ revision: 3, document: OK }} bootstrapGroup="platform-admins" groupSuggestions={['sre-team']} />);
  expect(html).toContain('<tr><td>platform-admins</td><td>admin</td><td class="ag-cell-wrap">Always admin, set at install</td></tr>');
  expect(html).not.toContain('value="platform-admins"');
  expect(html.match(/>Remove<\/button>/g)).toHaveLength(2);
  expect(html).toContain('value="admins"');
  expect(html).toContain('<option value="sre-team">');
  expect(html).not.toContain('style=');
  const mapped = view(draftFrom(doc({ ...OK.groups, 'platform-admins': 'admin' })));
  expect(mapped).toContain('The bootstrap admin group is always admin and cannot be mapped.');
  expect(mapped).toMatch(/<button type="button" class="ag-button ag-button-primary" disabled="">Save mapping<\/button>/);
  const disabled = '<button type="button" class="ag-button ag-button-primary" disabled="">';
  const draft = draftFrom(OK);
  const twice = view({ ...draft, rows: [...draft.rows, { group: 'admins', role: 'auditor' }] });
  expect(twice, 'a group named twice is a problem').toContain('Each group can appear only once.');
  expect(twice, 'a group named twice blocks the save').toContain(`${disabled}Save mapping</button>`);
  const noAdmin = draftFrom(doc({ approvers: 'change-approver' }));
  expect(view(noAdmin, 'setup'), 'the setup save needs an admin group').toContain('Map at least one group to admin.');
  const proposal = view(noAdmin, 'change_request');
  expect(proposal, 'a change request beside a bootstrap group needs none').not.toContain('Map at least one group to admin.');
  expect(proposal).toContain('<button type="button" class="ag-button ag-button-primary">Propose change</button>');
  expect(view(draft), 'an unchanged draft cannot be saved').toContain(`${disabled}Save mapping</button>`);
});

test('a change request is not retried after a network error', async () => {
  const calls = api({ reject: true });
  expect(await saveMapping('change_request', OK, 3)).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  expect(calls).toHaveLength(1);
  const failed = view(afterSave(draftFrom(OK), { kind: 'failed', outcome: { kind: 'retry' } }), 'change_request');
  expect(failed).toContain('Something went wrong');
  expect(failed).toContain('value="admins"');
  expect(failed, 'a page load would drop the draft').not.toContain('href="/setup/roles"');
  expect(failed).not.toContain(RELOAD);
});

test('propose is hidden without agp.identity and exec.temporal', async () => {
  for (const packs of [['agp.core', 'agp.identity'], ['agp.core', 'exec.temporal']]) {
    const calls = api({ packs });
    const html = await page();
    expect(html).not.toContain('Propose change');
    expect(html).not.toContain('<input');
    expect(html).toContain('the packs agp.identity and exec.temporal must both be on');
    expect(html).toContain('<td>approvers</td><td>change-approver</td>');
    expect(calls.map(call => call.path)).not.toContain('/v1/change-requests?state=pending&kind=role_mapping');
  }
  const calls = api();
  const html = await page();
  expect(html).toContain('>Propose change</button>');
  expect(calls.map(call => call.path)).toContain('/v1/change-requests?state=pending&kind=role_mapping');
  expect(html).toContain('1 added, 1 removed, 0 changed, based on revision 3');
  expect(html).toContain('href="/govern/change-requests/c-pending"');
});

test('a bad history cursor renders the bad-address state', async () => {
  expect(historyCursor(new URLSearchParams('cursor=12'))).toEqual({ cursor: '12', invalid: false });
  expect(historyCursor(new URLSearchParams('cursor='))).toEqual({ invalid: false });
  for (const bad of ['cursor=0', 'cursor=012', 'cursor=-1', 'cursor=1e3', 'cursor=12345678901234567890', 'cursor=1&cursor=2']) {
    expect(historyCursor(new URLSearchParams(bad)), bad).toEqual({ invalid: true });
  }
  let calls = api();
  const html = await page({ cursor: '01' });
  expect(html).toContain('This list address is not valid');
  expect(calls.some(call => call.path.startsWith('/v1/identity/role-mapping/history'))).toBe(false);
  calls = api();
  await page({ cursor: '7' });
  expect(calls.map(call => call.path)).toContain('/v1/identity/role-mapping/history?cursor=7');
});

test('the roles page shows the mapping, its source and history', async () => {
  const calls = api();
  const html = await page();
  expect(calls.map(call => call.path)).toContain('/v1/principals?kind=group&limit=200');
  expect(html).toContain('Revision 3: Saved during setup');
  expect(html).toContain('value="&lt;b&gt;ops&lt;/b&gt;"');
  expect(html).not.toContain('<b>ops</b>');
  expect(html).toContain('<option value="sre-team">');
  expect(html, 'a group without a display name is no suggestion').not.toContain('<option value=""></option>');
  expect(html).toContain('Approved change request');
  expect(html).toContain('href="/govern/change-requests/c-applied"');
  expect(html).toContain('href="/setup/roles?cursor=2"');
  expect(html).not.toContain('style=');
  vi.stubGlobal('fetch', async (url: string) => Response.json(new URL(url).pathname === '/auth/session'
    ? { principal_id: 'me', tenant_id: 't', role: 'operator', display_name: 'P', capabilities: ['agent.manage'], idle_expires_at: at, absolute_expires_at: at }
    : {}));
  expect(await page()).toContain('<code class="ag-code">entitlement.manage</code>');
});

test('a stored mapping that does not read shows no editor', async () => {
  const unknownRole = { revision: 3, document: { groups: { admins: 'admin', future: 'role-from-a-later-api' }, precedence: [] },
    digest: 'd', source: 'setup', change_id: null, created_by: 'p-writer', created_at: at, bootstrap_admin_group: 'platform-admins' };
  api({ bootstrap: true, bodies: { '/v1/identity/role-mapping': unknownRole } });
  const html = await page();
  expect(html).toContain('Something went wrong');
  expect(html, 'no save is offered, so no word of saving').not.toContain('save the mapping alone');
  expect(html).not.toContain('<input');
  expect(html).not.toContain('Save mapping');
  expect(html).not.toContain('Propose change');
  expect(html).toContain('based on revision 3');
  expect(html, 'no diff against a mapping that was not read').not.toContain('added');
});

test('saving opens the confirm dialog with the diff summary', () => {
  const draft = draftFrom(doc({ ...OK.groups, auditors: 'auditor' }));
  expect(view(draft)).not.toContain('role="dialog"');
  const html = view(draft, 'setup', true);
  expect(html).toContain('role="dialog"');
  expect(html).toContain('Save this role mapping?');
  expect(html).toMatch(/Changes(<!-- -->)? <strong>1 added, 0 removed, 0 changed<\/strong>/);
  expect(view(draft, 'change_request', true)).toContain('Propose this role mapping change?');
});

test('a proposed change is not filed twice from the same draft', () => {
  const draft = draftFrom(doc({ ...OK.groups, auditors: 'auditor' }));
  const enabled = '<button type="button" class="ag-button ag-button-primary">Propose change</button>';
  expect(view(draft, 'change_request')).toContain(enabled);
  const filed = afterSave(draft, { kind: 'proposed', changeId: 'c-new' });
  const html = view(filed, 'change_request');
  expect(html).toContain('<button type="button" class="ag-button ag-button-primary" disabled="">Propose change</button>');
  expect(html).toContain('href="/govern/change-requests/c-new"');
  const again = edited(filed, { rows: [...filed.rows, { group: 'more', role: 'operator' }] });
  expect(again.status).toEqual({ kind: 'editing' });
  expect(view(again, 'change_request')).toContain(enabled);
  expect(edited(afterSave(draft, { kind: 'stale' }), { precedence: [] }).status, 'an edit keeps other notices').toEqual({ kind: 'stale' });
});

test('hostile API values render as text and never crash the page', async () => {
  const odd = { id: 'c-odd', kind: '__proto__', subject: '__proto__', state: '__proto__', maker_principal_id: 'other', created_at: at, expires_at: at, approver_principal_ids: [], approvals_required: 1, payload: {} };
  const one = { id: 'c-odd', kind: 'role_mapping', state: '__proto__', execution_state: 'waiting', maker_principal_id: 'other',
    maker_role: 'admin', checker_principal_id: null, created_at: at, expires_at: at, decided_at: null, executed_at: null,
    subject: 'role_mapping', approver_principal_ids: [], approvals_required: 1,
    payload: { document: { groups: { admins: 'admin' }, precedence: [] }, base_revision: 2 } };
  api({ bodies: {
    '/v1/identity/role-mapping': { revision: 3, document: { groups: { admins: 'admin', approvers: 'change-approver' }, precedence: [] },
      source: '__proto__', change_id: null, created_by: 'p-writer', created_at: at },
    '/v1/identity/role-mapping/history': { items: [{ revision: 2, document: null, source: '__proto__', change_id: null, created_by: null, created_at: at }], next_cursor: null },
    '/v1/principals': {},
    '/v1/change-requests': { items: [odd] },
    '/v1/change-requests/c-odd': one,
  } });
  const roles = page();
  await expect(roles).resolves.toContain('Revision 3: Unknown source');
  const html = await roles;
  expect(html, 'no locked row without a bootstrap group').not.toContain('Always admin, set at install');
  expect(html).toContain('__proto__');
  expect(html).toContain('value="admins"');
  const listed = (async () => render(await ChangeRequestsPage({ searchParams: Promise.resolve({}) })))();
  await expect(listed).resolves.toContain('>__proto__</a>');
  const shown = (async () => render(await ChangeRequestPage({ params: Promise.resolve({ id: 'c-odd' }) })))();
  await expect(shown).resolves.toContain('__proto__');
  api({ bodies: { '/v1/change-requests/c-odd': { ...one, state: 'approved', execution_state: '__proto__' } } });
  const approved = (async () => render(await ChangeRequestPage({ params: Promise.resolve({ id: 'c-odd' }) })))();
  await expect(approved).resolves.toContain('__proto__');
  const sent = api();
  const hostile = JSON.parse('{"groups":{"__proto__":"auditor","admins":"admin","approvers":"change-approver"},"precedence":[]}') as MappingDocument;
  await saveMapping('change_request', documentOf(draftFrom(hostile)), 3);
  const body = sent[0].body as { payload: { document: MappingDocument } };
  expect(Object.keys(body.payload.document.groups).sort(), 'every group is sent').toEqual(['__proto__', 'admins', 'approvers']);
});

test('the mapping editor says why its button is off', () => {
  const changed = draftFrom(doc({ ...OK.groups, extra: 'operator' }));
  const broken = draftFrom(doc({ '': 'operator' }));
  const button = (html: string, label: string) => new RegExp(`<button[^>]*>${label}</button>`).exec(html)![0];
  for (const [mode, label, idle] of [['setup', 'Save mapping', 'Nothing to save yet'], ['change_request', 'Propose change', 'Nothing to propose yet']] as const) {
    const same = view(draftFrom(OK), mode);
    expect(button(same, label)).toContain('disabled');
    expect(same).toContain(`<p class="ag-field-hint">${idle}: this is the current mapping.</p>`);
    const wrong = view(broken, mode);
    expect(button(wrong, label)).toContain('disabled');
    expect(wrong).toContain(`<p class="ag-field-hint">${label} is off until the problems above are fixed.</p>`);
    const ready = view(changed, mode);
    expect(button(ready, label)).not.toContain('disabled');
    expect(ready).not.toContain(idle);
    expect(ready).not.toContain('is off until');
  }
});
