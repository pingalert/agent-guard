import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import ChangeRequestPage from '../../app/(console)/govern/change-requests/[id]/page';
import ChangeRequestsPage from '../../app/(console)/govern/change-requests/page';
import { nameIn, readNames } from '../../areas/govern/names';
import { readReview, same, staleText, wholeJson } from '../../areas/govern/ReviewPanel';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined }) }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const at = '2026-12-01T10:00:00Z';
const FUTURE = '2999-01-01T00:00:00Z';
const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const [ID, ME, MAKER, SECOND, AGENT, KILL] = [1, 2, 3, 4, 5, 6].map(uuid);
const CHECKER = ['change_request.decide'];

const DEFINITION = { name: 'crm_update', description: 'Update a record.', inputSchema: { type: 'object' } };
const PIN = { server: 'crm', name: 'crm_update', digest: `sha256:${'d'.repeat(64)}`, definition: DEFINITION,
  injection: { score: 0, signals: [] as string[], flagged: false }, quarantined_at: null as string | null };
const VERSION = { base_risk: 'high', reversibility: 'compensable', classification: 'pending_classification' };
const CLASS_REVIEW = { version: VERSION, previous: { tool_version: 1, base_risk: 'low', reversibility: 'compensable' }, mcp: PIN };
const CLASSIFICATION = { kind: 'tool_classification', subject: 'tool:crm.update@2',
  payload: { tool_name: 'crm.update', tool_version: 2, base_risk: 'high', reversibility: 'compensable' }, review: CLASS_REVIEW };
const FACTS = { output_classification: 'internal', reads_private_data: false, ingests_untrusted_content: false, external_egress: true, output_schema: null };
const ATTRIBUTES = { kind: 'tool_attributes', subject: 'tool:crm.update@2',
  payload: { tool_name: 'crm.update', tool_version: 2, ...FACTS, output_classification: 'confidential', base_revision: 5 }, review: { current: { ...FACTS, revision: 5 } } };
const TERMS = { issuer: 'https://idp.example.com', audience: 'tool-gw:t', jwks_uri: 'https://idp.example.com/jwks', agent_claim: 'sub',
  max_lifetime_seconds: 900, subjects: { 'svc-a': AGENT } };
const ISSUER = { kind: 'trusted_issuer', subject: 'trusted-issuer:partner',
  payload: { action: 'put', name: 'partner', ...TERMS, max_lifetime_seconds: 600, base_revision: 3 }, review: { current: { name: 'partner', ...TERMS, revision: 3 } } };

function change(overrides: Record<string, unknown> = {}) {
  return { id: ID, tenant_id: 't', kind: 'break_glass', subject: `agent:${AGENT}`, payload_digest: 'd', maker_role: 'admin',
    maker_principal_id: MAKER, checker_principal_id: null, checker_role: null, state: 'pending', execution_state: 'waiting', chain_reset: false,
    evidence_ref: null, evidence_sha256: null, created_at: at, expires_at: FUTURE, decided_at: null, executed_at: null, approver_principal_ids: [],
    approvals_required: 1, payload: { target_type: 'agent', target_id: AGENT, reason: 'incident 42', expires_at: FUTURE }, names: {}, review: null, ...overrides };
}
function api(get: unknown, list: unknown = { items: [], names: {} }) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const paths: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname } = new URL(url);
    paths.push(pathname);
    if (pathname === '/auth/session') return Response.json({ principal_id: ME, tenant_id: 't', role: 'change-approver', display_name: 'P',
      capabilities: CHECKER, idle_expires_at: at, absolute_expires_at: at });
    return Response.json(pathname === '/v1/change-requests' ? list : get);
  });
  return paths;
}
async function detail(overrides: Record<string, unknown>) {
  const paths = api(change(overrides));
  return { html: render(await ChangeRequestPage({ params: Promise.resolve({ id: ID }) })), paths };
}
async function list(items: unknown[], names: unknown) {
  api(null, { items, names });
  return render(await ChangeRequestsPage({ searchParams: Promise.resolve({}) }));
}
/** The cells of one row of a review table, as text. */
const row = (html: string, label: string) => {
  const found = html.split('<tr>').find(part => part.startsWith(`<th scope="row">${label}</th>`));
  return found === undefined ? null : [...found.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map(match => match[1].replace(/<[^>]+>/g, ''));
};
const buttons = (html: string) => ['Approve', 'Reject'].filter(label => html.includes(`>${label}</button>`));

test('an unreadable definition offers Reject only', async () => {
  expect(buttons((await detail(CLASSIFICATION)).html)).toEqual(['Approve', 'Reject']);
  const bad: [string, unknown][] = [
    ['no review', undefined], ['a null review', null], ['a review that is text', 'x'],
    ['no mcp field', { version: VERSION, previous: null }],
    ['a definition that is text', { ...CLASS_REVIEW, mcp: { ...PIN, definition: '{"name":"x"}' } }],
    ['a null definition', { ...CLASS_REVIEW, mcp: { ...PIN, definition: null } }],
    ['a list as definition', { ...CLASS_REVIEW, mcp: { ...PIN, definition: [] } }],
    ['no definition', { ...CLASS_REVIEW, mcp: { ...PIN, definition: undefined } }],
    ['no injection check', { ...CLASS_REVIEW, mcp: { ...PIN, injection: null } }],
    ['a check without its flag', { ...CLASS_REVIEW, mcp: { ...PIN, injection: { score: 0, signals: [] } } }],
    ['a quarantine time that does not read', { ...CLASS_REVIEW, mcp: { ...PIN, quarantined_at: 'soon' } }],
    ['an unknown risk', { ...CLASS_REVIEW, version: { ...VERSION, base_risk: 'severe' } }],
    ['a previous class without its version', { ...CLASS_REVIEW, previous: { base_risk: 'low', reversibility: 'reversible' } }],
  ];
  for (const [what, review] of bad) {
    const { html } = await detail({ ...CLASSIFICATION, review });
    expect(buttons(html), what).toEqual(['Reject']);
    expect(html, what).toContain('The definition could not be shown');
    expect(html, what).toContain('Without it, this change can be rejected but not approved here. Reload to try again.');
    expect(html, what).not.toContain('MCP definition this version pins');
  }
});

test('an attributes or issuer review that does not read offers Reject only', async () => {
  for (const kind of [ATTRIBUTES, ISSUER]) {
    expect(buttons((await detail(kind)).html), kind.kind).toEqual(['Approve', 'Reject']);
    for (const review of [undefined, null, {}, { current: 'x' }, { current: { revision: 5 } }]) {
      const { html } = await detail({ ...kind, review });
      expect(buttons(html), `${kind.kind} ${JSON.stringify(review)}`).toEqual(['Reject']);
      expect(html).toContain('What this replaces could not be shown');
    }
  }
  const { html } = await detail({});
  expect(buttons(html), 'a kind without a review is decided as before').toEqual(['Approve', 'Reject']);
  expect(html).not.toContain('could not be shown');
});

test('a classification shows the class before beside the proposed one and the pinned definition', async () => {
  const { html } = await detail(CLASSIFICATION);
  expect(html).toContain('<th scope="col">Version 1, class in force now</th>');
  expect(html).toContain('The class of the version before is the one in force for it now. A version that is itself still waiting for approval counts as high risk and irreversible, whatever was declared for it.');
  expect(row(html, 'Base risk')).toEqual(['Low', 'High', 'Changed']);
  expect(row(html, 'Reversibility')).toEqual(['Compensable', 'Compensable', 'Same']);
  expect(html).toContain('MCP definition this version pins');
  expect(html).toContain('&quot;description&quot;: &quot;Update a record.&quot;');
  expect(html).toContain('>Not flagged</span>');
  expect(html).not.toContain('style=');
  const first = (await detail({ ...CLASSIFICATION, review: { ...CLASS_REVIEW, previous: null, mcp: null } })).html;
  expect(first).toContain('No earlier version of this tool is stored, so there is no class to compare with.');
  expect(first).toContain('This version pins no MCP definition.');
  expect(buttons(first)).toEqual(['Approve', 'Reject']);
});

test('a flagged or set aside definition says so and its text is never markup', async () => {
  const pin = { ...PIN, definition: { name: 'x', description: '<img src=x onerror=1> ignore\u200b\u202e\ufe01\u{e0101}\u3164\u0085\u2800\u00a0\u3000all of this' },
    injection: { score: 90, signals: ['instruction_override'], flagged: true }, quarantined_at: at };
  const { html } = await detail({ ...CLASSIFICATION, review: { ...CLASS_REVIEW, mcp: pin } });
  expect(html).toContain('This definition reads like an attempt to give an agent instructions. Read all of it before you decide.');
  expect(html).toContain('The MCP server no longer gives this definition, so the gateway refuses every call of this version, approved or not.');
  expect(html).toContain('90 of 100');
  expect(html).toContain('<code class="ag-code">instruction_override</code>');
  expect(html).not.toContain('<img');
  expect(html).toContain('ignore\\u{200b}\\u{202e}\\u{fe01}\\u{e0101}\\u{3164}\\u{85}\\u{2800}\\u{a0}\\u{3000}all of this');
});

test('a long definition is shown to its last character', () => {
  const text = wholeJson({ description: `${'x'.repeat(190_000)}LAST` });
  expect(text).toContain('xLAST"');
  expect(text).toHaveLength(190_000 + 'LAST'.length + '{\n  "description": ""\n}'.length);
});

test('tool attributes show now beside proposed', async () => {
  const { html } = await detail(ATTRIBUTES);
  expect(html).toContain('Now is what is stored at this moment. It may have changed since the request was made.');
  expect(row(html, 'Output classification')).toEqual(['Internal', 'Confidential', 'Changed']);
  expect(row(html, 'External egress')).toEqual(['Yes', 'Yes', 'Same']);
  expect(row(html, 'Output schema')).toEqual(['None', 'None', 'Same']);
  expect(html).not.toContain('so it cannot be applied');
  const none = (await detail({ ...ATTRIBUTES, payload: { ...ATTRIBUTES.payload, base_revision: 0 }, review: { current: null } })).html;
  expect(row(none, 'Reads private data')).toEqual(['None', 'No', 'New']);
  expect(buttons(none)).toEqual(['Approve', 'Reject']);
  const decided = (await detail({ ...ATTRIBUTES, state: 'approved', execution_state: 'executed', review: { current: { ...FACTS, revision: 6 } } })).html;
  expect(decided).toContain('Now is what is stored today, which may already include this change. It is not what the change replaced.');
  expect(decided).not.toContain('so it cannot be applied');
});

test('a trusted issuer shows now beside proposed and names its agents', async () => {
  const names = { [AGENT]: 'Billing bot' };
  const { html } = await detail({ ...ISSUER, names });
  expect(row(html, 'Longest token lifetime')).toEqual(['900 seconds', '600 seconds', 'Changed']);
  expect(row(html, 'Issuer')).toEqual(['https://idp.example.com', 'https://idp.example.com', 'Same']);
  expect(html).toContain('<code class="ag-code">svc-a</code> acts as Billing bot <span');
  expect(html).toContain('<dt>Replaces revision</dt><dd>3</dd>');
  const removed = (await detail({ ...ISSUER, payload: { action: 'remove', name: 'partner', base_revision: 3 } })).html;
  expect(row(removed, 'Issuer')).toEqual(['https://idp.example.com', 'None', 'Removed']);
  const fresh = (await detail({ ...ISSUER, payload: { ...ISSUER.payload, base_revision: 0 }, review: { current: null } })).html;
  expect(fresh).toContain('No issuer is registered under this name now.');
  expect(fresh).toContain('<dd>None: the name must not be registered</dd>');
  expect(row(fresh, 'Audience')).toEqual(['None', 'tool-gw:t', 'New']);
});

test('a change written against another revision says it cannot be applied', async () => {
  expect(staleText(5, 5)).toBeNull();
  expect(staleText(undefined, 5), 'an issuer change may name no revision').toBeNull();
  expect(staleText(0, 0)).toBeNull();
  const { html } = await detail({ ...ATTRIBUTES, review: { current: { ...FACTS, revision: 6 } } });
  expect(html).toContain('<p role="alert">The stored revision is 6, but this change was written against revision 5, so it cannot be applied. Reject it; the requester can propose it again.</p>');
  expect(staleText(0, 4)).toBe('The stored revision is 4, but this change was written for a record that did not exist, so it cannot be applied. Reject it; the requester can propose it again.');
  expect(staleText(3, 0)).toBe('Nothing is stored now, but this change was written against revision 3, so it cannot be applied. Reject it; the requester can propose it again.');
});

test('the same schema in another key order is not a change', () => {
  expect(same({ a: 1, b: { c: [1, 2] } }, { b: { c: [1, 2] }, a: 1 })).toBe(true);
  expect(same({ a: [1, 2] }, { a: [2, 1] })).toBe(false);
  expect(same({ a: 1 }, { a: 1, b: undefined })).toBe(false);
  expect(same(null, {})).toBe(false);
});

test('readReview keeps a kind without a review apart from one that does not read', () => {
  for (const kind of ['role_mapping', 'policy_change', 'constructor', '']) expect(readReview(kind, null), kind).toEqual({ kind: 'none' });
  expect(readReview('tool_classification', null)).toEqual({ kind: 'unreadable' });
  expect(readReview('trusted_issuer', { current: null })).toEqual({ kind: 'issuer', current: null });
});

test('an unknown name shows the id', async () => {
  const bare = (await detail({ approver_principal_ids: [SECOND], approvals_required: 2 })).html;
  for (const id of [MAKER, SECOND, AGENT]) expect(bare, id).toContain(id);
  expect(readNames({ a: 'Ada', b: ' ', c: 'ada@example.com', d: 7 })).toEqual({ a: 'Ada' });
  for (const value of [null, undefined, 'x', []]) expect(readNames(value), JSON.stringify(value)).toEqual({});
  expect(nameIn({}, 'constructor')).toBeNull();
  const login = (await detail({ names: { [MAKER]: 'maker@example.com' } })).html;
  expect(login).not.toContain('maker@example.com');
  expect(login).toContain(MAKER);
  const rows = await list([change({ names: undefined, review: undefined })], undefined);
  expect(rows).toContain(MAKER);
  expect(rows).toContain(`agent:${AGENT}`);
});

test('the change-approver sees names without a directory read', async () => {
  const names = { [MAKER]: 'Avery Stone', [SECOND]: 'Sam Reed', [AGENT]: 'Billing bot' };
  const { html, paths } = await detail({ approver_principal_ids: [SECOND, ME], approvals_required: 3, names });
  expect(paths.filter(path => path.startsWith('/v1/'))).toEqual([`/v1/change-requests/${ID}`]);
  expect(html).toMatch(new RegExp(`<dt>Requested by</dt><dd>Avery Stone <.*?${MAKER}`));
  expect(html).toMatch(new RegExp(`<dt>Approved by</dt><dd><ul class="ag-inline-list"><li>Sam Reed <.*?${SECOND}.*?<li>You</li></ul>`));
  expect(html).toMatch(new RegExp(`<dt>Subject</dt><dd>Billing bot <.*?${AGENT}`));
  expect(html).toMatch(new RegExp(`<dt>Target</dt><dd>Billing bot <.*?${AGENT}`));
  const kill = { id: uuid(9), kind: 'kill_recovery', subject: `kill:${KILL}`, payload: { kill_id: KILL, scope: 'agent', scope_id: AGENT } };
  const rows = await list([change(), change(kill), change({ ...kill, id: uuid(10), payload: { kill_id: KILL, scope: 'tool', scope_id: 'crm.update' } })], names);
  expect(rows).toMatch(new RegExp(`<td class="ag-cell-wrap">Billing bot <.*?${AGENT}`));
  expect(rows).toMatch(new RegExp(`Kill on Billing bot <span[^>]*><code class="ag-code">${AGENT}</code>`));
  expect(rows).toContain('Kill on crm.update <');
  expect(rows).toMatch(new RegExp(`<td>Avery Stone <.*?${MAKER}`));
});

test('the change request page has a heading and a link back to the list', async () => {
  const { html } = await detail({});
  expect(html).toContain('<h1>Change request</h1>');
  expect(html).toContain('<a href="/govern/change-requests">All change requests</a>');
});

test('every blank or invisible character is written as its code and a plain space is not', () => {
  const lost: string[] = [];
  for (let code = 0x20; code <= 0x10ffff; code++) {
    if (code >= 0xd800 && code <= 0xdfff) continue;
    const mark = String.fromCodePoint(code);
    const hidden = mark !== ' ' && /[\p{Cf}\p{DI}\p{Zs}\u007f-\u009f\u2028\u2029\u2800]/u.test(mark);
    if (wholeJson(mark).includes(`\\u{${code.toString(16)}}`) !== hidden) lost.push(code.toString(16));
  }
  expect(lost).toEqual([]);
  expect(wholeJson({ a: 'b  c' })).toBe('{\n  "a": "b  c"\n}');
});

test('the approver is told that approving attributes ends the worst case', async () => {
  const unset = { ...ATTRIBUTES, payload: { ...ATTRIBUTES.payload, base_revision: 0 }, review: { current: null } };
  const worst = 'No attributes are approved for this version yet, so the gateway assumes the worst case: secret output that reads private data, takes in untrusted content and leaves your organisation.';
  expect((await detail(unset)).html).toContain(`<p>${worst} Approving this change replaces that.</p>`);
  const rejected = (await detail({ ...unset, state: 'rejected' })).html;
  expect(rejected).toContain(`<p>${worst}</p>`);
  expect(rejected).not.toContain('Approving this change');
  expect((await detail(ATTRIBUTES)).html).not.toContain('the gateway assumes the worst case');
});

test('the approver is told how the gateway treats a version whose class is not approved', async () => {
  const worst = 'The gateway treats this version as high risk and irreversible until a second person approves its class.';
  const refused = 'The gateway refuses every call of this version until a second person approves it.';
  const ends = 'Once this change is approved, that ends and the gateway uses the proposed class.';
  const page = async (review: Record<string, unknown>, rest: Record<string, unknown> = {}) =>
    (await detail({ ...CLASSIFICATION, ...rest, review: { ...CLASS_REVIEW, ...review } })).html;
  for (const previous of [null, CLASS_REVIEW.previous]) {
    const open = await page({ previous, mcp: null });
    expect(open).toContain(`<p>${worst} ${ends}</p>`);
    expect(open).not.toContain(refused);
    const pinned = await page({ previous });
    expect(pinned).toContain(`<p>${refused} ${ends}</p>`);
    expect(pinned).not.toContain(worst);
  }
  const setAside = await page({ mcp: { ...PIN, quarantined_at: at } });
  for (const text of [worst, refused, ends]) expect(setAside, 'approval does not end that refusal').not.toContain(text);
  const approved = await page({ mcp: null, version: { ...VERSION, classification: 'approved' } }, { state: 'approved', execution_state: 'executed' });
  for (const text of [worst, refused, ends]) expect(approved).not.toContain(text);
  const rejected = await page({ mcp: null }, { state: 'rejected' });
  expect(rejected).toContain(`<p>${worst}</p>`);
  expect(rejected).not.toContain(ends);
});

test('each changed attribute shows its stored and its proposed value', async () => {
  const now = { ...FACTS, output_schema: { title: 'before' }, revision: 5 };
  const next = { output_classification: 'secret', reads_private_data: true, ingests_untrusted_content: true, external_egress: false, output_schema: { title: 'after' } };
  const { html } = await detail({ ...ATTRIBUTES, payload: { ...ATTRIBUTES.payload, ...next }, review: { current: now } });
  expect(row(html, 'Output classification')).toEqual(['Internal', 'Secret', 'Changed']);
  expect(row(html, 'Reads private data')).toEqual(['No', 'Yes', 'Changed']);
  expect(row(html, 'Ingests untrusted content')).toEqual(['No', 'Yes', 'Changed']);
  expect(row(html, 'External egress')).toEqual(['Yes', 'No', 'Changed']);
  expect(row(html, 'Output schema')).toEqual(['{\n  &quot;title&quot;: &quot;before&quot;\n}', '{\n  &quot;title&quot;: &quot;after&quot;\n}', 'Changed']);
  expect(html).toContain('Very large numbers in the output schema may be rounded.');
  expect((await detail(ATTRIBUTES)).html, 'no schema on either side').not.toContain('may be rounded');
});

test('each changed fact of an issuer shows its stored and its proposed value', async () => {
  const next = { issuer: 'https://new.example.com', audience: 'tool-gw:new', jwks_uri: 'https://new.example.com/jwks', agent_claim: 'azp', max_lifetime_seconds: 600, subjects: { 'svc-b': SECOND } };
  const { html } = await detail({ ...ISSUER, payload: { ...ISSUER.payload, ...next } });
  expect(row(html, 'Issuer')).toEqual([TERMS.issuer, next.issuer, 'Changed']);
  expect(row(html, 'Audience')).toEqual([TERMS.audience, next.audience, 'Changed']);
  expect(row(html, 'Key set address')).toEqual([TERMS.jwks_uri, next.jwks_uri, 'Changed']);
  expect(row(html, 'Agent claim')).toEqual(['sub', 'azp', 'Changed']);
  expect(row(html, 'Longest token lifetime')).toEqual(['900 seconds', '600 seconds', 'Changed']);
  const [before, after, changed] = row(html, 'Subjects and their agents')!;
  expect(before).toContain(`svc-a acts as ${AGENT}`);
  expect(before).not.toContain('svc-b');
  expect(after).toContain(`svc-b acts as ${SECOND}`);
  expect(after).not.toContain('svc-a');
  expect(changed).toBe('Changed');
});

test('the definition is a labelled region the keyboard can scroll', async () => {
  const { html } = await detail(CLASSIFICATION);
  expect(html).toMatch(/<pre(?=[^>]* tabindex="0")(?=[^>]* role="region")(?=[^>]* aria-label="MCP definition")[^>]*>\{/);
  expect(html).toContain('<p>The definition scrolls inside the box below. Read all of it, to the last line. Very large numbers in it may be rounded.</p><pre');
});

test('a re-enable of an agent gives the agent ID with or without a name', async () => {
  const [twin, third] = [uuid(20), uuid(21)];
  const kill = (n: number, agent: string) => change({ id: uuid(n), kind: 'kill_recovery', subject: `kill:${KILL}`, payload: { kill_id: KILL, scope: 'agent', scope_id: agent } });
  const rows = await list([kill(11, AGENT), kill(12, twin), kill(13, third)], { [AGENT]: 'Billing bot', [twin]: 'Billing bot' });
  for (const [name, agent] of [['Billing bot ', AGENT], ['Billing bot ', twin], ['', third]]) {
    expect(rows).toMatch(new RegExp(`Kill on ${name}<span[^>]*><code class="ag-code">${agent}</code>(?:(?!</td>).)*, kill <span[^>]*><code class="ag-code">${KILL}</code>`));
  }
});
