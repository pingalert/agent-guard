import { readFileSync } from 'node:fs';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import AuditTrailPage from '../../app/(console)/audit/trail/page';
import {
  actorOf, agentTrailQuery, CHAIN_NOTE, CHOOSE_AGENT_TEXT, ENTER_AGENT_TEXT, PAYLOAD_CUT_TEXT, PAYLOAD_MAX, payloadText, trailQuery, trailView,
  TRUNCATED_TEXT,
} from '../../areas/audit/trail';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
beforeEach(() => { vi.useFakeTimers({ toFake: ['Date'] }); vi.setSystemTime(NOW); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const NOW = new Date('2026-12-31T12:00:00.750Z');
const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const AGENT = uuid(2);
const OLIVIA = uuid(5);
const HASH = 'a'.repeat(64);
const DAY = '?from=2026-12-30T12%3A00%3A00Z&to=2026-12-31T12%3A00%3A00Z';
const EVENTS = '/api/v1/audit-events';
const TRAIL = `/api/v1/agents/${AGENT}/evidence-trail`;
const ADMIN = ['agent.manage', 'audit.read', 'directory.read', 'entitlement.manage'];
const AUDITOR = ['audit.read', 'directory.read'];
const OPERATOR = ['agent.manage', 'kill.manage', 'directory.read'];
const PACKS = ['agp.core', 'agp.policy', 'audit-trail'];
const BAD_ADDRESS = 'This list address is not valid';

function event(n: number, overrides: Record<string, unknown> = {}) {
  return { sequence: 100 - n, id: uuid(100 + n), occurred_at: '2026-12-31T11:00:00Z', actor: `principal:${'d'.repeat(63)}${n}`,
    action: 'agp.tool.invoke', resource: 'tool:tickets.read', outcome: 'denied', request_id: `req-${n}`, trace_id: '', policy_bundle: '',
    previous_hash: HASH, event_hash: `${'e'.repeat(63)}${n}`, ...overrides };
}
function trailItem(n: number, overrides: Record<string, unknown> = {}) {
  return { sequence: n, id: uuid(200 + n), occurred_at: '2026-12-31T10:00:00Z', action: 'agp.tool.invoke', resource: 'tool:tickets.read',
    outcome: 'allowed', previous_hash: HASH, event_hash: HASH, hash_verified: true, payload_redacted: { tool: 'tickets.read' }, ...overrides };
}
function agentTrail(overrides: Record<string, unknown> = {}) {
  return { agent_id: AGENT, from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z', retention_class: 'agent_trail', retention_days: 30,
    truncated: false, items: [trailItem(1)], archive_segments: [], ...overrides };
}
function session(capabilities: string[]) {
  return { principal_id: uuid(7), tenant_id: uuid(8), display_name: 'Jordan Vale', role: 'auditor', capabilities, bootstrap_admin: false,
    groups: [], idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z' };
}

type Answer = { status?: number; body: unknown };

/** The control API as the page reads it: answers by path with its query, then by path; records each read. */
function api(overrides: Record<string, Answer> = {}, capabilities = AUDITOR, packs = PACKS, features = ['evidence.signed_packs']) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const answers: Record<string, Answer> = {
    '/auth/session': { body: session(capabilities) },
    '/api/v1/packs': { body: { packs: packs.map(pack_id => ({ pack_id, enabled: true })) } },
    '/v1/edition': { body: { edition: 'enterprise', features: features.map(id => ({ id, enabled: true })) } },
    '/v1/principals?limit=200': { body: { items: [{ principal_id: OLIVIA, display_name: 'Olivia Park', user_name: 'olivia' },
      { principal_id: uuid(9), display_name: 'Avery Stone', user_name: 'avery' }], next_cursor: null } },
    '/v1/principals?limit=200&kind=group': { body: { items: [{ principal_id: uuid(10), display_name: 'Support team' }], next_cursor: null } },
    '/v1/agents': { body: { items: [{ id: uuid(3), name: 'Zeta Bot' }, { id: AGENT, name: 'Support Copilot' }] } },
    [EVENTS]: { body: { items: [event(1)] } },
    [TRAIL]: { body: agentTrail() },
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
const dataReads = (reads: string[]) => reads.filter(path => !['/auth/session', '/api/v1/packs'].includes(path));

async function page(query: Record<string, string | string[]> = {}) {
  return render(await AuditTrailPage({ searchParams: Promise.resolve(query) }));
}
const table = (html: string) => html.slice(html.indexOf('<table'));

test('filters reach the API as query parameters with the resolved window', async () => {
  let reads = api();
  await page();
  expect(reads).toContain(`${EVENTS}${DAY}&limit=50`);
  reads = api();
  const html = await page({ from: '2026-12-31T08:00', to: '2026-12-31T09:30:15', action: 'agp.tool.', outcome: 'denied',
    resource: 'tickets/42', request_id: 'req-1', limit: '100', other: 'x' });
  expect(reads).toContain(`${EVENTS}?from=2026-12-31T08%3A00%3A00Z&to=2026-12-31T09%3A30%3A15Z&action=agp.tool.&outcome=denied`
    + '&resource=tickets%2F42&request_id=req-1&limit=50');
  expect(reads.filter(path => path.startsWith(EVENTS))).toHaveLength(1);
  expect(html).toMatch(/<input(?=[^>]*name="action")(?=[^>]*value="agp\.tool\.")[^>]*>/);
  expect(html).toMatch(/<input(?=[^>]*name="from")(?=[^>]*value="2026-12-31T08:00:00")[^>]*>/);
  expect(trailQuery(new URLSearchParams('action=agp.tool.invoke&cursor=' + uuid(9)), NOW)).toEqual({
    query: { from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z', action: 'agp.tool.invoke', limit: '50', cursor: uuid(9) },
    page: { cursor: uuid(9), filters: { from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z', action: 'agp.tool.invoke' }, invalid: false },
    invalid: false,
  });
});

test('the next-page link keeps the filters and the window', async () => {
  api({ [EVENTS]: { body: { items: [event(1)], next_cursor: uuid(9) } } });
  const first = await page({ action: 'agp.tool.invoke' });
  const carried = 'from=2026-12-30T12%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z&amp;action=agp.tool.invoke';
  expect(first).toContain(`<a class="ag-table-page" rel="next" href="/audit/trail?${carried}&amp;cursor=${uuid(9)}">Next page</a>`);
  vi.setSystemTime(new Date('2026-12-31T12:05:00Z'));
  const reads = api();
  const second = await page({ from: '2026-12-30T12:00:00Z', to: '2026-12-31T12:00:00Z', action: 'agp.tool.invoke', cursor: uuid(9) });
  expect(reads).toContain(`${EVENTS}${DAY}&action=agp.tool.invoke&limit=50&cursor=${uuid(9)}`);
  expect(second).toContain(`<a class="ag-table-page" href="/audit/trail?${carried}">First page</a>`);
});

test('a malformed action a repeated outcome or an unknown view renders the bad-address state with no read', async () => {
  const queries: Record<string, string | string[]>[] = [
    { action: 'Agp.tool' }, { action: '<script>' }, { outcome: ['denied', 'allowed'] }, { view: 'table' }, { view: ['events', 'agent'] },
    { from: '2026-12-31T08:00:00Z' }, { from: '2026-11-29T00:00:00Z', to: '2026-12-31T00:00:00Z' }, { cursor: 'not-a-uuid' },
    { cursor: [uuid(9), uuid(10)] }, { request_id: 'two words' }, { request_id: 'r'.repeat(257) }, { actor_principal_id: 'olivia' },
    { actor_principal_id: OLIVIA.toUpperCase() }, { resource: 'Tickets' }, { from: '2026-02-30T00:00:00Z', to: '2026-03-01T00:00:00Z' },
  ];
  for (const query of queries) {
    const reads = api({}, ADMIN);
    const html = await page(query);
    expect(html, JSON.stringify(query)).toContain(BAD_ADDRESS);
    expect(html, JSON.stringify(query)).toContain('<a class="ag-button" href="/audit/trail">Show the first page</a>');
    expect(dataReads(reads), JSON.stringify(query)).toEqual([]);
  }
});

test('actors show kind and digest never a name', async () => {
  api({ [EVENTS]: { body: { items: [event(1, { actor: 'principal:abc123' }), event(2, { actor: 'service:connector' }),
    event(3, { actor: 'system:retention' }), event(4, { actor: 'agent:7f00' }), event(5, { actor: 'legacy' }), event(6, { actor: 'principal:' })] } } });
  const rows = table(await page());
  for (const text of ['<code class="ag-code">abc123</code>', 'Service', '<code class="ag-code">connector</code>', 'System',
    '<code class="ag-code">7f00</code>', '<code class="ag-code">legacy</code>', 'aria-label="Copy actor ID"']) expect(rows).toContain(text);
  expect(rows.match(/<td class="ag-cell-wrap">Person/g)).toHaveLength(2);
  expect(rows.match(/<td class="ag-cell-wrap">Other/g)).toHaveLength(2);
  for (const name of ['Olivia Park', 'Avery Stone', 'Jordan Vale', 'principal:']) expect(rows).not.toContain(name);
  expect(actorOf('principal:abc:def')).toEqual({ kind: 'Person', digest: 'abc:def' });
  expect(actorOf('service:x')).toEqual({ kind: 'Service', digest: 'x' });
  expect(actorOf('system:x')).toEqual({ kind: 'System', digest: 'x' });
  expect(actorOf('constructor:x')).toEqual({ kind: 'Other', digest: 'x' });
  expect(actorOf('legacy')).toEqual({ kind: 'Other', digest: 'legacy' });
  expect(actorOf('principal:')).toEqual({ kind: 'Person', digest: null });
  expect(actorOf('')).toEqual({ kind: 'Other', digest: null });
});

test('the person filter sends actor_principal_id', async () => {
  let reads = api();
  let html = await page({ actor_principal_id: OLIVIA });
  expect(reads).toContain(`${EVENTS}${DAY}&actor_principal_id=${OLIVIA}&limit=50`);
  expect(html).toContain(`<option value="">Any</option><option value="${uuid(9)}">Avery Stone</option><option value="${OLIVIA}" selected="">Olivia Park</option></select>`);
  expect(html).not.toContain('Support team');
  reads = api();
  html = await page({ actor_principal_id: uuid(6) });
  expect(reads).toContain(`${EVENTS}${DAY}&actor_principal_id=${uuid(6)}&limit=50`);
  expect(html).toContain(`<option value="${uuid(6)}" selected="">This person</option>`);
  reads = api({}, ['audit.read']);
  html = await page();
  expect(html).not.toContain('name="actor_principal_id"');
  expect(reads.some(path => path.startsWith('/v1/principals'))).toBe(false);
});

test('the agent view shows hash checks the truncation note and the archive segments', async () => {
  const items = [trailItem(1), trailItem(2, { hash_verified: false })];
  const segments = [{ segment_index: 3, object_key: 'tenants/t1/audit-archive/2026/12/seg-3.jsonl', sha256: 'b'.repeat(64) }];
  let reads = api({ [TRAIL]: { body: agentTrail({ items, archive_segments: segments, truncated: true }) } }, ADMIN);
  let html = await page({ view: 'agent', agent_id: AGENT });
  expect(reads).toContain(`${TRAIL}${DAY}`);
  expect(html).toContain('<span class="ag-badge-label">Verified</span>');
  expect(html).toContain('<span class="ag-badge-label">Does not verify</span>');
  expect(html).toContain(`<p>${TRUNCATED_TEXT}</p>`);
  expect(html).toContain('<td class="ag-cell-wrap">tenants/t1/audit-archive/2026/12/seg-3.jsonl</td>');
  expect(html).toContain(`<code class="ag-code">${'b'.repeat(64)}</code>`);
  expect(html).toContain(`Support Copilot <span class="ag-copyable"><code class="ag-code">${AGENT}</code>`);
  expect(html).toContain('2026-12-30 12:00:00 UTC to 2026-12-31 12:00:00 UTC');
  expect(html).toContain('<input type="hidden" name="view" value="agent"/>');
  reads = api({ [TRAIL]: { body: agentTrail() } });
  html = await page({ view: 'agent', agent_id: AGENT });
  expect(html).not.toContain(TRUNCATED_TEXT);
  expect(html).not.toContain('Support Copilot');
  expect(html).toContain('No archive segment holds these events yet.');
  expect(reads).not.toContain('/v1/agents');
});

test('a 31-day agent window or a start older than 30 days is refused', async () => {
  const q = (query: string) => agentTrailQuery(new URLSearchParams(query), NOW);
  expect(q(`agent_id=${AGENT}&from=2026-12-01T12:00:00Z&to=2026-12-31T12:00:00Z`))
    .toEqual({ agentId: AGENT, window: { from: '2026-12-01T12:00:00Z', to: '2026-12-31T12:00:00Z' } });
  for (const query of [`agent_id=${AGENT}&from=2026-12-02T00:00:00Z&to=2027-01-01T00:00:01Z`,
    `agent_id=${AGENT}&from=2026-12-01T11:59:59Z&to=2026-12-02T00:00:00Z`, `agent_id=${AGENT.toUpperCase()}`, 'agent_id=agent-1',
    `agent_id=${AGENT}&agent_id=${uuid(3)}`, `agent_id=${AGENT}&to=2026-12-31T00:00:00Z`]) {
    expect(q(query), query).toEqual({ invalid: true });
    const reads = api({}, ADMIN);
    const params = new URLSearchParams(`${query}&view=agent`);
    const html = await page(Object.fromEntries([...new Set(params.keys())].map(key => [key, params.getAll(key)])));
    expect(html, query).toContain(BAD_ADDRESS);
    expect(dataReads(reads), query).toEqual([]);
  }
});

test('payloads render as text and are cut at 16 KiB', async () => {
  const items = [trailItem(1, { payload_redacted: { note: '<script>alert(1)</script>' } }), trailItem(2, { payload_redacted: { big: 'x'.repeat(20_000) } }),
    trailItem(3, { payload_redacted: undefined })];
  api({ [TRAIL]: { body: agentTrail({ items }) } });
  const html = await page({ view: 'agent', agent_id: AGENT });
  expect(html).toContain('<details class="ag-payload"><summary>Payload</summary><pre class="ag-pre">{\n  &quot;note&quot;: &quot;&lt;script&gt;alert(1)&lt;/script&gt;&quot;\n}</pre></details>');
  expect(html).not.toContain('<script>alert');
  expect(html).toContain(`<p>${PAYLOAD_CUT_TEXT}</p>`);
  expect(html.match(/<td class="ag-cell-wrap">None<\/td>/g)).toHaveLength(1);
  expect(PAYLOAD_MAX).toBe(16_384);
  expect(payloadText({ a: 1 })).toEqual({ text: '{\n  "a": 1\n}', cut: false });
  expect(payloadText(undefined)).toEqual({ text: '', cut: false });
  const exact = 'y'.repeat(PAYLOAD_MAX - 2);
  expect(payloadText(exact)).toEqual({ text: `"${exact}"`, cut: false });
  const long = payloadText('z'.repeat(PAYLOAD_MAX));
  expect(long.cut).toBe(true);
  expect(long.text).toHaveLength(PAYLOAD_MAX);
  const pair = payloadText(`${'w'.repeat(PAYLOAD_MAX - 2)}\u{1F600}tail`);
  expect(pair).toEqual({ text: `"${'w'.repeat(PAYLOAD_MAX - 2)}`, cut: true });
});

test('an operator deep link renders PermissionDenied naming audit.read and makes no read', async () => {
  for (const query of [{}, { view: 'agent', agent_id: AGENT }, { action: 'agp.tool.invoke' }] as Record<string, string>[]) {
    const reads = api({}, OPERATOR);
    const html = await page(query);
    expect(html).toContain('You do not have permission');
    expect(html).toContain('<code class="ag-code">audit.read</code>');
    expect(dataReads(reads)).toEqual([]);
  }
});

test('with audit-trail off the page renders not found', async () => {
  for (const query of [{}, { view: 'agent', agent_id: AGENT }] as Record<string, string>[]) {
    const reads = api({}, ADMIN, ['agp.core', 'agp.policy']);
    const html = await page(query);
    expect(html).toContain('Not found');
    expect(html).not.toContain('You do not have permission');
    expect(dataReads(reads)).toEqual([]);
  }
});

test('the page sets up no poll and no focus refresh', async () => {
  api();
  expect(await page()).toContain('<a class="ag-button" href="/audit/trail">Refresh</a>');
  api();
  const html = await page({ action: 'agp.tool.invoke', view: 'events' });
  expect(html).toContain('<a class="ag-button" href="/audit/trail?action=agp.tool.invoke&amp;view=events">Refresh</a>');
  expect(html).not.toMatch(/<button[^>]*>Refresh<\/button>/);
  api();
  expect(await page({ view: 'agent', agent_id: AGENT })).toContain(`<a class="ag-button" href="/audit/trail?view=agent&amp;agent_id=${AGENT}">Refresh</a>`);
  for (const file of ['../../app/(console)/audit/trail/page.tsx', '../../areas/audit/trail.ts']) {
    const source = readFileSync(new URL(file, import.meta.url), 'utf8');
    expect(source, file).not.toMatch(/RefreshOnFocus|usePoll|setInterval|setTimeout|addEventListener|router\.refresh|use client/);
  }
});

test('actorOf and trailView read only what they know', () => {
  expect(['', 'events', 'agent', 'table', 'Agent'].map(view => trailView(new URLSearchParams({ view }))))
    .toEqual(['events', 'events', 'agent', null, null]);
  expect(trailView(new URLSearchParams())).toBe('events');
  expect(trailView(new URLSearchParams('view=agent&view=agent'))).toBeNull();
});

test('the agent view without an agent offers a chooser and makes no read', async () => {
  let reads = api({}, ADMIN);
  let html = await page({ view: 'agent' });
  expect(html).toContain(`<option value="" selected="">Any</option><option value="${AGENT}">Support Copilot</option><option value="${uuid(3)}">Zeta Bot</option>`);
  expect(html).toContain(CHOOSE_AGENT_TEXT);
  expect(html).toContain('<a class="ag-button" href="/audit/trail?view=agent">Clear</a>');
  expect(html).toContain('aria-current="page">One agent&#x27;s evidence trail</a>');
  expect(html).not.toContain('Last 30 days');
  expect(reads.some(path => path.includes('/evidence-trail'))).toBe(false);
  reads = api();
  html = await page({ view: 'agent', agent_id: '' });
  expect(html).toContain(ENTER_AGENT_TEXT);
  expect(html).toMatch(/<input(?=[^>]*name="agent_id")(?=[^>]*type="text")[^>]*>/);
  expect(dataReads(reads)).toEqual([]);
});

test('a filter the API refuses renders the bad-address state', async () => {
  const refusal = { code: 'ERROR_CODE_V1_INVALID_ARGUMENT', message: 'invalid argument', details: ['field:request_id'] };
  api({ [EVENTS]: { status: 400, body: refusal } });
  expect(await page({ request_id: 'token=abcdefabcdef' })).toContain(BAD_ADDRESS);
  api({ [TRAIL]: { status: 400, body: refusal } });
  expect(await page({ view: 'agent', agent_id: AGENT })).toContain(BAD_ADDRESS);
  api({ [EVENTS]: { status: 503, body: {} } });
  const failed = await page();
  expect(failed).toContain('Something went wrong');
  expect(failed).not.toContain(BAD_ADDRESS);
  api({ [TRAIL]: { status: 404, body: {} } });
  expect(await page({ view: 'agent', agent_id: AGENT })).toContain('Not found');
  api({ [EVENTS]: { body: { items: [{ ...event(1), sequence: '7' }] } } });
  expect(await page()).toContain('Something went wrong');
});

test('the chain note links to the compliance report only when it is in the rail', async () => {
  let reads = api();
  let html = await page();
  expect(html).toContain(`<p>${CHAIN_NOTE} <a href="/audit/compliance">Compliance report</a></p>`);
  expect(reads.filter(path => path === '/v1/edition')).toHaveLength(1);
  api({}, AUDITOR, PACKS, []);
  html = await page();
  expect(html).toContain(`<p>${CHAIN_NOTE}</p>`);
  reads = api({}, AUDITOR, ['agp.core', 'audit-trail']);
  html = await page();
  expect(html).toContain(`<p>${CHAIN_NOTE}</p>`);
  expect(reads).not.toContain('/v1/edition');
});
