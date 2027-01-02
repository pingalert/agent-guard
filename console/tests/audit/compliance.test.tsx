import { readFileSync } from 'node:fs';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import CompliancePage from '../../app/(console)/audit/compliance/page';
import {
  CHAIN_BROKEN_TEXT, downloadHref, downloadName, NO_EVENTS_TEXT, NOT_JSON_TEXT, reportRequest, reportSummary, TOO_LARGE_TEXT,
  UNKNOWN_REASON_TEXT, VERIFY_MAX_BYTES, verifyReport,
} from '../../areas/audit/compliance';
import { REPORT_VERIFY_TEXT } from '../../areas/audit/labels';
import { VerifyAnswer, VerifyReport, VerifyReportView } from '../../areas/audit/VerifyReport';
import type { ComplianceReport } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0 }));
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
beforeEach(() => { vi.useFakeTimers({ now: new Date('2026-12-31T12:00:00.500Z'), toFake: ['Date'] }); });
afterEach(() => { hooks.slots = null; vi.useRealTimers(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const FUTURE = '2099-01-01T00:00:00Z';
const NOW = new Date('2026-12-31T12:00:00.500Z');
const DEC = { from: '2026-12-01T12:00:00Z', to: '2026-12-31T12:00:00Z' };
const REPORT: ComplianceReport = {
  version: 'compliance-report/v1', tenant_id: '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', window: DEC,
  decisions: { total: 7, by_outcome: { allowed: 4, denied: 2, failed: 0, flagged: 1 } },
  approvals: { granted: 3, refused: 1, expired: 2 },
  kill_events: { total: 1, by_scope: { agent_version: 0, agent: 1, tool: 0, purpose: 0, tenant: 0 } },
  attestation_failures: 5,
  audit_chain: { ok: true, events: 42, truncated: false, rows_checked: 42, cap: 200000, head_hash: 'ab'.repeat(32) },
  evidence_index: { source: 'assurance/index.md', source_sha256: 'cd'.repeat(32), rows: [{ gate: 'evidence-row-marker', key: 'k', task: 't' }] },
  manifest_sha256: 'ef'.repeat(32),
  signature: { key_id: 'verdict-2026', algorithm: 'ed25519', value: 'c2lnbmF0dXJl' },
};
const VERIFIED = { valid: true, key_id: 'verdict-2026', reason: 'verified' };
const REFUSAL = { code: 'ERROR_CODE_V1_PERMISSION_DENIED', message: 'enterprise licence required', request_id: '',
  details: ['feature:evidence.signed_packs'], reason_code: 'enterprise_licence_required' };
// A downloaded report keeps the server's escapes, number forms and trailing newline: the body must be these bytes.
const RAW = '{"version":"compliance-report/v1","note":"caf\\u00e9 \\u003cb\\u003e","count":1.0}\n';

type Call = { method: string; path: string; search: string; body: unknown; key: string | null; type: string | null };
function api(opts: { capabilities?: string[]; packs?: string[]; features?: unknown; report?: [number, unknown]; verify?: [number, unknown] } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    const headers = new Headers(init.headers);
    calls.push({ method, path: pathname, search, body: init.body, key: headers.get('Idempotency-Key'), type: headers.get('Content-Type') });
    if (pathname === '/auth/session') return Response.json({ principal_id: 'p-1', tenant_id: 't', role: 'auditor', display_name: 'Jordan',
      capabilities: opts.capabilities ?? ['audit.read'], idle_expires_at: FUTURE, absolute_expires_at: FUTURE });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.core', 'agp.policy', 'audit-trail']).map(pack_id => ({ pack_id, enabled: true })) });
    if (pathname === '/v1/edition') return Response.json({ edition: 'enterprise', status: 'active', features: opts.features ?? [{ id: 'evidence.signed_packs', enabled: true }] });
    if (pathname === '/v1/compliance/report') { const [status, body] = opts.report ?? [200, REPORT]; return Response.json(body, { status }); }
    if (pathname === '/v1/compliance/report/verify') { const [status, body] = opts.verify ?? [200, VERIFIED]; return Response.json(body, { status }); }
    return new Response(null, { status: 404 });
  });
  return calls;
}
const reads = (calls: Call[]) => calls.filter(call => call.path.startsWith('/v1/compliance'));
const posts = (calls: Call[]) => calls.filter(call => call.method === 'POST');
const page = async (query: Record<string, string | string[]> = {}) => render(await CompliancePage({ searchParams: Promise.resolve(query) }));
function control(canManageLicence = false) {
  hooks.index = 0;
  return VerifyReport({ canManageLicence }).props as Parameters<typeof VerifyReportView>[0];
}
async function choose(file: File) {
  hooks.slots = [];
  control().onChoose(file);
  control().onVerify();
  await vi.waitFor(() => { if (control().state.result === null) throw new Error('no answer yet'); });
}

test('verify posts the file text byte for byte', async () => {
  const calls = api();
  expect(await verifyReport(RAW, 'k-1')).toEqual({ kind: 'result', view: VERIFIED });
  expect(posts(calls)).toEqual([{ method: 'POST', path: '/v1/compliance/report/verify', search: '', body: RAW, key: 'k-1', type: 'application/json' }]);
  calls.length = 0;
  await choose(new File([RAW], 'report.json', { type: 'application/json' }));
  expect(control().state.result).toEqual({ kind: 'result', view: VERIFIED });
  control().onVerify();
  await vi.waitFor(() => expect(posts(calls)).toHaveLength(2));
  expect(posts(calls).map(call => call.body)).toEqual([RAW, RAW]);
  expect(posts(calls)[1].key).toBe(posts(calls)[0].key);
});

test('a file over 4 MiB is refused before sending', async () => {
  const calls = api();
  const limit = 4 * 1024 * 1024;
  expect(VERIFY_MAX_BYTES).toBe(limit);
  const full = `"${'a'.repeat(limit - 2)}"`;
  expect((await verifyReport(full, 'k')).kind).toBe('result');
  const over = `"${'é'.repeat(limit / 2)}"`;
  expect(over.length).toBeLessThan(limit);
  expect(await verifyReport(over, 'k')).toEqual({ kind: 'too_large' });
  await choose(new File([new Uint8Array(limit + 1)], 'big.json'));
  expect(control().state.result).toEqual({ kind: 'too_large' });
  expect(posts(calls)).toHaveLength(1);
  const html = render(<VerifyAnswer result={{ kind: 'too_large' }} canManageLicence={false} />);
  expect(html).toContain('<span class="ag-badge-label">Not checked</span>');
  expect(html).toContain(TOO_LARGE_TEXT);
});

test('non-JSON is refused before sending', async () => {
  const calls = api();
  for (const text of ['section,key,value\ndecisions,total,7\n', '{"version":', '']) expect(await verifyReport(text, 'k'), text).toEqual({ kind: 'not_json' });
  await choose(new File(['not json'], 'report.csv'));
  expect(control().state.result).toEqual({ kind: 'not_json' });
  expect(posts(calls)).toEqual([]);
  expect(render(<VerifyAnswer result={{ kind: 'not_json' }} canManageLicence={false} />)).toContain(NOT_JSON_TEXT);
});

test('the file content never appears in the page', async () => {
  const calls = api();
  const secret = '{"marker":"file-content-marker <script>alert(1)</script>"}';
  await choose(new File([secret], 'report.json'));
  const props = control();
  expect(Object.keys(props.state)).toEqual(['file', 'busy', 'result']);
  expect(JSON.stringify(props.state.result)).not.toContain('file-content-marker');
  const html = render(<VerifyReportView {...props} />);
  expect(html).toContain(REPORT_VERIFY_TEXT.verified);
  expect(html).not.toContain('file-content-marker');
  expect(html).not.toContain('<script');
  expect(calls.every(call => !call.search.includes('marker'))).toBe(true);
  const built = await page(DEC);
  expect(built).toContain('<dt>Rows</dt><dd>1</dd>');
  expect(built).not.toContain('evidence-row-marker');
  for (const file of ['areas/audit/VerifyReport.tsx', 'areas/audit/compliance.ts']) {
    const source = readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8');
    expect(source, file).not.toMatch(/localStorage|sessionStorage|console\.|dangerouslySetInnerHTML|Toast/);
  }
});

test('each report verify reason renders its badge and copy', () => {
  const expected: Record<string, [boolean, string, string]> = {
    verified: [true, 'allowed', 'Verified'], retired_key: [true, 'allowed', 'Verified with a retired key'], unsigned: [false, 'pending', 'Not signed'],
    manifest_mismatch: [false, 'denied', 'Not verified'], tenant_mismatch: [false, 'denied', 'Not verified'], unknown_key: [false, 'denied', 'Not verified'],
    key_expired: [false, 'denied', 'Not verified'], invalid_signature: [false, 'denied', 'Not verified'], invalid_body: [false, 'denied', 'Not verified'],
  };
  expect(Object.keys(expected)).toEqual(Object.keys(REPORT_VERIFY_TEXT));
  for (const [reason, [valid, status, label]] of Object.entries(expected)) {
    const html = render(<VerifyAnswer result={{ kind: 'result', view: { valid, key_id: 'verdict-2026', reason: reason as 'verified' } }} canManageLicence={false} />);
    expect(html, reason).toContain(`class="ag-badge ag-status-${status}"`);
    expect(html, reason).toContain(`<span class="ag-badge-label">${label}</span>`);
    expect(html, reason).toContain(`<p>${REPORT_VERIFY_TEXT[reason]}</p>`);
    expect(html, reason).toContain('<code class="ag-code">verdict-2026</code>');
    expect(html, reason).not.toContain(UNKNOWN_REASON_TEXT);
  }
  const lying = render(<VerifyAnswer result={{ kind: 'result', view: { valid: true, key_id: '', reason: 'manifest_mismatch' } }} canManageLicence={false} />);
  expect(lying).toContain('class="ag-badge ag-status-denied"');
  expect(lying).not.toContain('Signing key');
  const unknown = render(<VerifyAnswer result={{ kind: 'result', view: { valid: true, key_id: 'k', reason: 'later_reason' as 'verified' } }} canManageLicence={false} />);
  expect(unknown).toContain('class="ag-badge ag-status-denied"');
  expect(unknown).toContain(UNKNOWN_REASON_TEXT);
  expect(unknown).toContain('<code class="ag-code">later_reason</code>');
});

test('no window shows the form and makes no read', async () => {
  const calls = api();
  const html = await page();
  expect(reads(calls)).toEqual([]);
  expect(html).toContain('<h1>Compliance report</h1>');
  expect(html).toContain('<form class="ag-form" aria-label="Filters" action="/audit/compliance" method="get">');
  expect(html).toMatch(/<input(?=[^>]*name="from")(?=[^>]*value="2026-12-01T12:00:00")[^>]*>/);
  expect(html).toMatch(/<input(?=[^>]*name="to")(?=[^>]*value="2026-12-31T12:00:00")[^>]*>/);
  expect(html).toContain('href="/audit/compliance?from=2026-12-24T12%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z">Last 7 days</a>');
  expect(html).toContain('href="/audit/compliance?from=2026-12-01T12%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z">Last 30 days</a>');
  expect(html).toContain('href="/audit/compliance?from=2026-10-02T12%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z">Last 90 days</a>');
  expect(html).not.toContain('Download JSON');
  expect(html).toContain('<h2 class="ag-detail-title">Verify a downloaded report</h2>');
  expect(html).toMatch(/<input(?=[^>]*type="file")(?=[^>]*accept="application\/json,.json")[^>]*>/);
  expect(html).toContain('<button type="button" class="ag-button ag-button-primary" disabled="">Verify</button>');
  for (const query of [{ from: '', to: '' }, { format: 'csv' }] as Record<string, string>[]) await page(query);
  expect(reads(calls)).toEqual([]);
  expect(reportRequest(new URLSearchParams(''), NOW)).toEqual({ kind: 'form', window: DEC });
  expect(reportRequest(new URLSearchParams('from=2026-12-01T12:00:00Z&to=2026-12-31T12:00:00Z'), NOW)).toEqual({ kind: 'build', window: DEC });
});

test('a 93-day window renders the bad-address state', async () => {
  const calls = api();
  for (const query of [{ from: '2026-09-29T12:00:00Z', to: '2026-12-31T12:00:00Z' }, { from: '2026-12-01T12:00:00Z' },
    { from: '2026-12-31T12:00:00Z', to: '2026-12-01T12:00:00Z' }, { from: ['2026-12-01T12:00:00Z', '2026-12-02T12:00:00Z'], to: '2026-12-31T12:00:00Z' },
    { from: 'yesterday', to: '2026-12-31T12:00:00Z' }] as Record<string, string | string[]>[]) {
    const html = await page(query);
    expect(html, JSON.stringify(query)).toContain('This list address is not valid');
    expect(html).toContain('<a class="ag-button" href="/audit/compliance">Choose a window</a>');
  }
  expect(reads(calls)).toEqual([]);
  expect(reportRequest(new URLSearchParams('from=2026-09-29T12:00:00Z&to=2026-12-31T12:00:00Z'), NOW)).toEqual({ kind: 'invalid' });
  await page({ from: '2026-09-30T12:00:00Z', to: '2026-12-31T12:00:00Z' });
  expect(reads(calls).map(call => call.search)).toEqual(['?from=2026-09-30T12%3A00%3A00Z&to=2026-12-31T12%3A00%3A00Z']);
});

test('download links carry the window and format and have a download name', async () => {
  const calls = api();
  const html = await page({ from: '2026-12-01T12:00', to: '2026-12-31T12:00:00' });
  expect(reads(calls).map(call => `${call.method} ${call.path}${call.search}`)).toEqual(['GET /v1/compliance/report?from=2026-12-01T12%3A00%3A00Z&to=2026-12-31T12%3A00%3A00Z']);
  expect(html).toContain('<a class="ag-button ag-button-primary" href="/v1/compliance/report?from=2026-12-01T12%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z&amp;format=json" download="compliance-report-2026-12-01-2026-12-31.json">Download JSON</a>');
  expect(html).toContain('<a class="ag-button" href="/v1/compliance/report?from=2026-12-01T12%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z&amp;format=csv" download="compliance-report-2026-12-01-2026-12-31.csv">Download CSV</a>');
  expect(downloadHref(DEC, 'csv')).toBe('/v1/compliance/report?from=2026-12-01T12%3A00%3A00Z&to=2026-12-31T12%3A00%3A00Z&format=csv');
  expect(downloadName({ from: '2026-10-02T00:00:00Z', to: '2026-12-31T00:00:00Z' }, 'json')).toBe('compliance-report-2026-10-02-2026-12-31.json');
});

test('a built report shows its summary and keeps the evidence rows out of the page', async () => {
  const calls = api({ report: [200, { ...REPORT, decisions: { total: 9, by_outcome: { zz_later: 2, flagged: 1, failed: 0, denied: 2, allowed: 4 } } }] });
  const html = await page(DEC);
  expect(reads(calls)).toHaveLength(1);
  for (const text of ['2026-12-01 12:00:00 UTC to 2026-12-31 12:00:00 UTC', '<dt>Total</dt><dd>9</dd>', '<dt>Approvals granted</dt><dd>3</dd>',
    '<dt>Approvals refused</dt><dd>1</dd>', '<dt>Approvals expired</dt><dd>2</dd>', '<dt>Attestation failures</dt><dd>5</dd>',
    '<dt>Agent</dt><dd>1</dd>', '<dt>Whole organisation</dt><dd>0</dd>', '<dt>Rows</dt><dd>1</dd>', `<code class="ag-code">${'cd'.repeat(32)}</code>`,
    `<code class="ag-code">${'ef'.repeat(32)}</code>`, '<span class="ag-badge-label">Chain intact</span>', 'Checked 42 events: every event matches its hash']) {
    expect(html).toContain(text);
  }
  const order = ['<dt>Allowed</dt><dd>4</dd>', '<dt>Denied</dt><dd>2</dd>', '<dt>Failed</dt><dd>0</dd>', '<dt>Flagged</dt><dd>1</dd>', '<dt>zz_later</dt><dd>2</dd>'];
  const at = order.map(text => html.indexOf(text));
  expect(at.every(index => index > 0)).toBe(true);
  expect([...at].sort((a, b) => a - b)).toEqual(at);
  expect(html).not.toContain('evidence-row-marker');
  expect(html).not.toContain('assurance/index.md');
});

test('a broken chain shows the sequence and reason as text', async () => {
  api({ report: [200, { ...REPORT, audit_chain: { ok: false, events: 12, truncated: false, rows_checked: 0, cap: 200000, broken_at_sequence: 4711, reason: 'event hash mismatch <b>' } }] });
  const html = await page(DEC);
  expect(html).toContain('class="ag-badge ag-status-denied"');
  expect(html).toContain('<span class="ag-badge-label">Chain broken at sequence 4711</span>');
  expect(html).toContain('<dt>Reason</dt><dd><code class="ag-code">event hash mismatch &lt;b&gt;</code></dd>');
  expect(html).toContain(CHAIN_BROKEN_TEXT);
  expect(html).not.toContain('Chain intact');
  const chain = (audit_chain: ComplianceReport['audit_chain']) => reportSummary({ ...REPORT, audit_chain }).chain;
  expect(chain({ ok: false, events: 0, truncated: false, rows_checked: 0, cap: 9, reason: 'first event does not link to a prior event' }))
    .toEqual({ badge: { status: 'denied', label: 'Chain broken' }, text: CHAIN_BROKEN_TEXT, reason: 'first event does not link to a prior event' });
  expect(chain({ ok: true, events: 200000, truncated: true, rows_checked: 200000, cap: 200000, reason: 'window exceeds the verification bound' }))
    .toEqual({ badge: { status: 'allowed', label: 'Chain intact' }, text: 'Checked the first 200000 events, the most one report checks. Later events in this window were not checked.', reason: null });
  expect(chain({ ok: true, events: 0, truncated: false, rows_checked: 0, cap: 9, reason: 'no audit events in window' }))
    .toEqual({ badge: { status: 'pending', label: 'No events' }, text: NO_EVENTS_TEXT, reason: null });
  expect(chain({ ok: true, events: 1, truncated: false, rows_checked: 1, cap: 9 }).text).toBe('Checked 1 event: every event matches its hash and links to the one before it.');
});

test('an unsigned report shows Not signed', async () => {
  api({ report: [200, { ...REPORT, signature: null }] });
  const html = await page(DEC);
  expect(html).toContain('<dt>Signature</dt><dd><span class="ag-badge ag-status-pending">');
  expect(html).toContain('<span class="ag-badge-label">Not signed</span>');
  expect(html).toContain('<dt>Signing key</dt><dd>None</dd>');
  expect(reportSummary(REPORT).signature).toEqual({ badge: { status: 'allowed', label: 'Signed' }, keyId: 'verdict-2026' });
});

test('without evidence.signed_packs the page shows LicenceRequired and makes no report read', async () => {
  for (const features of [[{ id: 'evidence.signed_packs', enabled: false }], [{ id: 'siem.sinks', enabled: true }], [{ id: 'evidence.signed_packs', enabled: 'true' }]]) {
    const calls = api({ features });
    const html = await page(DEC);
    expect(html).toContain('<h1>Compliance report</h1>');
    expect(html).toContain('Not included in your licence');
    expect(html).toContain('<strong>Signed compliance evidence</strong>');
    expect(html).toContain('Ask an administrator about the licence.');
    expect(html).not.toContain('<form');
    expect(html).not.toContain('Verify a downloaded report');
    expect(calls.map(call => call.path)).toContain('/v1/edition');
    expect(reads(calls)).toEqual([]);
  }
  api({ features: [], capabilities: ['audit.read', 'entitlement.manage'] });
  expect(await page()).toContain('<a class="ag-button" href="/setup/edition">Edition and licence</a>');
});

test('a 403 enterprise_licence_required renders LicenceRequired', async () => {
  api({ report: [403, REFUSAL], verify: [403, REFUSAL], capabilities: ['audit.read', 'entitlement.manage'] });
  const html = await page(DEC);
  expect(html).toContain('Not included in your licence');
  expect(html).toContain('<a class="ag-button" href="/setup/edition">Edition and licence</a>');
  expect(html).not.toContain('You do not have permission');
  await choose(new File([RAW], 'report.json'));
  const answer = render(<VerifyReportView {...control(true)} />);
  expect(answer).toContain('<strong>Signed compliance evidence</strong>');
  expect(answer).toContain('href="/setup/edition"');
  api({ report: [403, { ...REFUSAL, reason_code: undefined, details: [] }] });
  const denied = await page(DEC);
  expect(denied).toContain('<code class="ag-code">audit.read</code>');
  expect(denied).not.toContain('Not included in your licence');
});

test('a report the console cannot read renders the retry state', async () => {
  for (const report of [[200, { ...REPORT, audit_chain: null }], [200, { ...REPORT, evidence_index: { source: 's', source_sha256: 'x' } }], [503, { details: [] }]] as [number, unknown][]) {
    api({ report });
    const html = await page(DEC);
    expect(html).toContain('Something went wrong');
    expect(html).toContain('href="/audit/compliance?from=2026-12-01T12%3A00%3A00Z&amp;to=2026-12-31T12%3A00%3A00Z">Try again</a>');
  }
});
