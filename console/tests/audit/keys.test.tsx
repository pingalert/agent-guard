import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import CompliancePage from '../../app/(console)/audit/compliance/page';
import KeysPage from '../../app/(console)/audit/keys/page';
import { keyRows, SIGNING_UNAVAILABLE_TEXT, SIGNING_UNAVAILABLE_TITLE } from '../../areas/audit/keys';
import type { PublicKeyView } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const FUTURE = '2099-01-01T00:00:00Z';
const REQUEST_ID = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b';
const TENANT = '0190a1b2-c3d4-7e5f-8a9b-000000000001';
const KEYS: PublicKeyView = {
  algorithm: 'ed25519', key_id: 'verdict-2026', public_key: 'aa'.repeat(32), keys: [
    { algorithm: 'ed25519', key_id: 'verdict-2026', public_key: 'aa'.repeat(32), status: 'active', not_after: null, tenant_id: null },
    { algorithm: 'ed25519', key_id: 'dp-eu-1', public_key: 'bb'.repeat(32), status: 'active', not_after: '2027-06-30T00:00:00Z', tenant_id: TENANT },
    { algorithm: 'ed25519', key_id: 'verdict-2025', public_key: 'cc'.repeat(32), status: 'retired', not_after: '2026-01-01T00:00:00Z', tenant_id: null },
  ],
};

function api(opts: { capabilities?: string[]; packs?: string[]; key?: [number, unknown] } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const paths: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname } = new URL(url);
    paths.push(pathname);
    if (pathname === '/auth/session') return Response.json({ principal_id: 'p-1', tenant_id: 't', role: 'auditor', display_name: 'Jordan',
      capabilities: opts.capabilities ?? ['audit.read'], idle_expires_at: FUTURE, absolute_expires_at: FUTURE });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.core', 'agp.policy', 'audit-trail']).map(pack_id => ({ pack_id, enabled: true })) });
    if (pathname === '/v1/edition') return Response.json({ edition: 'enterprise', status: 'active', features: [{ id: 'evidence.signed_packs', enabled: true }] });
    if (pathname === '/v1/governance/verdicts/public-key') { const [status, body] = opts.key ?? [200, KEYS]; return Response.json(body, { status }); }
    return new Response(null, { status: 404 });
  });
  return paths;
}
const reads = (paths: string[]) => paths.filter(path => path.startsWith('/v1/'));
const keys = async () => render(await KeysPage());
const compliance = async () => render(await CompliancePage({ searchParams: Promise.resolve({ from: '2026-12-01T12:00:00Z', to: '2026-12-31T12:00:00Z' }) }));

test('keys mark the current key the platform keys and the retired keys', async () => {
  expect(keyRows(KEYS)).toEqual([
    { keyId: 'verdict-2026', publicKey: 'aa'.repeat(32), status: { status: 'allowed', label: 'Active' }, notAfter: null, scope: 'Platform', current: true },
    { keyId: 'dp-eu-1', publicKey: 'bb'.repeat(32), status: { status: 'allowed', label: 'Active' }, notAfter: '2027-06-30T00:00:00Z', scope: 'This organisation', current: false },
    { keyId: 'verdict-2025', publicKey: 'cc'.repeat(32), status: { status: 'pending', label: 'Retired' }, notAfter: '2026-01-01T00:00:00Z', scope: 'Platform', current: false },
  ]);
  expect(keyRows({ ...KEYS, keys: [{ ...KEYS.keys[0], status: 'revoked' as 'active' }] })[0].status).toEqual({ status: 'pending', label: 'revoked' });
  const paths = api();
  const html = await keys();
  expect(reads(paths)).toEqual(['/v1/governance/verdicts/public-key']);
  for (const text of ['<h1>Verdict keys</h1>', '<a class="ag-button" href="/audit/keys">Refresh</a>', '<dt>Algorithm</dt><dd>Ed25519</dd>',
    'aria-label="Copy public key"', '<caption class="ag-table-caption">Keyring</caption>', '<td>No end date</td>', '<td>2026-01-01 00:00:00 UTC</td>',
    '<td>This organisation</td>', '<span class="ag-badge-label">Retired</span>']) {
    expect(html).toContain(text);
  }
  expect(html.match(/<td>Yes<\/td>/g)).toHaveLength(1);
  const retired = html.slice(html.indexOf('verdict-2025'));
  expect(retired.slice(0, retired.indexOf('</tr>'))).toMatch(/Retired.*2026-01-01 00:00:00 UTC.*<td>Platform<\/td>/);
  const current = html.slice(html.indexOf('<tbody>'));
  expect(current.slice(0, current.indexOf('</tr>'))).toMatch(/verdict-2026.*<td>Yes<\/td>.*<td>No end date<\/td><td>Platform<\/td>/);
});

test('a 503 verdict_signing_unavailable shows its copy', async () => {
  api({ key: [503, { code: 'ERROR_CODE_V1_UNAVAILABLE', message: 'unavailable', request_id: REQUEST_ID, details: ['verdict_signing_unavailable'] }] });
  const html = await keys();
  expect(html).toContain('<h1>Verdict keys</h1>');
  expect(html).toContain(`<p class="ag-empty-title">${SIGNING_UNAVAILABLE_TITLE}</p>`);
  expect(html).toContain(SIGNING_UNAVAILABLE_TEXT);
  expect(html).not.toContain('Something went wrong');
  for (const body of [{ request_id: REQUEST_ID, details: [] }, { request_id: REQUEST_ID, details: ['policy_sandbox_unavailable'] }]) {
    api({ key: [503, body] });
    const other = await keys();
    expect(other).toContain('Something went wrong');
    expect(other).toContain(REQUEST_ID);
    expect(other).not.toContain(SIGNING_UNAVAILABLE_TITLE);
  }
  api({ key: [500, { request_id: REQUEST_ID, details: ['verdict_signing_unavailable'] }] });
  expect(await keys()).not.toContain(SIGNING_UNAVAILABLE_TITLE);
  api({ key: [200, { ...KEYS, keys: 'none' }] });
  expect(await keys()).toContain('Something went wrong');
});

test('with agp.policy off compliance and keys render not found', async () => {
  const paths = api({ packs: ['agp.core', 'audit-trail'], capabilities: ['audit.read', 'agent.manage', 'entitlement.manage'] });
  for (const html of [await compliance(), await keys()]) {
    expect(html).toContain('Not found');
    expect(html).not.toContain('<h1>');
  }
  expect(reads(paths)).toEqual([]);
});

test('roles without access get permission denied before any read', async () => {
  const operator = api({ capabilities: ['agent.manage', 'kill.manage'] });
  const html = await compliance();
  expect(html).toContain('<code class="ag-code">audit.read</code>');
  expect(reads(operator)).toEqual([]);
  expect(await keys()).toContain('<h1>Verdict keys</h1>');
  const approver = api({ capabilities: ['change_request.decide'] });
  for (const denied of [await compliance(), await keys()]) {
    expect(denied).toContain('You do not have permission');
    expect(denied).toContain('<code class="ag-code">audit.read</code>');
  }
  expect(reads(approver)).toEqual([]);
});
