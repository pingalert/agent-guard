import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import EditionPage from '../../app/(console)/setup/edition/page';
import { editionName, featureLabel, licenceDate, licenceState } from '../../areas/setup/edition';
import { EditionSummary } from '../../areas/setup/EditionSummary';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const labels = {
  'inventory.cross_vendor': 'Cross-vendor agent inventory',
  'identity.vendor_connectors': 'Identity vendor connectors',
  'oversight.maker_checker': 'Maker-checker change requests',
  'tenancy.multi_tenant': 'Multiple tenants',
  'evidence.signed_packs': 'Signed compliance evidence',
  'siem.sinks': 'SIEM export',
  'audit.object_lock': 'Audit archive object lock',
  'hybrid.data_planes': 'Hybrid data planes',
  'ops.fleet_status': 'Fleet status',
  'quota.editions': 'Edition quotas',
};
const oss = { edition: 'oss', status: 'oss', features: Object.keys(labels).map(id => ({ id, enabled: false })) };
const active = {
  edition: 'enterprise', status: 'active', licensee: 'North <Org>', trust: 'production',
  licence_id: '019348b2-4756-7a22-8163-123456789abc', not_before: '2027-01-01T00:00:00Z',
  expires_at: '2028-01-01T00:00:00Z', grace_until: '2028-01-15T00:00:00Z',
  features: Object.keys(labels).map(id => ({ id, enabled: id === 'inventory.cross_vendor' })),
};

async function page(response: Response, capabilities = ['entitlement.manage']) {
  const paths: string[] = [];
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('fetch', async (url: string) => {
    const path = new URL(url).pathname;
    paths.push(path);
    if (path === '/auth/session') return Response.json({
      principal_id: 'p', tenant_id: 't', display_name: 'Sam', role: 'admin', capabilities,
      idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-02T00:00:00Z',
    });
    return path === '/v1/edition' ? response : new Response(null, { status: 404 });
  });
  return { html: render(await EditionPage()), paths };
}

test('licenceState maps every status', () => {
  for (const [input, status, label] of [
    ['active', 'allowed', 'Active'], ['grace', 'pending', 'In grace period'],
    ['not_yet_valid', 'pending', 'Not yet valid'], ['expired', 'denied', 'Expired'],
    ['invalid', 'denied', 'Invalid'], ['oss', 'pending', 'Open source'],
    ['valid', 'denied', 'Unknown'], ['', 'denied', 'Unknown'], ['constructor', 'denied', 'Unknown'],
  ]) {
    const state = licenceState({ status: input });
    expect(state).toStrictEqual({ status, label });
    expect(licenceState({ status: input })).not.toBe(state);
  }
});

test('featureLabel covers the ten features and echoes an unknown id', () => {
  for (const [id, label] of Object.entries(labels)) expect(featureLabel(id)).toBe(label);
  for (const id of ['tenancy.other', 'constructor']) expect(featureLabel(id)).toBe(id);
});

test('invalid shows its reason as fixed copy', () => {
  const invalid = { ...oss, status: 'invalid' };
  for (const [reason, copy] of Object.entries({
    unreadable: 'The licence file could not be read.',
    oversized: 'The licence file is larger than the installation accepts.',
    malformed: 'The licence file is not a valid licence.',
    unknown_key: 'The licence is signed with a key this installation does not recognise.',
    signature: 'The licence signature does not match its contents.',
    dev_key: 'The licence is signed with a development key, which can sign only a development licence.',
    keyring: 'The installation could not load its licence keys.',
  })) {
    const html = render(<EditionSummary edition={{ ...invalid, reason }} />);
    expect(html).toContain(`<dt>Problem</dt><dd>${copy}</dd>`);
    expect(html).toContain('ag-badge ag-status-denied');
    expect(html).toContain('<span class="ag-badge-label">Invalid</span>');
  }
  for (const edition of [invalid, { ...invalid, reason: '<b>x</b>' }]) {
    const html = render(<EditionSummary edition={edition} />);
    expect(html).toContain('The licence could not be loaded.');
    expect(html).not.toMatch(/<b>x<\/b>|&lt;b&gt;/);
  }
  expect(render(<EditionSummary edition={{ ...active, reason: 'signature' }} />)).not.toContain('<dt>Problem</dt>');
});

test('the page offers no upload and names licence.secretName', async () => {
  const { html, paths } = await page(Response.json(active));
  expect(paths).toContain('/v1/edition');
  expect(html).toContain('<h1>Edition and licence</h1>');
  for (const code of ['licence.secretName', 'licence.json', 'helm upgrade']) {
    expect(html).toContain(`<code class="ag-code">${code}</code>`);
  }
  expect(html).not.toMatch(/<input|<form|type="file"|upload/i);
});

test('EditionSummary shows the licence fields in UTC', () => {
  const html = render(<EditionSummary edition={active} />);
  for (const text of [
    'ag-badge ag-status-allowed', '<span class="ag-badge-label">Active</span>', '<dd>Enterprise</dd>',
    'North &lt;Org&gt;', `<code class="ag-code">${active.licence_id}</code>`, 'aria-label="Copy licence ID"',
    'Production key', '2027-01-01 00:00:00 UTC to 2028-01-01 00:00:00 UTC',
    '<dt>Grace period ends</dt><dd>2028-01-15 00:00:00 UTC</dd>',
    '<dt>Cross-vendor agent inventory</dt><dd>On</dd>', '<dt>Edition quotas</dt><dd>Off</dd>',
  ]) expect(html).toContain(text);
  expect(html).not.toContain('>Allowed<');
  const open = render(<EditionSummary edition={oss} />);
  expect(open).not.toMatch(/Licensee|Licence ID|<dt>Valid<\/dt>|Grace period ends|Signed with/);
  for (const label of Object.values(labels)) expect(open).toContain(`<dt>${label}</dt><dd>Off</dd>`);
  expect(licenceDate('x')).toBe('Unknown time');
  expect(editionName('gold')).toBe('gold');
});

test('the edition page needs entitlement.manage', async () => {
  const { html, paths } = await page(Response.json(active), ['directory.read']);
  expect(html).toContain('<code class="ag-code">entitlement.manage</code>');
  expect(paths).not.toContain('/v1/edition');
});

test('the edition page shows the API outcome when the read fails', async () => {
  const request_id = '019348b2-4756-7a22-8163-123456789abd';
  const retry = 'href="/setup/edition">Try again</a>';
  const failed = await page(Response.json({ request_id }, { status: 503 }));
  expect(failed.html).toContain(request_id);
  expect(failed.html).toContain(retry);
  const denied = await page(Response.json({}, { status: 403 }));
  expect(denied.html).toContain('<code class="ag-code">entitlement.manage</code>');
  for (const response of [new Response(null), Response.json({ status: 1 })]) {
    expect((await page(response)).html).toContain(retry);
  }
});

test('EditionSummary ignores hostile feature values and names every key and edition', () => {
  const rows = (html: string) => html.slice(html.indexOf('aria-label="Features"'), html.indexOf('aria-label="Install a licence"'));
  for (const features of [{ id: 'siem.sinks', enabled: true }, 'siem.sinks', null]) {
    const html = render(<EditionSummary edition={{ ...oss, features: features as never }} />);
    expect(html).toContain('aria-label="Features"');
    expect(rows(html)).not.toContain('<dt>');
  }
  const hostile = rows(render(<EditionSummary edition={{ ...oss, features: [null, { id: 3 }, { id: 'x', enabled: 'yes' }] as never }} />));
  expect(hostile.match(/<dt>/g)).toHaveLength(1);
  expect(hostile).toContain('<dt>x</dt><dd>Off</dd>');
  expect(render(<EditionSummary edition={{ ...active, trust: 'development' }} />)).toContain('<dt>Signed with</dt><dd>Development key</dd>');
  expect(editionName('development')).toBe('Development');
  expect(editionName('evaluation')).toBe('Evaluation');
  expect(render(<EditionSummary edition={oss} />)).toContain(
    'under the key <code class="ag-code">licence.json</code>. Use a new Secret name for each licence.</li>');
});
