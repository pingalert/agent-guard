import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { EDITION_STATUSES, FEATURES, editionBadge, parseEdition } from '../../lib/api/edition';
import { licenceRequired } from '../../lib/api/licence';
import { vendorForKind } from '../../lib/api/vendors';
import { toInventoryRow } from '../../lib/api/agents';
import { failureCopy } from '../../lib/api/gov';
import { EditionPanel } from '../../components/edition/EditionPanel';
import { LicenceRequired } from '../../components/ui/LicenceRequired';
import { filterBySource } from '../../components/agents/SourceFilter';

const features = (on: string[]) => FEATURES.map((f) => ({ id: f.id, enabled: on.includes(f.id) }));
const ent = (over: Record<string, unknown> = {}) => ({
  edition: 'enterprise', status: 'active', trust: 'production', licence_id: 'lic-1', licensee: 'Acme Corp',
  not_before: '2026-01-01T00:00:00Z', expires_at: '2027-01-01T00:00:00Z', grace_until: '2027-01-15T00:00:00Z', max_tenants: 0,
  features: features(FEATURES.map((f) => f.id)), ...over,
});

describe('parseEdition', () => {
  it('maps the OSS body with every feature locked', () => {
    const e = parseEdition({ edition: 'oss', status: 'oss', features: features([]) })!;
    expect(e.edition).toBe('oss');
    expect(e.features).toHaveLength(10);
    expect(e.features.every((f) => !f.enabled)).toBe(true);
    expect(editionBadge(e).label).toBe('OSS');
  });

  it('maps every status with its badge', () => {
    const labels: Record<string, string> = {
      active: 'Enterprise', grace: 'Enterprise (grace)', expired: 'Enterprise (expired)',
      not_yet_valid: 'Enterprise (not yet valid)', invalid: 'Enterprise (invalid licence)',
    };
    for (const status of EDITION_STATUSES.filter((s) => s !== 'oss')) {
      const e = parseEdition(ent({ status, reason: status === 'invalid' ? 'bad signature' : undefined }))!;
      expect(e.status).toBe(status);
      expect(editionBadge(e).label).toBe(labels[status]);
    }
    expect(parseEdition(ent({ status: 'invalid', reason: 'bad signature' }))!.reason).toBe('bad signature');
  });

  it('shows a development licence in the badge and keeps the licence fields', () => {
    const e = parseEdition(ent({ trust: 'development' }))!;
    expect(editionBadge(e).label).toBe('Enterprise (development)');
    expect(e).toMatchObject({ licensee: 'Acme Corp', licenceId: 'lic-1', maxTenants: 0, graceUntil: '2027-01-15T00:00:00Z' });
  });

  it('reads the licence editions development and evaluation as enterprise (control-api echoes the licence edition)', () => {
    const dev = parseEdition(ent({ edition: 'development', trust: 'development' }))!;
    expect(dev.edition).toBe('enterprise');
    expect(editionBadge(dev).label).toBe('Enterprise (development)');
    expect(parseEdition(ent({ edition: 'evaluation' }))!.edition).toBe('enterprise');
  });

  it('fails closed: unknown status is invalid, missing features are locked, junk is null', () => {
    expect(parseEdition(ent({ status: 'weird' }))!.status).toBe('invalid');
    expect(parseEdition(ent({ features: [{ id: 'siem.sinks', enabled: true }] }))!.features.filter((f) => f.enabled).map((f) => f.id)).toEqual(['siem.sinks']);
    expect(parseEdition(null)).toBeNull();
    expect(parseEdition({ edition: 'mystery' })).toBeNull();
  });

  it('lists the ten features in display order', () => {
    expect(FEATURES.map((f) => f.id)).toEqual(['inventory.cross_vendor', 'identity.vendor_connectors', 'oversight.maker_checker', 'tenancy.multi_tenant',
      'evidence.signed_packs', 'siem.sinks', 'audit.object_lock', 'hybrid.data_planes', 'ops.fleet_status', 'quota.editions']);
  });
});

describe('licence required mapping', () => {
  const body = { code: 'forbidden', message: 'licence required', reason_code: 'enterprise_licence_required', details: ['feature:siem.sinks'] };
  it('maps a 403 with the reason code to its feature', () => {
    expect(licenceRequired(403, body)).toEqual({ feature: 'siem.sinks' });
  });
  it('ignores other 403s and other statuses', () => {
    expect(licenceRequired(403, { ...body, reason_code: 'forbidden' })).toBeNull();
    expect(licenceRequired(404, body)).toBeNull();
    expect(licenceRequired(403, null)).toBeNull();
  });
  it('failureCopy and the panel name the feature and link to the Edition page', () => {
    const copy = failureCopy('Create', { ok: false, status: 403, code: '', message: '', details: ['feature:siem.sinks'], licence: { feature: 'siem.sinks' } });
    expect(copy).toContain('licence required (feature: siem.sinks)');
    const html = renderToStaticMarkup(<LicenceRequired feature="siem.sinks" />);
    expect(html).toContain('Enterprise feature — licence required');
    expect(html).toContain('feature: <code>siem.sinks</code>');
    expect(html).toContain('href="/operator/edition"');
  });
});

describe('kind to vendor', () => {
  it('maps the registry kinds and leaves others alone', () => {
    expect(vendorForKind('aws_agent_registry')).toEqual({ vendor: 'aws', label: 'AWS' });
    expect(vendorForKind('google_agent_registry')).toEqual({ vendor: 'google', label: 'Google' });
    expect(vendorForKind('slack')).toBeNull();
    expect(vendorForKind('toString')).toBeNull();
  });
  it('carries vendor, region and account onto the inventory row and filters by source', () => {
    const aws = toInventoryRow({ id: 'a', name: 'bedrock-1', origin: 'shadow', connector_kind: 'aws_agent_registry', region: 'us-east-1', account: '1234' });
    const plain = toInventoryRow({ id: 'b', name: 'mine', origin: 'hosted', attachment_mode: 'hosted' });
    expect(aws).toMatchObject({ vendor: 'aws', region: 'us-east-1', account: '1234', available_actions: [] });
    expect(plain.vendor).toBeNull();
    expect(filterBySource([aws, plain], 'aws')).toEqual([aws]);
    expect(filterBySource([aws, plain], 'registry')).toEqual([plain]);
    expect(filterBySource([aws, plain], 'all')).toHaveLength(2);
  });
});

describe('EditionPanel', () => {
  it('renders OSS with every feature locked and no licence rows', () => {
    const edition = parseEdition({ edition: 'oss', status: 'oss', features: features([]) })!;
    const html = renderToStaticMarkup(<EditionPanel result={{ status: 'ok', edition }} />);
    expect(html).toContain('data-edition="oss"');
    expect(html.match(/Locked \(enterprise\)/g)).toHaveLength(10);
    expect(html).not.toContain('Licensee');
    expect(html).not.toContain('dev-licence-banner');
  });
  it('renders an enterprise licence with enabled features', () => {
    const edition = parseEdition(ent({ features: features(['siem.sinks']) }))!;
    const html = renderToStaticMarkup(<EditionPanel result={{ status: 'ok', edition }} />);
    expect(html).toContain('Acme Corp');
    expect(html).toContain('Unlimited');
    expect(html.match(/>Enabled</g)).toHaveLength(1);
    expect(html.match(/Locked \(enterprise\)/g)).toHaveLength(9);
  });
  it('shows the development licence banner and the grace state', () => {
    const dev = renderToStaticMarkup(<EditionPanel result={{ status: 'ok', edition: parseEdition(ent({ trust: 'development', status: 'grace' }))! }} />);
    expect(dev).toContain('dev-licence-banner');
    expect(dev).toContain('Enterprise (grace)');
  });
  it('says so when the build has no edition endpoint', () => {
    expect(renderToStaticMarkup(<EditionPanel result={{ status: 'not_available' }} />)).toContain('not available on this build');
  });
});
