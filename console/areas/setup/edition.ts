import { type Status, utcTitle } from '../../design';

const STATES = new Map<string, { status: Status; label: string }>([
  ['active', { status: 'allowed', label: 'Active' }],
  ['grace', { status: 'pending', label: 'In grace period' }],
  ['not_yet_valid', { status: 'pending', label: 'Not yet valid' }],
  ['expired', { status: 'denied', label: 'Expired' }],
  ['invalid', { status: 'denied', label: 'Invalid' }],
  ['oss', { status: 'pending', label: 'Open source' }],
]);

export function licenceState(e: { status: string }): { status: Status; label: string } {
  const found = STATES.get(e.status);
  return found ? { ...found } : { status: 'denied', label: 'Unknown' };
}

const FEATURES = new Map<string, string>([
  ['inventory.cross_vendor', 'Cross-vendor agent inventory'],
  ['identity.vendor_connectors', 'Identity vendor connectors'],
  ['oversight.maker_checker', 'Maker-checker change requests'],
  ['tenancy.multi_tenant', 'Multiple tenants'],
  ['evidence.signed_packs', 'Signed compliance evidence'],
  ['siem.sinks', 'SIEM export'],
  ['audit.object_lock', 'Audit archive object lock'],
  ['hybrid.data_planes', 'Hybrid data planes'],
  ['ops.fleet_status', 'Fleet status'],
  ['quota.editions', 'Edition quotas'],
]);

export function featureLabel(id: string): string {
  return FEATURES.get(id) ?? id;
}

const INVALID_FALLBACK = 'The licence could not be loaded.';
const REASONS = new Map<string, string>([
  ['unreadable', 'The licence file could not be read.'],
  ['oversized', 'The licence file is larger than the installation accepts.'],
  ['malformed', 'The licence file is not a valid licence.'],
  ['unknown_key', 'The licence is signed with a key this installation does not recognise.'],
  ['signature', 'The licence signature does not match its contents.'],
  ['dev_key', 'The licence is signed with a development key, which can sign only a development licence.'],
  ['keyring', 'The installation could not load its licence keys.'],
]);

export function invalidReasonText(reason: string | undefined): string {
  return REASONS.get(reason ?? '') ?? INVALID_FALLBACK;
}

const EDITIONS = new Map<string, string>([
  ['oss', 'Open source'],
  ['enterprise', 'Enterprise'],
  ['evaluation', 'Evaluation'],
  ['development', 'Development'],
]);

export function editionName(edition: string): string {
  return EDITIONS.get(edition) ?? edition;
}

export function licenceDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unknown time' : utcTitle(date);
}
