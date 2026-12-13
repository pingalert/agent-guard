// Editions: GET /v1/edition (session cookie auth, Cache-Control no-store) reports the edition,
// the licence status and the ten enterprise features. A 404 or an unreachable control API means
// "not available on this build": nothing is guessed.
import { serverTransport } from './transport';

export const EDITION_STATUSES = ['oss', 'active', 'grace', 'expired', 'not_yet_valid', 'invalid'] as const;
export type EditionStatus = (typeof EDITION_STATUSES)[number];

export type FeatureInfo = { id: string; label: string; description: string };

/** The ten feature ids in display order, each with a label and a one-line description. */
export const FEATURES: readonly FeatureInfo[] = [
  { id: 'inventory.cross_vendor', label: 'Cross-vendor agent inventory', description: 'Discover agents in AWS and Google agent registries alongside your own estate.' },
  { id: 'identity.vendor_connectors', label: 'Vendor identity connectors', description: 'Bind agent identities to vendor identity providers and directories.' },
  { id: 'oversight.maker_checker', label: 'Break-glass and SoD matrix', description: 'Break-glass access and the segregation-of-duties matrix for maker-checker oversight.' },
  { id: 'tenancy.multi_tenant', label: 'Multi-tenant', description: 'Onboard and operate more than one tenant on one control plane.' },
  { id: 'evidence.signed_packs', label: 'Signed evidence packs', description: 'Export compliance evidence as signed, verifiable packs.' },
  { id: 'siem.sinks', label: 'SIEM sinks', description: 'Stream audit events to your SIEM through event subscriptions.' },
  { id: 'audit.object_lock', label: 'Audit object lock', description: 'Write the audit trail to immutable (object-locked) storage.' },
  { id: 'hybrid.data_planes', label: 'Hybrid data planes', description: 'Run agent work inside your own network with registered hybrid runtimes.' },
  { id: 'ops.fleet_status', label: 'Fleet status', description: 'Fleet-wide health and status across all control-plane replicas.' },
  { id: 'quota.editions', label: 'Edition quotas', description: 'Quota and limits that follow the licensed edition.' },
];

export type FeatureState = FeatureInfo & { enabled: boolean };

export type EditionView = {
  edition: 'oss' | 'enterprise';
  status: EditionStatus;
  trust: 'production' | 'development' | null;
  reason: string;
  licenceId: string;
  licensee: string;
  notBefore: string;
  expiresAt: string;
  graceUntil: string;
  maxTenants: number | null;
  features: FeatureState[];
};

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const s = (v: unknown): string => (typeof v === 'string' ? v : '');

/** Maps a /v1/edition body; null when it is not an edition body at all. Unknown features are ignored; missing ones read as locked. */
export function parseEdition(body: unknown): EditionView | null {
  if (!isObj(body)) return null;
  // control-api echoes the licence's own edition (internal/shared/edition: enterprise, evaluation, development);
  // every licensed edition shows as enterprise, with trust telling development from production.
  const edition = ['enterprise', 'evaluation', 'development'].includes(s(body.edition)) ? 'enterprise' : body.edition === 'oss' ? 'oss' : null;
  if (!edition) return null;
  const status: EditionStatus = (EDITION_STATUSES as readonly string[]).includes(s(body.status)) ? (s(body.status) as EditionStatus) : 'invalid';
  const wire = new Map<string, boolean>();
  if (Array.isArray(body.features)) for (const f of body.features) if (isObj(f) && typeof f.id === 'string') wire.set(f.id, f.enabled === true);
  return {
    edition, status,
    trust: body.trust === 'production' || body.trust === 'development' ? body.trust : null,
    reason: s(body.reason),
    licenceId: s(body.licence_id), licensee: s(body.licensee),
    notBefore: s(body.not_before), expiresAt: s(body.expires_at), graceUntil: s(body.grace_until),
    maxTenants: typeof body.max_tenants === 'number' ? body.max_tenants : null,
    features: FEATURES.map((f) => ({ ...f, enabled: wire.get(f.id) === true })),
  };
}

/** Header badge text: OSS / Enterprise / Enterprise (grace) / Enterprise (development), with the problem states named. */
export function editionBadge(e: EditionView): { label: string; tone: 'neutral' | 'success' | 'warning' | 'danger' | 'info' } {
  if (e.edition === 'oss') return { label: 'OSS', tone: 'neutral' };
  if (e.status === 'grace') return { label: 'Enterprise (grace)', tone: 'warning' };
  if (e.status === 'expired') return { label: 'Enterprise (expired)', tone: 'danger' };
  if (e.status === 'not_yet_valid') return { label: 'Enterprise (not yet valid)', tone: 'warning' };
  if (e.status === 'invalid') return { label: 'Enterprise (invalid licence)', tone: 'danger' };
  if (e.trust === 'development') return { label: 'Enterprise (development)', tone: 'info' };
  return { label: 'Enterprise', tone: 'success' };
}

export type EditionResult = { status: 'ok'; edition: EditionView } | { status: 'unauthorized' } | { status: 'not_available' } | { status: 'unavailable' };

export async function fetchEdition(): Promise<EditionResult> {
  const transport = await serverTransport('admin');
  if (transport.status !== 'ok') return transport.status === 'unauthorized' ? { status: 'unauthorized' } : { status: 'unavailable' };
  try {
    const response = await fetch(transport.base + '/v1/edition', { cache: 'no-store', headers: transport.headers });
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 404) return { status: 'not_available' };
    if (!response.ok) return { status: 'unavailable' };
    const edition = parseEdition((await response.json()) as unknown);
    return edition ? { status: 'ok', edition } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}
