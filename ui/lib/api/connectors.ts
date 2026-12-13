// Discovery connectors (shadow connector registry). Wire shapes: internal/modules/governance/shadow
// (registry.go ConnectorConfig / ConnectorInput / ConnectorPatch, model.go SyncResult).
//
// Browser writes go through apiFetch (same-origin /v1, X-CSRF-Token double-submit on unsafe methods) and carry a
// fresh Idempotency-Key "ui-<kind>-<uuid>", as ui/lib/api/gov.ts does. A sync and a delete take NO body (the
// handlers refuse one), so they send none; create and PATCH send a strict JSON body (no unknown fields).
// Server reads use govRead (ui/lib/api/gov.ts).

import { apiFetch } from './transport';
import { isObj, list, newKey, text, type Json } from './gov';
import { licenceRequired, type LicenceRequired } from './licence';
import { vendorForKind } from './vendors';
import { forbiddenCopy } from '../access';

export const CONNECTORS_PATH = '/v1/shadow/connector-configs';

export type ConnectorKind = 'http_inventory' | 'aws_agent_registry' | 'google_agent_registry';

export type ConnectorSettings = { endpoint: string; region?: string; project?: string; location?: string };

export type ConnectorRow = { id: string; kind: string; name: string; enabled: boolean; config: ConnectorSettings; authRef: string; updatedAt: string };

export type SyncSummary = {
  connectorId: string; kind: string; sourceFeed: string; transport: string;
  observed: number; created: number; existing: number; quarantined: number; quarantineReasons: Record<string, number>;
};

export const KIND_OPTIONS: readonly { value: ConnectorKind; label: string; fields: readonly ('endpoint' | 'region' | 'project' | 'location')[] }[] = [
  { value: 'http_inventory', label: 'HTTP inventory feed', fields: ['endpoint'] },
  { value: 'aws_agent_registry', label: 'AWS Agent Registry', fields: ['region'] },
  { value: 'google_agent_registry', label: 'Google Agent Registry', fields: ['project', 'location'] },
];

// patterns; the server validates again.
export const AWS_REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/;
export const GOOGLE_PROJECT = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
export const GOOGLE_LOCATION = /^[a-z][a-z0-9-]{0,62}$/;
export const AUTH_REF = /^[a-z0-9][a-z0-9._-]{0,62}$/;

export type CreateForm = { kind: ConnectorKind; name: string; authRef: string; enabled: boolean; endpoint: string; region: string; project: string; location: string };

/** The create body for a form, or an error sentence. The vendor endpoints are derived (the spec requires the exact derivation). */
export function buildCreateBody(f: CreateForm): { ok: true; body: Json } | { ok: false; error: string } {
  const name = f.name.trim();
  const authRef = f.authRef.trim();
  if (!name || [...name].length > 128) return { ok: false, error: 'The name must be 1 to 128 characters.' };
  if (!AUTH_REF.test(authRef)) return { ok: false, error: 'The credential name is lower-case letters, digits, dots, dashes and underscores (up to 63).' };
  let config: ConnectorSettings;
  if (f.kind === 'aws_agent_registry') {
    const region = f.region.trim();
    if (!AWS_REGION.test(region)) return { ok: false, error: 'The AWS region looks like us-east-1.' };
    config = { endpoint: `https://agent-registry-control.${region}.api.aws`, region };
  } else if (f.kind === 'google_agent_registry') {
    const project = f.project.trim(), location = f.location.trim();
    if (!GOOGLE_PROJECT.test(project)) return { ok: false, error: 'The Google project id is 6 to 30 lower-case letters, digits and dashes, starting with a letter.' };
    if (!GOOGLE_LOCATION.test(location)) return { ok: false, error: 'The Google location looks like us-central1 or global.' };
    config = { endpoint: 'https://agentregistry.googleapis.com', project, location };
  } else {
    const endpoint = f.endpoint.trim();
    if (!/^https:\/\/[^\s/]+/.test(endpoint)) return { ok: false, error: 'The feed endpoint must be an https URL.' };
    config = { endpoint };
  }
  return { ok: true, body: { kind: f.kind, name, enabled: f.enabled, config, auth_ref: authRef } };
}

export function parseConnector(raw: unknown): ConnectorRow | null {
  if (!isObj(raw)) return null;
  const id = text(raw.id);
  if (!id) return null;
  const c = isObj(raw.config) ? raw.config : {};
  const config: ConnectorSettings = { endpoint: text(c.endpoint) };
  for (const key of ['region', 'project', 'location'] as const) if (text(c[key])) config[key] = text(c[key]);
  return { id, kind: text(raw.kind), name: text(raw.name), enabled: raw.enabled === true, config, authRef: text(raw.auth_ref), updatedAt: text(raw.updated_at) };
}

export function parseConnectors(body: unknown): ConnectorRow[] {
  if (!isObj(body)) return [];
  return list(body.items).map(parseConnector).filter((r): r is ConnectorRow => r !== null);
}

export function parseSync(raw: unknown): SyncSummary | null {
  if (!isObj(raw)) return null;
  const n = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  const reasons: Record<string, number> = {};
  if (isObj(raw.quarantine_reasons)) for (const [k, v] of Object.entries(raw.quarantine_reasons)) reasons[k] = n(v);
  return { connectorId: text(raw.connector_id), kind: text(raw.kind), sourceFeed: text(raw.source_feed), transport: text(raw.transport),
    observed: n(raw.observed), created: n(raw.created), existing: n(raw.existing), quarantined: n(raw.quarantined), quarantineReasons: reasons };
}

export type ConnectorResult =
  | { ok: true; status: number; body: unknown }
  | { ok: false; status: number; code: string; message: string; licence?: LicenceRequired };

async function safeJson(response: Response): Promise<unknown> {
  try { return (await response.json()) as unknown; } catch { return null; }
}

/** One browser write. body undefined sends none (sync, delete). status 0: no answer. */
export async function connectorCall(method: 'POST' | 'PATCH' | 'DELETE', path: string, keyKind: string, body?: unknown): Promise<ConnectorResult> {
  try {
    const headers: Record<string, string> = { 'Idempotency-Key': newKey(keyKind) };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await apiFetch(path, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    const parsed = await safeJson(response);
    if (response.ok) return { ok: true, status: response.status, body: parsed };
    const licence = licenceRequired(response.status, parsed);
    const b = isObj(parsed) ? parsed : {};
    const message = typeof b.message === 'string' && /^[A-Za-z0-9 _.,:;'()/-]{1,200}$/.test(b.message) ? b.message : '';
    return { ok: false, status: response.status, code: text(b.code), message, ...(licence ? { licence } : {}) };
  } catch {
    return { ok: false, status: 0, code: '', message: '' };
  }
}

export const createConnector = (body: Json) => connectorCall('POST', CONNECTORS_PATH, 'connector-create', body);
export const setConnectorEnabled = (id: string, enabled: boolean) =>
  connectorCall('PATCH', `${CONNECTORS_PATH}/${encodeURIComponent(id)}`, 'connector-update', { enabled });
export const deleteConnector = (id: string) => connectorCall('DELETE', `${CONNECTORS_PATH}/${encodeURIComponent(id)}`, 'connector-delete');
export const syncConnector = (id: string) => connectorCall('POST', `/v1/shadow/connectors/${encodeURIComponent(id)}/sync`, 'connector-sync');

export const LICENCE_COPY = 'Cross-vendor inventory needs an enterprise licence.';

/** One sentence for a refused write. A 400 on a vendor kind is the unlicensed answer. */
export function connectorFailure(action: string, result: Extract<ConnectorResult, { ok: false }>, kind: string, role?: string | null): string {
  if (result.status === 0) return `${action}: the service did not answer. Nothing was changed.`;
  if (result.status === 401) return 'Your session has ended. Sign in again to continue.';
  if (result.status === 403) return forbiddenCopy(role);
  if (result.status === 400 && vendorForKind(kind)) return LICENCE_COPY;
  if (result.status === 400) return `${action} refused: the registry rejected the request as invalid. Check the name, the credential name and the settings (the endpoint must be on the allow-list).`;
  if (result.status === 404) return `${action}: the connector no longer exists, or shadow discovery is not enabled.`;
  if (result.status === 409) return `${action}: this repeats a request the registry already handled. Reload the page.`;
  if (result.status === 412) return `${action} failed: the feed or its credential could not be used${result.message ? ` (${result.message})` : ''}.`;
  if (result.status === 429) return `${action} refused: the connector limit for this tenant is reached.`;
  return `${action} could not be completed (${result.status}). Nothing was changed.`;
}
