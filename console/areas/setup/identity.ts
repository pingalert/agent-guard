import { identityProvider, scimTokens } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { request } from '../../lib/api/request';

// Server reads for the Identity provider screen. The client token panel imports this module for its types only.

export const CHECKS = ['issuer_discovery', 'groups_claim', 'bootstrap_group', 'scim_sync'] as const;
export type CheckName = typeof CHECKS[number];
export type CheckStatus = 'ok' | 'failing' | 'unknown';
export type ProviderView = {
  protocol: 'oidc' | 'saml' | null;
  issuer: string | null;
  clientId: string | null;
  bootstrapAdminGroup: string | null;
  scimEnabled: boolean;
  scimBaseUrl: string | null;
  lastLoginAt: string | null;
  lastScimAt: string | null;
  checks: { check: CheckName; status: CheckStatus }[];
};
export type TokenRow = { id: string; label: string; createdAt: string; lastUsedAt: string | null; revokedAt: string | null };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STATUSES: readonly CheckStatus[] = ['ok', 'failing', 'unknown'];
const isTime = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const isCheck = (value: unknown): value is CheckName => CHECKS.some(check => check === value);

// null or a string ("" reads as null); undefined when the value is neither.
function optionalText(value: unknown): string | null | undefined {
  if (value === null) return null;
  return typeof value === 'string' ? value || null : undefined;
}

function optionalTime(value: unknown): string | null | undefined {
  if (value === null) return null;
  return isTime(value) ? value : undefined;
}

// Only the named fields are taken: nothing else the body might carry reaches the page.
function providerView(body: unknown): ProviderView | null {
  if (!body || typeof body !== 'object') return null;
  const value = body as Record<string, unknown>;
  const protocol = value.protocol === 'oidc' || value.protocol === 'saml' || value.protocol === null ? value.protocol : undefined;
  const issuer = optionalText(value.issuer);
  const clientId = optionalText(value.client_id);
  const group = optionalText(value.bootstrap_admin_group);
  const baseUrl = optionalText(value.scim_base_url);
  const lastLoginAt = optionalTime(value.last_login_at);
  const lastScimAt = optionalTime(value.last_scim_at);
  if (protocol === undefined || issuer === undefined || clientId === undefined || group === undefined || baseUrl === undefined ||
      lastLoginAt === undefined || lastScimAt === undefined || typeof value.scim_enabled !== 'boolean') return null;
  if (!Array.isArray(value.checks)) return null;
  const checks: ProviderView['checks'] = [];
  for (const entry of value.checks as unknown[]) {
    if (!entry || typeof entry !== 'object') return null;
    const { check, status } = entry as Record<string, unknown>;
    if (!isCheck(check)) continue;
    checks.push({ check, status: STATUSES.find(known => known === status) ?? 'unknown' });
  }
  const scimEnabled = value.scim_enabled;
  return {
    protocol, issuer, clientId, bootstrapAdminGroup: group, scimEnabled,
    scimBaseUrl: scimEnabled ? baseUrl : null,
    lastLoginAt, lastScimAt, checks,
  };
}

export async function loadProvider(): Promise<ApiOutcome<ProviderView>> {
  const outcome = await request(identityProvider, {});
  if (outcome.kind !== 'ok') return outcome;
  const view = providerView(outcome.data);
  return view ? { kind: 'ok', data: view } : { kind: 'retry' };
}

function tokenRow(item: unknown): TokenRow | null {
  if (!item || typeof item !== 'object') return null;
  const value = item as Record<string, unknown>;
  const used = optionalTime(value.last_used_at);
  const revoked = optionalTime(value.revoked_at);
  if (typeof value.id !== 'string' || !UUID.test(value.id) || typeof value.label !== 'string' || !value.label ||
      !isTime(value.created_at) || used === undefined || revoked === undefined) return null;
  return { id: value.id, label: value.label, createdAt: value.created_at, lastUsedAt: used, revokedAt: revoked };
}

/** The tenant's tokens in the API's order (live first); any malformed item makes the whole read a retry. */
export async function loadTokens(): Promise<ApiOutcome<TokenRow[]>> {
  const outcome = await request(scimTokens, {});
  if (outcome.kind !== 'ok') return outcome;
  if (!Array.isArray(outcome.data?.items)) return { kind: 'retry' };
  const rows: TokenRow[] = [];
  for (const item of outcome.data.items) {
    const row = tokenRow(item);
    if (row === null) return { kind: 'retry' };
    rows.push(row);
  }
  return { kind: 'ok', data: rows };
}
