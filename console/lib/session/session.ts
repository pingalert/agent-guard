import { session as sessionCall } from '../api/calls';
import { request } from '../api/request';

export type SessionTimes = { idleExpiresAt: string; absoluteExpiresAt: string };
export type ConsoleSession = SessionTimes & {
  principalId: string;
  displayName: string;
  role: string;
  capabilities: readonly string[];
  tenantId: string;
  tenantName?: string;
  bootstrapAdmin: boolean;
  /** The identity provider's sign-in name, when it sent one. */
  userName?: string;
  /** This session's groups claim as the identity provider sent it; only text entries are kept. */
  groups: readonly string[];
};

const UNAVAILABLE = 'session unavailable';

function validTime(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value));
}

export async function getSession(opts?: { passive?: boolean }): Promise<ConsoleSession | null> {
  const outcome = await request(sessionCall, {}, { passive: opts?.passive === true });
  if (outcome.kind === 'unauthenticated') return null;
  if (outcome.kind !== 'ok') throw new Error(UNAVAILABLE);

  const body = outcome.data;
  if (!body || typeof body !== 'object' ||
      typeof body.principal_id !== 'string' || !body.principal_id ||
      typeof body.tenant_id !== 'string' || !body.tenant_id ||
      typeof body.role !== 'string' || typeof body.display_name !== 'string' ||
      !validTime(body.idle_expires_at) || !validTime(body.absolute_expires_at) ||
      !Array.isArray(body.capabilities)) {
    throw new Error(UNAVAILABLE);
  }
  return {
    principalId: body.principal_id,
    displayName: body.display_name,
    role: body.role,
    capabilities: body.capabilities.filter(value => typeof value === 'string'),
    tenantId: body.tenant_id,
    ...(typeof body.tenant_name === 'string' && body.tenant_name ? { tenantName: body.tenant_name } : {}),
    idleExpiresAt: body.idle_expires_at,
    absoluteExpiresAt: body.absolute_expires_at,
    bootstrapAdmin: body.bootstrap_admin === true,
    ...(typeof body.user_name === 'string' && body.user_name ? { userName: body.user_name } : {}),
    groups: Array.isArray(body.groups) ? body.groups.filter(value => typeof value === 'string') : [],
  };
}

export function can(session: ConsoleSession, capability: string): boolean {
  if (!capability) return false;
  return session.capabilities.includes(capability);
}
