// demo-profile: who is signed in, for the shell's rail. In session mode it is the control API's
// GET /auth/session (principal, the role resolved through the role map, the IdP's display name);
// in the local preview it is the configured APP_LOCAL_PRINCIPAL_ID with role admin, the role every
// local fetch sends. Only well-formed values are kept, and the label is rendered as plain text.
// the body also lists the role's capabilities (sorted), which gate the shell's nav and
// actions (ui/lib/access.ts); the local preview holds the admin capabilities.
import { authMode, serverTransport } from './api/transport';
import { LOCAL_ADMIN_CAPABILITIES } from './access';

// tenantId (when the body carries a well-formed one) labels the rail's identity block.
export type SessionIdentity = { principalId: string; role: string; displayName: string; capabilities: string[]; tenantId?: string; tenantName?: string };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ROLE = /^[a-z][a-z-]{0,63}$/;
const CAPABILITY = /^[a-z][a-z0-9_]{0,31}(\.[a-z][a-z0-9_]{0,31}){1,3}$/;
// Control (Cc) and format (Cf) characters, such as bidi overrides and zero-width marks.
const CONTROL = /[\p{Cc}\p{Cf}]/u;

/** The /auth/session body as an identity, or null unless the principal is a well-formed id. */
export function parseSession(value: unknown): SessionIdentity | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const { principal_id: principalId, role, display_name: displayName, capabilities, tenant_id: tenantId, tenant_name: tenantName } = value as Record<string, unknown>;
  if (typeof principalId !== 'string' || !UUID.test(principalId)) return null;
  const parsedRole = typeof role === 'string' && ROLE.test(role) ? role : '';
  return {
    principalId,
    role: parsedRole,
    displayName: typeof displayName === 'string' && displayName.length <= 256 && !CONTROL.test(displayName) ? displayName.trim() : '',
    // No role, no capabilities: a malformed list keeps only its well-formed entries, sorted and unique.
    capabilities: parsedRole && Array.isArray(capabilities)
      ? [...new Set(capabilities.filter((c): c is string => typeof c === 'string' && CAPABILITY.test(c)))].sort()
      : [],
    ...(typeof tenantId === 'string' && UUID.test(tenantId) ? { tenantId } : {}),
    ...(typeof tenantName === 'string' && tenantName.trim() !== '' && tenantName.trim().length <= 80 && !CONTROL.test(tenantName) ? { tenantName: tenantName.trim() } : {}),
  };
}

/** The last eight characters of a principal id (the leading ones are a UUIDv7 timestamp). */
export function shortPrincipal(id: string): string {
  return `…${id.slice(-8)}`;
}

/**
 * The tenant's label for the rail: the name GET /auth/session reports (the tenant's organization name,
 *), else APP_TENANT_NAME when the deployment sets it (plain text, at most 80 characters),
 * otherwise the short tenant id.
 */
export function tenantLabel(identity: Pick<SessionIdentity, 'tenantId' | 'tenantName'> | undefined, env: Record<string, string | undefined> = process.env): string | null {
  if (identity?.tenantName) return identity.tenantName;
  const name = (env.APP_TENANT_NAME ?? '').trim();
  if (name && name.length <= 80 && !CONTROL.test(name)) return name;
  return identity?.tenantId ? shortPrincipal(identity.tenantId) : null;
}

/** "<display name> · <role>", the short principal id when there is no display name. */
export function identityLabel(identity: Pick<SessionIdentity, 'principalId' | 'role' | 'displayName'>): string {
  const who = identity.displayName || shortPrincipal(identity.principalId);
  return identity.role ? `${who} · ${identity.role}` : who;
}

/** Server only: the signed-in identity, or null when there is none or it cannot be read. */
export async function getSessionIdentity(): Promise<SessionIdentity | null> {
  const mode = authMode();
  if (mode === 'local') {
    const principalId = process.env.APP_LOCAL_PRINCIPAL_ID ?? '';
    return UUID.test(principalId) ? { principalId, role: 'admin', displayName: '', capabilities: [...LOCAL_ADMIN_CAPABILITIES] } : null;
  }
  if (mode !== 'session') return null;
  const transport = await serverTransport('admin');
  if (transport.status !== 'ok') return null;
  try {
    const response = await fetch(`${transport.base}/auth/session`, { cache: 'no-store', headers: transport.headers });
    if (!response.ok) return null;
    return parseSession(await response.json());
  } catch {
    return null;
  }
}
