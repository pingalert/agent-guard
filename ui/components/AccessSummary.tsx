// the signed-in role's access in the rail, under the action names of rbac.matrix.v2. The tenant-wide
// actions are what GET /auth/session lists; the scoped ones (a role binding or sponsorship makes them hold on some agents
// only) are the matrix's, inferred by scopedActionsOf. Only names of the matrix are shown, and every one is a text node:
// nothing from the session is trusted as markup. Display only: the server decides every call.
import { RBAC_ACTIONS, scopedActionsOf, type Access } from '../lib/access';

export function AccessSummary({ access }: { access: Access | null }) {
  if (access === null || access.role === '') return null;
  const tenantWide = RBAC_ACTIONS.filter((action) => access.capabilities.includes(action));
  const scoped = scopedActionsOf(access);
  return <details className="rail-access" data-testid="access-summary">
    <summary>Access</summary>
    <p className="rail-identity-meta">Tenant-wide</p>
    {tenantWide.length > 0
      ? <ul data-testid="access-tenant-wide">{tenantWide.map((action) => <li key={action}><code>{action}</code></li>)}</ul>
      : <p className="rail-identity-meta">None</p>}
    {scoped.length > 0 ? <>
      <p className="rail-identity-meta">Only on agents you sponsor or that a role binding covers</p>
      <ul data-testid="access-scoped">{scoped.map((action) => <li key={action}><code>{action}</code></li>)}</ul>
    </> : null}
  </details>;
}
