import type { ReactNode } from 'react';
import { RailNav } from './RailNav';
import { SignOut } from './SignOut';
import { ShellFrame } from './ShellFrame';
import { AccessProvider } from './access';
import { AccessSummary } from './AccessSummary';
import { getPacks, type PacksResult } from '../lib/packs';
import { authMode, type AuthMode } from '../lib/api/transport';
import { getSessionIdentity, shortPrincipal, tenantLabel, type SessionIdentity } from '../lib/session';
import type { Access } from '../lib/access';
import { fetchEdition, type EditionView } from '../lib/api/edition';
import { EditionBadge } from './edition/EditionBadge';

// the shared app shell (ui/app/layout.tsx). One rail on every page: the brand, the
// pack navigation gated by the signed-in role's capabilities, who is signed in and Sign out.
// Pages render only their content; each page still redirects or 404s on the control API's own
// answers, and every handler still authorizes.

// the rail is the brand, the grouped navigation (RailNav marks the current route) and an
// identity block (mode, name, role, tenant, Sign out). At phone width the navigation and identity
// fold behind a Menu toggle (a checkbox and CSS; no script).
export function AppRail({ packs, identity, mode, edition = null }: { packs: PacksResult; identity: SessionIdentity | null; mode: AuthMode; edition?: EditionView | null }) {
  const access: Access | null = identity ? { role: identity.role, capabilities: identity.capabilities } : null;
  const tenant = identity ? tenantLabel(identity) : null;
  const who = identity ? (identity.displayName || shortPrincipal(identity.principalId)) : null;
  return <aside className="rail">
    <div className="rail-top"><a className="brand" href="/">PingAlert<span> / </span>Agent Guard</a>
      <input type="checkbox" id="nav-toggle" className="nav-toggle" aria-label="Show navigation" />
      <label htmlFor="nav-toggle" className="nav-toggle-label" aria-hidden="true">Menu</label></div>
    <div className="rail-collapsible">
      {packs.status === 'ok' ? <RailNav packs={packs.packs} access={access} />
        : packs.status === 'unavailable' ? <p className="nav-empty">Pack list temporarily unavailable.</p> : null}
      {/* An unreadable /auth/session in a live session only drops the name. */}
      <div className="rail-identity" aria-label="Signed-in identity" role="group">
        {mode === 'session' && packs.status === 'unauthorized' ? <>
          <p className="rail-identity-mode">Not signed in</p><p><a href="/login">Sign in</a></p>
        </> : <>
          <p className="rail-identity-mode">{mode === 'session' ? 'Signed in' : 'Local preview'}</p>
          {who !== null ? <p className="rail-identity-name">{who}</p> : mode === 'session' ? null : <p className="rail-identity-meta">No tenant session</p>}
          {identity?.role ? <p className="rail-identity-meta">Role <span className="rail-role">{identity.role}</span></p> : null}
          <AccessSummary access={access} />
          {tenant ? <p className="rail-identity-meta">Tenant {tenant}</p> : null}
          {edition ? <EditionBadge edition={edition} /> : null}
          {mode === 'session' ? <SignOut /> : null}
        </>}
      </div>
    </div>
  </aside>;
}

export async function AppShell({ children }: { children: ReactNode }) {
  const [packs, identity, editionResult] = await Promise.all([getPacks(), getSessionIdentity(), fetchEdition()]);
  const edition = editionResult.status === 'ok' ? editionResult.edition : null;
  const access: Access | null = identity ? { role: identity.role, capabilities: identity.capabilities, principalId: identity.principalId } : null;
  return <AccessProvider access={access}>
    <ShellFrame rail={<AppRail packs={packs} identity={identity} mode={authMode()} edition={edition} />}>{children}</ShellFrame>
  </AccessProvider>;
}
