import { navSections, productRoutes, type NavRoute } from '../lib/nav';
import { allows, forbiddenCopy, type Access } from '../lib/access';

// the tenant's enabled pack ids select UI-owned routes (ui/lib/nav.ts); no href
// or label from the API is ever rendered.: a route the signed-in role lacks the
// capability for stays a link but is marked: the "no access" label, aria-disabled and a title
// (never colour alone). Null access (no readable session) marks nothing.: the routes are
// listed in functional sections (Agents, Governance, Operations) and the
// current route is marked aria-current="page"; `current` is the path (components/RailNav.tsx).
function NavLink({ route, access, active }: { route: NavRoute; access: Access | null; active: boolean }) {
  const denied = !allows(access, route.capabilities);
  const className = ['nav-link', denied ? 'nav-link-denied' : '', active ? 'nav-link-active' : ''].filter(Boolean).join(' ');
  return <a href={route.href} className={className} aria-current={active ? 'page' : undefined}
    aria-disabled={denied ? 'true' : undefined} title={denied ? forbiddenCopy(access?.role) : undefined}>
    {route.label}{denied ? <span className="no-access">no access</span> : null}</a>;
}

export function NavRegistry({ packs, access = null, current = null }: { packs: readonly string[]; access?: Access | null; current?: string | null }) {
  const sections = navSections(packs);
  return <nav aria-label="Product packs" className="pack-nav">
    {productRoutes(packs).length === 0
      ? <p className="nav-empty">No product packs enabled. The shared fabric remains available.</p> : null}
    {sections.map((section) => <div key={section.group} className="nav-group">
      <p className="nav-group-title" id={`nav-${section.group.toLowerCase()}`}>{section.group}</p>
      <ul aria-labelledby={`nav-${section.group.toLowerCase()}`}>
        {section.routes.map((route) => <li key={route.href}><NavLink route={route} access={access} active={route.href === current} /></li>)}
      </ul>
    </div>)}
  </nav>;
}
