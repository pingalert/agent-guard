// every page route of the app shell, grouped by the pack that owns it.
// The UI owns every href and label; the control API supplies only enabled pack ids
// (GET /api/v1/packs, ui/lib/packs.ts). A route is visible only when every pack it requires is
// enabled. Navigation is not authorization: each page still 404s or redirects on the control
// API's own answers. Pack ids are copied from cmd/control-api/mount_inventory.go and
// cmd/control-api/cx_audit_register.go.

// `capabilities` is what the signed-in role needs to use the route (any of them, from
// GET /auth/session, ui/lib/access.ts); each is the capability the route's control-API handler
// checks. A route the role lacks stays listed, marked "no access" (components/NavRegistry.tsx);
// a route with none is neutral. Pack filtering (`requires`) is unchanged.
// `group` is the rail section the route is listed under (NAV_SECTIONS order).
// `hidden` registers a page that is reached from another page and has no rail or home
// entry of its own (a dynamic segment such as /agents/runs/[run]). It
// still names its pack and capabilities, so every app/**/page.tsx stays in this table; it is never
// listed (visibleRoutes) and never the active entry (activeHref marks its listed parent).
export type NavGroup = 'Agents' | 'Governance' | 'Operations';
import { CHANGE_REQUEST_READ_CAPABILITIES, KILL_ENGAGE } from './access';

export type NavRoute = { href: string; label: string; pack: string; requires: readonly string[]; capabilities: readonly string[]; group: NavGroup; hidden?: boolean };

export const NAV_SECTIONS: readonly NavGroup[] = ['Agents', 'Governance', 'Operations'];

export const SHARED_PACK = 'shared';

export const NAV_ROUTES: readonly NavRoute[] = [
  // agent registry, capability graph, A2A coverage: agent.manage.
  { href: '/agents/inventory', label: 'Agent inventory', pack: 'agp.core', requires: ['agp.core'], capabilities: ['agent.manage'], group: 'Agents' },
  // agent runs and one run's timeline (GET /v1/agent-runs): agent.manage or audit.read.
  { href: '/agents/connectors', label: 'Discovery connectors', pack: 'agp.core', requires: ['agp.core'], capabilities: ['agent.manage'], group: 'Agents' },
  { href: '/agents/runs', label: 'Agent runs', pack: 'agp.core', requires: ['agp.core'], capabilities: ['agent.manage', 'audit.read'], group: 'Agents' },
  { href: '/agents/runs/[run]', label: 'Run timeline', pack: 'agp.core', requires: ['agp.core'], capabilities: ['agent.manage', 'audit.read'], group: 'Agents', hidden: true },
  { href: '/agents/graph', label: 'Capability graph', pack: 'agp.graph', requires: ['agp.graph'], capabilities: ['agent.manage'], group: 'Agents' },
  { href: '/a2a', label: 'A2A coverage', pack: 'agp.a2a', requires: ['agp.a2a'], capabilities: ['agent.manage'], group: 'Agents' },
  // delegations (agp.identity), peer calls (agp.a2a), tools and MCP servers (agp.tools) and the
  // marketplace (agp.marketplace) all check agent.manage; hybrid runtime registration (the API's hybrid
  // data planes) checks entitlement.manage (admin only).: the page is labelled "Hybrid runtimes".
  { href: '/agents/delegations', label: 'Delegations', pack: 'agp.identity', requires: ['agp.identity'], capabilities: ['agent.manage'], group: 'Agents' },
  { href: '/agents/peer-calls', label: 'Peer calls', pack: 'agp.a2a', requires: ['agp.a2a'], capabilities: ['agent.manage'], group: 'Agents' },
  { href: '/agents/tools', label: 'Tools', pack: 'agp.tools', requires: ['agp.tools'], capabilities: ['agent.manage'], group: 'Agents' },
  { href: '/agents/data-planes', label: 'Hybrid runtimes', pack: 'agp.hybrid', requires: ['agp.hybrid'], capabilities: ['entitlement.manage'], group: 'Agents' },
  { href: '/marketplace', label: 'Marketplace', pack: 'agp.marketplace', requires: ['agp.marketplace'], capabilities: ['agent.manage'], group: 'Agents' },
  // HITL approval list and approve/deny (hitl.Service capability): agent.manage.
  { href: '/approvals', label: 'Approvals', pack: 'agp.identity', requires: ['agp.identity', 'exec.temporal'], capabilities: ['agent.manage'], group: 'Governance' },
  { href: '/approvals/inbox', label: 'Approval inbox', pack: 'agp.identity', requires: ['agp.identity', 'exec.temporal'], capabilities: ['agent.manage'], group: 'Governance' },
  // maker-checker change requests are readable by the five governance read roles (admin,
  // operator, agent-owner, auditor and security-lead; reviewer is refused), so any of their governance
  // capabilities. adjudicator, a sod read role with no persona, holds none of them and is marked "no access".
  { href: '/governance/change-requests', label: 'Change requests', pack: 'agp.identity', requires: ['agp.identity', 'exec.temporal'],
    capabilities: CHANGE_REQUEST_READ_CAPABILITIES, group: 'Governance' },
  // trust-score and blast-radius proposals and lookups: agent.manage (human principals only).
  { href: '/governance/risk-context', label: 'Risk context', pack: 'agp.identity', requires: ['agp.identity'], capabilities: ['agent.manage'], group: 'Governance' },
  // the Policy Studio. Reads need audit.read or agent.manage; the draft page is reached from the overview.
  { href: '/governance/policy', label: 'Policy', pack: 'agp.policy', requires: ['agp.policy'], capabilities: ['audit.read', 'agent.manage', 'change_request.decide'], group: 'Governance' },
  { href: '/governance/policy/draft', label: 'Policy draft', pack: 'agp.policy', requires: ['agp.policy'], capabilities: ['audit.read', 'agent.manage', 'change_request.decide'], group: 'Governance', hidden: true },
  // the gateway's policy decision log (GET /v1/policy-decisions): audit.read or agent.manage.
  { href: '/governance/policy/decisions', label: 'Policy decisions', pack: 'agp.policy', requires: ['agp.policy'], capabilities: ['audit.read', 'agent.manage'], group: 'Governance' },
  { href: '/governance/policy/decisions/[id]', label: 'Policy decision', pack: 'agp.policy', requires: ['agp.policy'], capabilities: ['audit.read', 'agent.manage'], group: 'Governance', hidden: true },
  // the policy advisor's proposals (GET /v1/policy/advisor/proposals): audit.read or agent.manage to read, agent.manage to act.
  { href: '/governance/policy/advisor', label: 'Policy advisor', pack: 'agp.policy', requires: ['agp.policy'], capabilities: ['audit.read', 'agent.manage'], group: 'Governance' },
  // evidence trail: audit.read.
  { href: '/audit/trail', label: 'Audit trail', pack: 'audit-trail', requires: ['audit-trail'], capabilities: ['audit.read'], group: 'Governance' },
  // kill engage, acknowledge and re-enable: operator or admin (kill.engage).
  { href: '/operator/kill', label: 'Kill switch', pack: SHARED_PACK, requires: [], capabilities: [KILL_ENGAGE], group: 'Operations' },
  // Editions: the licence, its status and the ten enterprise features (GET /v1/edition); any signed-in role may read it.
  { href: '/operator/edition', label: 'Edition', pack: SHARED_PACK, requires: [], capabilities: [], group: 'Operations' },
  { href: '/status', label: 'Status', pack: SHARED_PACK, requires: [], capabilities: [], group: 'Operations' },
];

/** The routes the enabled packs open, in table order; shared routes are always listed. */
export function visibleRoutes(enabled: readonly string[]): NavRoute[] {
  const on = new Set(enabled);
  return NAV_ROUTES.filter((route) => !route.hidden).filter((route) => route.pack === SHARED_PACK
    ? true
    : route.requires.length > 0 && route.requires.every((id) => on.has(id)));
}

/** The visible routes that belong to a product pack (everything but the shared fabric). */
export function productRoutes(enabled: readonly string[]): NavRoute[] {
  return visibleRoutes(enabled).filter((route) => route.pack !== SHARED_PACK);
}

/** visible routes in the rail's functional sections (NAV_SECTIONS order); empty sections are left out. */
export function navSections(enabled: readonly string[]): { group: NavGroup; routes: NavRoute[] }[] {
  const visible = visibleRoutes(enabled);
  return NAV_SECTIONS.map((group) => ({ group, routes: visible.filter((route) => route.group === group) })).filter((section) => section.routes.length > 0);
}

/** The nav entry the path belongs to: the longest href that is the path or a parent of it. */
export function activeHref(path: string | null | undefined): string | null {
  if (!path) return null;
  let best: string | null = null;
  for (const route of NAV_ROUTES) {
    if (route.hidden) continue;
    if ((path === route.href || path.startsWith(`${route.href}/`)) && (best === null || route.href.length > best.length)) best = route.href;
  }
  return best;
}

/** Visible routes grouped by pack, groups in table order, the shared fabric last. */
export function navGroups(enabled: readonly string[]): { pack: string; routes: NavRoute[] }[] {
  const groups: { pack: string; routes: NavRoute[] }[] = [];
  for (const route of visibleRoutes(enabled)) {
    const group = groups.find((g) => g.pack === route.pack);
    if (group) group.routes.push(route);
    else groups.push({ pack: route.pack, routes: [route] });
  }
  return [...groups.filter((g) => g.pack !== SHARED_PACK), ...groups.filter((g) => g.pack === SHARED_PACK)];
}
