import type { RailItem } from '../design';
import { can, type ConsoleSession } from './session/session';
import { longestMatch } from './shell/active';

export type NavItem = {
  id: 'home' | 'operate' | 'govern' | 'audit' | 'setup';
  href: string;
  children: { id: string; href: string; capability: string | readonly string[]; pack?: string | readonly string[]; feature?: string }[];
};

export const NAV_LABELS: Readonly<Record<string, string>> = {
  home: 'Home', operate: 'Operate', govern: 'Govern', audit: 'Audit', setup: 'Set up',
  approvals: 'Approvals', agents: 'Agents', runs: 'Runs', kills: 'Kill switch', 'peer-calls': 'Peer calls',
  policies: 'Policies', 'change-requests': 'Change requests', 'risk-proposals': 'Risk proposals',
  delegations: 'Delegations', 'sponsor-policy': 'Sponsor policy', context: 'Context access', marketplace: 'Marketplace',
  trail: 'Audit trail', decisions: 'Policy decisions',
  compliance: 'Compliance report', keys: 'Verdict keys', checklist: 'Setup checklist', identity: 'Identity provider',
  people: 'People', roles: 'Groups and roles', bindings: 'Agent-owner bindings',
  tools: 'Tools', connectors: 'Connectors', issuers: 'Trusted issuers', events: 'Event subscriptions', dataplanes: 'Data planes', edition: 'Edition and licence',
};

const POLICY_READERS = ['agent.manage', 'audit.read', 'change_request.decide'] as const;
const CHANGE_REQUEST_READERS = ['change_request.decide', 'agent.manage', 'audit.read', 'break_glass.approve_beyond_cap'] as const;
export const CHANGE_REQUEST_PACKS = ['agp.identity', 'exec.temporal'] as const;
const BINDING_READERS = ['entitlement.manage', 'audit.read'] as const;
const EVENT_READERS = ['entitlement.manage', 'audit.read'] as const;
const RUN_READERS = ['agent.manage', 'audit.read'] as const;
const DECISION_READERS = ['audit.read', 'agent.manage'] as const;

const AREAS: NavItem[] = [
  { id: 'operate', href: '/operate', children: [
    { id: 'approvals', href: '/operate/approvals', capability: 'agent.manage', pack: ['agp.identity', 'exec.temporal'] },
    { id: 'agents', href: '/operate/agents', capability: 'agent.manage', pack: 'agp.core' },
    { id: 'runs', href: '/operate/runs', capability: RUN_READERS, pack: 'agp.core' },
    { id: 'kills', href: '/operate/kills', capability: 'kill.manage' },
    { id: 'peer-calls', href: '/operate/peer-calls', capability: 'agent.manage', pack: 'agp.a2a' },
  ] },
  { id: 'govern', href: '/govern', children: [
    { id: 'policies', href: '/govern/policies', capability: POLICY_READERS, pack: 'agp.policy' },
    { id: 'change-requests', href: '/govern/change-requests', capability: CHANGE_REQUEST_READERS, pack: CHANGE_REQUEST_PACKS },
    { id: 'risk-proposals', href: '/govern/risk-proposals', capability: 'agent.manage', pack: 'agp.identity' },
    { id: 'delegations', href: '/govern/delegations', capability: 'agent.manage', pack: 'agp.identity' },
    { id: 'sponsor-policy', href: '/govern/sponsor-policy', capability: 'agent.manage', pack: 'agp.core' },
    { id: 'context', href: '/govern/context', capability: 'agent.manage', pack: 'agp.context' },
    { id: 'marketplace', href: '/govern/marketplace', capability: 'agent.manage', pack: 'agp.marketplace' },
  ] },
  { id: 'audit', href: '/audit', children: [
    { id: 'trail', href: '/audit/trail', capability: 'audit.read', pack: 'audit-trail' },
    { id: 'decisions', href: '/audit/decisions', capability: DECISION_READERS, pack: 'agp.policy' },
    { id: 'compliance', href: '/audit/compliance', capability: 'audit.read', pack: 'agp.policy', feature: 'evidence.signed_packs' },
    { id: 'keys', href: '/audit/keys', capability: DECISION_READERS, pack: 'agp.policy' },
  ] },
  { id: 'setup', href: '/setup', children: [
    { id: 'checklist', href: '/setup/checklist', capability: 'entitlement.manage' },
    { id: 'identity', href: '/setup/identity', capability: 'entitlement.manage' },
    { id: 'people', href: '/setup/people', capability: 'directory.read' },
    { id: 'roles', href: '/setup/roles', capability: 'entitlement.manage' },
    { id: 'bindings', href: '/setup/bindings', capability: BINDING_READERS },
    { id: 'tools', href: '/setup/tools', capability: 'agent.manage', pack: 'agp.tools' },
    { id: 'connectors', href: '/setup/connectors', capability: 'agent.manage', pack: 'agp.shadow' },
    { id: 'issuers', href: '/setup/trusted-issuers', capability: 'entitlement.manage', pack: 'agp.identity' },
    { id: 'events', href: '/setup/events', capability: EVENT_READERS, pack: 'agp.core' },
    { id: 'dataplanes', href: '/setup/data-planes', capability: 'entitlement.manage', pack: 'agp.hybrid', feature: 'hybrid.data_planes' },
    { id: 'edition', href: '/setup/edition', capability: 'entitlement.manage' },
  ] },
];

export type Gate = { kind: 'ok' } | { kind: 'forbidden'; capability: string } | { kind: 'not_found' };
const listOf = (value: string | readonly string[] | undefined): readonly string[] => value === undefined ? [] : typeof value === 'string' ? [value] : value;

function gate(session: ConsoleSession, packs: readonly string[], child: NavItem['children'][number]): Gate {
  if (!listOf(child.pack).every(pack => packs.includes(pack))) return { kind: 'not_found' };
  const needed = listOf(child.capability);
  if (!needed.some(capability => can(session, capability))) return { kind: 'forbidden', capability: needed[0] };
  return { kind: 'ok' };
}

export function gateFor(session: ConsoleSession, packs: readonly string[], childId: string): Gate {
  const child = AREAS.flatMap(area => area.children).find(entry => entry.id === childId);
  return child === undefined ? { kind: 'not_found' } : gate(session, packs, child);
}

export function changeRequestsOn(packs: readonly string[]): boolean {
  return CHANGE_REQUEST_PACKS.every(pack => packs.includes(pack));
}

const licensed = (child: NavItem['children'][number], features: readonly string[]): boolean => child.feature === undefined || features.includes(child.feature);

export function navFor(session: ConsoleSession, packs: readonly string[], features: readonly string[] = []): NavItem[] {
  const items: NavItem[] = [{ id: 'home', href: '/', children: [] }];
  for (const area of AREAS) {
    const children = area.children.filter(child => gate(session, packs, child).kind === 'ok' && licensed(child, features));
    if (children.length > 0) items.push({ id: area.id, href: area.href, children });
  }
  return items;
}

export function railFor(items: NavItem[]): RailItem[] {
  const link = ({ id, href }: { id: string; href: string }) => ({ label: NAV_LABELS[id], href });
  return items.map(item => item.id === 'home' ? link(item) : { ...link(item), children: item.children.map(link) });
}

/** The rail entry a page belongs to: the longest child href that is the path or a parent of it, so a detail page marks its list. */
export function activeEntry(pathname: string, items: NavItem[]): string | null {
  return longestMatch(items.flatMap(item => item.children.map(child => child.href)), pathname);
}
