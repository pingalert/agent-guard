import type { Status } from '../../design';
import { type AgentView, agents, approvals, changeRequests, type KillView, kills, policyDecisionSummary, riskProposals, setup } from '../../lib/api/calls';
import { decisionsHref, filterHref } from '../audit/decisions';
import { presetWindow } from '../audit/query';
import { changeRequestRows } from '../govern/change-requests';
import { mayCheck } from '../govern/makers';
import { tenantLabel } from '../operate/kills';
import { badgeOf, KILL_STATUS, SCOPE_TEXT } from '../operate/labels';
import { agentNames } from '../operate/peer-calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { request } from '../../lib/api/request';
import { can, type ConsoleSession } from '../../lib/session/session';

export type SectionId = 'approvals' | 'change-requests' | 'risk-proposals' | 'kills' | 'denials' | 'setup';
export type Section = { id: SectionId; title: string; capability: string | readonly string[]; packs: readonly string[]; href: string };
export type AttentionItem = { id: string; status: Status; label?: string; title: string; detail?: string; at?: string; href?: string };
export type SectionResult = { id: SectionId; title: string; href: string } & (
  { state: 'ok'; count: number; items: AttentionItem[]; more?: boolean } | { state: 'error'; requestId?: string }
);

export const SECTIONS: readonly Section[] = [
  { id: 'approvals', title: 'Held calls awaiting your approval', capability: 'approval.decide', packs: ['agp.identity', 'exec.temporal'], href: '/operate/approvals' },
  { id: 'change-requests', title: 'Change requests awaiting you', capability: ['change_request.decide', 'break_glass.approve_beyond_cap'], packs: ['agp.identity', 'exec.temporal'], href: '/govern/change-requests' },
  { id: 'risk-proposals', title: 'Risk proposals awaiting you', capability: 'riskcontext.approve', packs: ['agp.identity'], href: '/govern/risk-proposals' },
  { id: 'kills', title: 'Active kills', capability: 'kill.manage', packs: [], href: '/operate/kills' },
  { id: 'denials', title: 'Recent denials on agents you sponsor', capability: 'agent.manage', packs: ['agp.core', 'agp.policy'], href: '/audit/decisions' },
  { id: 'setup', title: 'Setup checklist', capability: 'entitlement.manage', packs: [], href: '/setup/checklist' },
];

export function sectionsFor(session: ConsoleSession, packs: readonly string[]): Section[] {
  return SECTIONS.filter(section => {
    const packsOn = section.packs.every(pack => packs.includes(pack));
    const allowed = (typeof section.capability === 'string' ? [section.capability] : section.capability).some(capability => can(session, capability));
    const bootstrap = section.id !== 'setup' || session.bootstrapAdmin;
    return packsOn && allowed && bootstrap;
  });
}

const ACTIVE_KILL: readonly string[] = ['engaged', 'acknowledged'];
type Roster = () => Promise<ApiOutcome<{ items: AgentView[] }>>;

/** One agent roster read per Home load, shared by the cards that use it. */
function rosterOnce(passive: boolean): Roster {
  let read: ReturnType<Roster> | undefined;
  return () => (read ??= request(agents, {}, { passive }));
}

/** An active kill on Home: its scope and what it stops, named as far as the roster and the session can name it. */
export function killTitle(item: Pick<KillView, 'scope' | 'scope_id' | 'agent_id'>, names: ReadonlyMap<string, string>, tenant: string): string {
  const scope = Object.hasOwn(SCOPE_TEXT, item.scope) ? SCOPE_TEXT[item.scope] : item.scope;
  if (item.scope === 'tenant') return `${scope}: ${tenant}`;
  const agent = item.scope === 'agent' ? item.scope_id : item.scope === 'agent_version' ? item.agent_id : undefined;
  return `${scope}: ${(agent === undefined ? undefined : names.get(agent)) ?? item.scope_id}`;
}

/** A sponsored agent's denials in the last 24 hours, as the Home card counts them. */
export function denialsText(count: number): string {
  return count === 1 ? '1 denial' : `${count} denials`;
}

const HIDDEN: readonly string[] = ['not_found', 'forbidden'];
const STEPS = [
  ['identity', 'Confirm identity'], ['scim', 'Connect SCIM'], ['role_mapping', 'Map groups to roles'],
  ['licence', 'Licence'], ['optional', 'Optional connections'],
] as const;

async function loadSection({ id, title, href }: Section, session: ConsoleSession, passive: boolean, roster: Roster, named: boolean, now: Date): Promise<SectionResult | null> {
  function ok(items: AttentionItem[], count = items.length, more = false): SectionResult {
    return { id, title, href, state: 'ok', count, items: items.slice(0, 5), ...(more ? { more } : {}) };
  }
  function failed(outcome: Exclude<ApiOutcome<unknown>, { kind: 'ok' }>): SectionResult | null {
    if (HIDDEN.includes(outcome.kind)) return null;
    return { id, title, href, state: 'error', requestId: outcome.kind === 'retry' ? outcome.requestId : undefined };
  }

  switch (id) {
    case 'approvals': {
      const outcome = await request(approvals, {}, { passive, query: { state: 'pending' } });
      if (outcome.kind !== 'ok') return failed(outcome);
      return ok(outcome.data.items
        .filter(item => item.requester_principal_id !== session.principalId)
        .map(item => ({ id: item.id, status: 'held', title: item.capability, at: item.created_at })));
    }
    case 'change-requests': {
      const outcome = await request(changeRequests, {}, { passive, query: { state: 'pending' } });
      if (outcome.kind !== 'ok') return failed(outcome);
      // Every item must read before any is counted: the rows check each field mayCheck reads.
      const rows = changeRequestRows(outcome.data.items);
      if (rows === null) return failed({ kind: 'retry' });
      return ok([], outcome.data.items.filter(item => mayCheck(session, item, now)).length);
    }
    case 'risk-proposals': {
      const outcome = await request(riskProposals, {}, { passive, query: { state: 'pending' } });
      if (outcome.kind !== 'ok') return failed(outcome);
      return ok(outcome.data.items
        .filter(item => item.proposed_by !== session.principalId)
        .map(item => ({ id: item.id, status: 'pending', at: item.created_at,
          title: item.kind === 'trust' ? 'Trust score change' : 'Blast radius change' })));
    }
    case 'kills': {
      const [pages, read] = await Promise.all([
        Promise.all(ACTIVE_KILL.map(status => request(kills, {}, { passive, query: { status, limit: '200' } }))),
        named ? roster() : null,
      ]);
      const refused = pages.find(outcome => outcome.kind !== 'ok');
      if (refused) return failed(refused);
      const items = pages.flatMap(outcome => outcome.kind === 'ok' ? outcome.data.items : []);
      const names = agentNames(read?.kind === 'ok' ? read.data?.items : null);
      return ok(items.map(item => {
        const badge = badgeOf(KILL_STATUS, item.status);
        return { id: item.id, status: badge.status, label: badge.label, title: killTitle(item, names, tenantLabel(session)) };
      }), items.length, pages.some(outcome => outcome.kind === 'ok' && Boolean(outcome.data.next_cursor)));
    }
    case 'denials': {
      const listed = await roster();
      if (listed.kind !== 'ok') return failed(listed);
      const sponsored = new Set(listed.data.items.filter(agent => agent.sponsor_principal_id === session.principalId).map(agent => agent.id));
      if (!sponsored.size) return ok([]);
      const base = { outcome: 'denied', ...presetWindow('24h', now) };
      const outcome = await request(policyDecisionSummary, {}, { passive, query: { group_by: 'agent_id', ...base } });
      if (outcome.kind !== 'ok') return failed(outcome);
      if (!Array.isArray(outcome.data?.groups)) return failed({ kind: 'retry' });
      // Only the groups of agents the person sponsors count; the summary groups the whole organisation's denials by agent.
      const mine = outcome.data.groups.flatMap(group => {
        const agentId = group.keys.agent_id;
        return typeof agentId === 'string' && sponsored.has(agentId) ? [{ agentId, group }] : [];
      });
      const items = mine.map<AttentionItem>(({ agentId, group }) => ({ id: agentId, status: 'denied', title: group.agent_name ?? agentId,
        detail: denialsText(group.count), at: group.last_at, href: filterHref(base, 'agent_id', agentId) }));
      const count = mine.reduce((sum, { group }) => sum + group.count, 0);
      return { ...ok(items, count, outcome.data.truncated), href: decisionsHref(base) };
    }
    case 'setup': {
      const outcome = await request(setup, {}, { passive });
      if (outcome.kind !== 'ok') return failed(outcome);
      if (!outcome.data.open) return null;
      const items = STEPS.map<AttentionItem>(([id, title]) => ({
        id, title, status: outcome.data.steps[id].status === 'pending' ? 'pending' : 'allowed',
      }));
      return ok(items, items.filter(item => item.status === 'pending').length);
    }
  }
}

export async function loadAttention(session: ConsoleSession, packs: readonly string[], opts?: { passive?: boolean; now?: Date }): Promise<SectionResult[]> {
  const passive = opts?.passive === true;
  const shown = sectionsFor(session, packs);
  const roster = rosterOnce(passive);
  // The kills card names agents only from the roster the denials card reads anyway: it never reads the roster itself.
  const named = shown.some(section => section.id === 'denials');
  const now = opts?.now ?? new Date();
  const results = await Promise.all(shown.map(section => loadSection(section, session, passive, roster, named, now)));
  return results.filter((result): result is SectionResult => result !== null);
}
