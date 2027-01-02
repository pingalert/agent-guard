import type { PageState } from '../../design';
import { agentRuns, agentTrust, type AgentView, kills, type RunView } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { pageQuery } from '../../lib/api/paging';
import { request } from '../../lib/api/request';
import { can, type ConsoleSession } from '../../lib/session/session';
import { searchParamsOf } from '../setup/roles';

export const AGENT_VIEWS = { view: ['discovered'] } as const;
export const AGENTS_PAGE = 50;
const ACTIVE_KILL: readonly string[] = ['engaged', 'acknowledged'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const isAgentId = (id: string): boolean => UUID.test(id);
export const agentHref = (id: string): string => `/operate/agents/${encodeURIComponent(id)}`;
export const runHref = (id: string): string => `/operate/runs/${encodeURIComponent(id)}`;

export const DISCOVERED_TEXT = 'Discovered agents were found by a registry connector. The platform does not mediate their calls, so a kill or an approval cannot stop them. They are shown here read-only.';
export const SUSPENDED_TEXT = 'This agent\'s sponsor has left your organisation, so it starts no runs. Unless an administrator gives it a new sponsor, it is killed when the grace period ends.';
export const NO_TRUST_TEXT = 'No approved trust score';
export const NONE_TEXT = 'None';
/** A discovered agent's connector, region or account, or None when the connector did not report it. */
export const orNone = (value: string | undefined): string => (value ? value : NONE_TEXT);
export const MORE_KILLS_TEXT = 'There are more than 200 active kills. The kill switch lists them all.';
export const CONNECTOR_TEXT: Readonly<Record<string, string>> = {
  cloud_agent: 'Cloud agent', unusual_sa: 'Unusual service account', mcp_list: 'MCP server list',
  http_inventory: 'HTTP inventory', aws_agent_registry: 'AWS agent registry', google_agent_registry: 'Google agent registry',
};
export const MODE_TEXT: Readonly<Record<string, string>> = {
  hosted: 'Hosted', attached: 'Attached', protocol: 'Protocol', external: 'External', discovered: 'Discovered',
};
export const CONTROL_TEXT: Readonly<Record<string, string>> = { observe: 'Observe', enforce: 'Enforce' };
export const TRACES_TEXT: Readonly<Record<string, string>> = { off: 'Off', optional: 'Optional', required: 'Required' };
export const DIGEST_TEXT: Readonly<Record<string, string>> = {
  artifact_digest: 'Artifact', config_digest: 'Configuration', model_digest: 'Model', prompt_digest: 'Prompt',
  tool_digest: 'Tools', policy_digest: 'Policy',
};

export function agentListPage(params: Record<string, string | string[] | undefined>): PageState {
  const page = pageQuery(searchParamsOf(params), AGENT_VIEWS);
  return page.cursor !== undefined && !UUID.test(page.cursor) ? { ...page, invalid: true } : page;
}

export function isDiscovered(agent: Pick<AgentView, 'origin' | 'attachment_mode'>): boolean {
  return agent.origin === 'discovered' || agent.attachment_mode === 'discovered';
}

export function agentPage<T extends { id: string }>(items: readonly T[], page: PageState): { rows: T[]; nextCursor: string | null } {
  const start = page.cursor === undefined ? 0 : items.findIndex(item => item.id === page.cursor) + 1;
  if (page.cursor !== undefined && start === 0) return { rows: [], nextCursor: null };
  const rows = items.slice(start, start + AGENTS_PAGE);
  return { rows, nextCursor: items.length > start + AGENTS_PAGE ? rows[rows.length - 1].id : null };
}

export function agentKills<K extends { id: string; scope: string; scope_id: string; status: string }>(kills: readonly K[], agentId: string, versionIds: readonly string[], tenantId: string): K[] {
  return kills.filter(kill => ACTIVE_KILL.includes(kill.status) && (
    (kill.scope === 'agent' && kill.scope_id === agentId)
    || (kill.scope === 'agent_version' && versionIds.includes(kill.scope_id))
    || (kill.scope === 'tenant' && kill.scope_id === tenantId)));
}

type Kill = { id: string; scope: string; scope_id: string; status: string };
export async function loadAgentKills(agentId: string, versionIds: readonly string[], tenantId: string): Promise<ApiOutcome<{ items: Kill[]; more: boolean }>> {
  const pages = await Promise.all(ACTIVE_KILL.map(status => request(kills, {}, { query: { status, limit: '200' } })));
  const items: Kill[] = [];
  let more = false;
  for (const page of pages) {
    if (page.kind !== 'ok') return page;
    if (!Array.isArray(page.data?.items)) return { kind: 'retry' };
    items.push(...page.data.items);
    if (page.data.next_cursor) more = true;
  }
  return { kind: 'ok', data: { items: agentKills(items, agentId, versionIds, tenantId), more } };
}

export type Trust = { kind: 'score'; score: number; revision: number; updatedAt: string; approvedBy: string }
  | { kind: 'none' } | { kind: 'off' } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };

export async function loadTrust(agentId: string, packs: readonly string[]): Promise<Trust> {
  if (!packs.includes('agp.identity')) return { kind: 'off' };
  const outcome = await request(agentTrust, { agent_id: agentId });
  if (outcome.kind === 'not_found') return { kind: 'none' };
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  const data = outcome.data;
  if (!Number.isInteger(data?.trust_score) || data.trust_score < 0 || data.trust_score > 100 || !Number.isInteger(data.revision)
    || typeof data.updated_at !== 'string' || typeof data.approved_by !== 'string') {
    return { kind: 'failed', outcome: { kind: 'retry' } };
  }
  return { kind: 'score', score: data.trust_score, revision: data.revision, updatedAt: data.updated_at, approvedBy: data.approved_by };
}

export const trustText = (score: number): string => `${score} / 100`;

export async function loadAgentRuns(agentId: string, state?: 'taint_lost'): Promise<ApiOutcome<RunView[]>> {
  const outcome = await request(agentRuns, {}, { query: { agent_id: agentId, ...(state ? { state } : {}), limit: '20' } });
  if (outcome.kind !== 'ok') return outcome;
  return Array.isArray(outcome.data?.items) ? { kind: 'ok', data: outcome.data.items } : { kind: 'retry' };
}

export function killHref(scope: 'agent' | 'agent_version', scopeId: string): string {
  return `/operate/kills/new?${new URLSearchParams({ scope, scope_id: scopeId })}`;
}

export function canKill(session: ConsoleSession, agent: Pick<AgentView, 'origin' | 'attachment_mode'>): boolean {
  return can(session, 'kill.manage') && !isDiscovered(agent);
}

export function canResponsor(session: ConsoleSession, agent: Pick<AgentView, 'state'>): boolean {
  return can(session, 'agent.sponsor') && agent.state === 'suspended_pending_sponsor';
}

export function sponsorOptions(names: ReadonlyMap<string, { name: string; kind: 'user' | 'group' }>, current: string): { value: string; label: string }[] {
  return [...names].filter(([id, person]) => id !== current && person.kind === 'user')
    .map(([value, person]) => ({ value, label: person.name }))
    .sort((a, b) => a.label.localeCompare(b.label, 'en'));
}
