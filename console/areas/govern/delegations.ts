import type { ConfirmTarget, PageState } from '../../design';
import { type DelegationView, delegationCreate, delegationRevoke, peerCallCreate } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { pageQuery } from '../../lib/api/paging';
import type { ConsoleSession } from '../../lib/session/session';
import type { EffectiveAction } from '../account/account';
import { utcFromInput } from '../audit/query';

export type { DelegationView } from '../../lib/api/calls';
export const DELEGATIONS_PATH = '/govern/delegations';
export const NEW_DELEGATION_PATH = '/govern/delegations/new';
export const READ_CAPABILITY = 'agent.manage';
export const GRANT_CAPABILITY = 'delegation.grant';
export const REVOKE_CAPABILITY = 'delegation.revoke';
export const PEER_CALL_CAPABILITY = 'a2a.grant';
export const PEER_CALL_PACK = 'agp.a2a';
export const PAGE_SIZE = 50;
export const LIST_LIMIT = 500;
export const MAX_GRANT_DAYS = 366;
export const MAX_CAPABILITIES = 64;
export const DELEGATION_VIEWS = { view: ['break-glass'] } as const;
export const DELEGATION_FILTERS = { state: ['active', 'revoked', 'expired'] } as const;
export type ShownState = (typeof DELEGATION_FILTERS.state)[number];
/** The environments a delegation may name, as the API lists them. */
export const ENVIRONMENTS = ['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp'] as const;
export const TRUST_TIERS = ['untrusted', 'internal', 'prod-write'] as const;
const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
/** Peer-call lifetimes. The API caps one at 24 hours from when it receives it, so the longest keeps five minutes in hand for clock drift. */
export const PEER_CALL_EXPIRY = ['15m', '1h', '4h', '24h'] as const;
export type PeerCallExpiry = (typeof PEER_CALL_EXPIRY)[number];
export const PEER_CALL_EXPIRY_MS: Readonly<Record<PeerCallExpiry, number>> = { '15m': 15 * MINUTE_MS, '1h': HOUR_MS, '4h': 4 * HOUR_MS, '24h': 24 * HOUR_MS - 5 * MINUTE_MS };
export const PEER_CALL_EXPIRY_TEXT: Readonly<Record<PeerCallExpiry, string>> = { '15m': '15 minutes', '1h': '1 hour', '4h': '4 hours', '24h': '24 hours' };

export const DELEGATIONS_HEADING = 'Delegations';
export const DELEGATION_HEADING = 'Delegation';
export const NEW_DELEGATION_HEADING = 'New delegation';
export const NEW_DELEGATION_TEXT = 'New delegation';
export const ALL_DELEGATIONS_TEXT = 'All delegations';
export const DELEGATIONS_TAB = 'Delegations';
export const BREAK_GLASS_TAB = 'Break-glass grants';
export const NEW_DELEGATION_INTRO = 'Grant an agent some of your own authority: the tools it may call, in which environments, and for how long. Times are UTC.';
export const LIMIT_TEXT = 'The API lists at most 500 delegations, oldest first, so newer ones may be missing here.';
export const NO_AGENTS_TEXT = 'There are no agents to grant authority to.';
export const NONE_TEXT = 'None';
export const YOU_TEXT = 'You';
export const CAPABILITIES_HINT = 'Tool names such as github.pr.merge, separated by commas or spaces; at most 64.';
export const STARTS_HINT = 'Leave empty to start now.';
export const PROBLEM_TEXT: Readonly<Record<GrantProblem, string>> = {
  grantee: 'Choose the agent to grant to.',
  capabilities: 'Give 1 to 64 different tool names, each lower-case words joined by dots, such as github.pr.merge.',
  environments: 'Choose at least one environment.',
  window: 'The grant must end after it starts and after now, at most 366 days after it starts.',
};
export const GRANT_TITLE = 'Grant this delegation?';
export const GRANT_REFUSED_TEXT = 'The control plane did not accept this grant. Check the tool names, environments and times, then try again.';
export const GRANT_LIMIT_TEXT = 'This agent already holds 64 active grants from you that overlap this window. Revoke one, or wait for one to expire.';
export const GRANT_RETRY_TEXT = 'No answer came back, so the grant may already exist. Grant again to finish it: the same grant is not made twice.';
export const REVOKE_TITLE = 'Revoke this delegation?';
export const REVOKED_TEXT = 'Revoked. The agent loses this authority, and so does every delegation and peer call that rests on it.';
export const ALREADY_REVOKED_TEXT = 'This delegation was already revoked.';
export const SCOPED_REVOKE_TEXT = 'You can revoke delegations only on agents you sponsor or are bound to.';
export const SCOPED_REFUSED_TEXT = 'You can revoke delegations only on agents you sponsor or are bound to, and this one is not.';
export const PEER_CALL_TITLE = 'Create this peer call?';
export const PEER_CALL_HEADING = 'Create a peer call';
export const PEER_CALL_INTRO = 'Let this agent call another agent with one of the tools this delegation grants. The peer call ends at its expiry or when this delegation ends, whichever is first.';
export const NO_CALLEES_TEXT = 'There is no other agent to call.';
export const PEER_CALL_REFUSED_TEXT = 'The control plane refused this peer call: the calling agent does not hold this tool in this environment at this trust tier, or a kill applies.';
export const PEER_CALL_PRECONDITION_TEXT = 'The called agent cannot take this trust tier, or the chain of peer calls would be too long.';
export const PEER_CALL_INVALID_TEXT = 'This peer call was not accepted. Check the choices and try again.';
export const AGENT_NOT_FOUND_TEXT = 'One of the agents was not found. It may have been removed.';
export const PEER_CALL_RETRY_TEXT = 'No answer came back, so the peer call may already exist. Create it again to finish it: the same peer call is not made twice.';

export type GrantProblem = 'grantee' | 'capabilities' | 'environments' | 'window';
export type GrantInput = { grantee: string; capabilities: string; environments: string[]; notBefore?: string; expiresAt: string };
export type DelegationBody = {
  grantor_principal_id: string; grantee_principal_id: string; capabilities: string[]; environments: string[];
  not_before?: string; expires_at: string; sponsor_principal_id: string;
};
export type Grantee = { id: string; name: string; sponsor: string };
type Failed = { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };
export type CreateResult = { kind: 'created'; id: string } | Failed;
export type RevokeResult = { kind: 'revoked' } | { kind: 'already_revoked' } | Failed;
export type RevokeMode = 'any' | 'scoped' | 'none';
export type RevokeTarget = { id: string; grantee: string; capabilities: readonly string[] };
export type PeerCallBody = {
  caller_agent_id: string; callee_agent_id: string; capability: string; environment: string; trust_tier: string; expires_at: string;
};

const CAPABILITY = /^[a-z][a-z0-9_-]{0,62}(\.[a-z][a-z0-9_-]{0,62}){1,7}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Not the session module's can(): this module is also in the browser bundle, which must not load the server's session reader.
const can = (session: ConsoleSession, capability: string) => session.capabilities.includes(capability);
const record = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const nonEmpty = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const strings = (value: unknown): value is string[] => Array.isArray(value) && value.length > 0 && value.every(nonEmpty);
const instant = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
/** An instant as the API takes it: UTC, to the second, ending in Z. */
const utcSecond = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

export function delegationHref(id: string): string {
  return `${DELEGATIONS_PATH}/${encodeURIComponent(id)}`;
}

/** The API sends active or revoked; an active grant whose expiry has passed is expired. */
export function delegationState(d: Pick<DelegationView, 'state' | 'expires_at'>, now: Date): ShownState {
  if (d.state === 'revoked') return 'revoked';
  return Date.parse(d.expires_at) <= now.getTime() ? 'expired' : 'active';
}

export function readDelegation(item: unknown): DelegationView | null {
  if (!record(item)) return null;
  if (![item.id, item.grantor_principal_id, item.grantee_principal_id, item.sponsor_principal_id].every(nonEmpty)) return null;
  if (!strings(item.capabilities) || !strings(item.environments)) return null;
  if (item.state !== 'active' && item.state !== 'revoked') return null;
  if (item.sponsor_status !== 'ok' && item.sponsor_status !== 'orphan') return null;
  if (!Number.isInteger(item.chain_depth) || ![item.not_before, item.expires_at, item.created_at].every(instant)) return null;
  if (item.parent_delegation_id !== undefined && !nonEmpty(item.parent_delegation_id)) return null;
  return item as DelegationView;
}

/** Every item must read, or the whole list is null: never a shorter list. */
export function readDelegations(items: unknown): DelegationView[] | null {
  if (!Array.isArray(items)) return null;
  const rows: DelegationView[] = [];
  for (const item of items) {
    const row = readDelegation(item);
    if (row === null) return null;
    rows.push(row);
  }
  return rows;
}

/** The list's address: the break-glass tab takes no filter or cursor; the delegations take the state filter and a cursor. */
export function delegationAddress(params: URLSearchParams): { breakGlass: boolean; page: PageState } {
  const listed = pageQuery(params, { ...DELEGATION_FILTERS, ...DELEGATION_VIEWS });
  const breakGlass = listed.filters.view === 'break-glass';
  const filters: Record<string, string> = listed.filters.state === undefined ? {} : { state: listed.filters.state };
  const invalid = listed.invalid || (breakGlass && (filters.state !== undefined || listed.cursor !== undefined));
  return { breakGlass, page: { ...(listed.cursor === undefined ? {} : { cursor: listed.cursor }), filters, invalid } };
}

/** Newest first, 50 a page; the cursor is the id of the last row shown. A cursor that names no row is null. */
export function delegationPage(rows: readonly DelegationView[], page: PageState, now: Date): { rows: DelegationView[]; nextCursor: string | null } | null {
  const newest = [...rows].reverse();
  const start = page.cursor === undefined ? 0 : newest.findIndex(row => row.id === page.cursor) + 1;
  if (start === 0 && page.cursor !== undefined) return null;
  const state = page.filters.state;
  const matching = newest.slice(start).filter(row => state === undefined || delegationState(row, now) === state);
  const shown = matching.slice(0, PAGE_SIZE);
  return { rows: shown, nextCursor: matching.length > PAGE_SIZE ? shown[shown.length - 1].id : null };
}

/** The tool names typed into the form: split on commas and white space. */
export function capabilityList(text: string): string[] {
  return text.split(/[\s,]+/).filter(name => name !== '');
}

/** What stops a grant before any request: the API checks every rule again. */
export function grantProblems(input: GrantInput, now: Date): GrantProblem[] {
  const problems: GrantProblem[] = [];
  if (!UUID.test(input.grantee)) problems.push('grantee');
  const names = capabilityList(input.capabilities);
  if (names.length === 0 || names.length > MAX_CAPABILITIES || !names.every(name => CAPABILITY.test(name)) || new Set(names).size !== names.length) problems.push('capabilities');
  if (input.environments.length === 0 || !input.environments.every(env => (ENVIRONMENTS as readonly string[]).includes(env))) problems.push('environments');
  const starts = input.notBefore ? utcFromInput(input.notBefore) : null;
  const ends = utcFromInput(input.expiresAt);
  const from = starts === null ? now.getTime() : Date.parse(starts);
  const windowOk = ends !== null && (!input.notBefore || starts !== null) && Date.parse(ends) > now.getTime()
    && Date.parse(ends) > from && Date.parse(ends) - from <= MAX_GRANT_DAYS * DAY_MS;
  if (!windowOk) problems.push('window');
  return problems;
}

/** The create body: the signed-in person grants their own authority, and the sponsor is the grantee agent's own sponsor. */
export function delegationBody(input: GrantInput, session: Pick<ConsoleSession, 'principalId'>, grantee: Grantee): DelegationBody {
  const starts = input.notBefore ? utcFromInput(input.notBefore) : null;
  return {
    grantor_principal_id: session.principalId, grantee_principal_id: grantee.id, capabilities: capabilityList(input.capabilities),
    environments: ENVIRONMENTS.filter(env => input.environments.includes(env)), ...(starts === null ? {} : { not_before: starts }),
    expires_at: utcFromInput(input.expiresAt) ?? '', sponsor_principal_id: grantee.sponsor,
  };
}

/** The agents a grant can name: each with its sponsor, which the API records on the grant. */
export function grantees(items: unknown): Grantee[] {
  if (!Array.isArray(items)) return [];
  return items.filter(record).filter(item => UUID.test(String(item.id)) && nonEmpty(item.name) && UUID.test(String(item.sponsor_principal_id)))
    .map(item => ({ id: item.id as string, name: item.name as string, sponsor: item.sponsor_principal_id as string }));
}

/** The agents a peer call can go to: every registered agent but the caller (a discovered agent cannot take one). */
export function calleeOptions(items: unknown, callerId: string): { value: string; label: string }[] {
  if (!Array.isArray(items)) return [];
  return items.filter(record).filter(item => nonEmpty(item.id) && nonEmpty(item.name) && item.id !== callerId
    && item.origin !== 'discovered' && item.attachment_mode !== 'discovered').map(item => ({ value: item.id as string, label: item.name as string }));
}

export async function createDelegation(body: DelegationBody, key: string): Promise<CreateResult> {
  const outcome = await mutate(delegationCreate, {}, body, { idempotencyKey: key });
  if (outcome.kind === 'ok' && nonEmpty(outcome.data?.id)) return { kind: 'created', id: outcome.data.id };
  return { kind: 'failed', outcome: outcome.kind === 'ok' ? { kind: 'retry' } : outcome };
}

/** A grant's answer as fixed copy; null where the page's outcome state says it instead. */
export function grantText(result: CreateResult): string | null {
  if (result.kind === 'created') return null;
  const { outcome } = result;
  if (outcome.kind === 'field') return GRANT_REFUSED_TEXT;
  if (outcome.kind === 'retry' && outcome.rateLimited) return GRANT_LIMIT_TEXT;
  if (outcome.kind === 'retry') return GRANT_RETRY_TEXT;
  return null;
}

/** Revoke as the RBAC explanation says: anywhere, only on covered agents, or not at all. Without it, the session's own list. */
export function delegationMode(session: Pick<ConsoleSession, 'capabilities'>, effective: readonly EffectiveAction[] | null): RevokeMode {
  const held = effective === null
    ? (session.capabilities.includes(REVOKE_CAPABILITY) ? 'allow' : undefined)
    : effective.find(entry => entry.action === REVOKE_CAPABILITY)?.decision;
  return held === 'allow' ? 'any' : held === 'scoped' ? 'scoped' : 'none';
}

export function revokeTarget(target: RevokeTarget): ConfirmTarget {
  return { label: 'Delegation to', name: `${target.grantee}: ${target.capabilities.join(', ')}`, id: target.id };
}

export async function revokeDelegation(id: string, key: string): Promise<RevokeResult> {
  const outcome = await mutate(delegationRevoke, { id }, undefined, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'revoked' };
  if (outcome.kind === 'conflict') return { kind: 'already_revoked' };
  return { kind: 'failed', outcome };
}

/** Peer-call creation: an a2a.grant holder with agp.a2a on, on an active delegation in force, that they granted themselves. */
export function mayCreatePeerCall(session: ConsoleSession, delegation: Pick<DelegationView, 'state' | 'not_before' | 'expires_at' | 'grantor_principal_id'>,
  packs: readonly string[], now: Date): boolean {
  return can(session, PEER_CALL_CAPABILITY) && packs.includes(PEER_CALL_PACK) && delegationState(delegation, now) === 'active'
    && Date.parse(delegation.not_before) <= now.getTime() && delegation.grantor_principal_id === session.principalId;
}

export function peerCallBody(input: Omit<PeerCallBody, 'expires_at'>, expiry: PeerCallExpiry, now: Date): PeerCallBody {
  return { ...input, expires_at: utcSecond(now.getTime() + PEER_CALL_EXPIRY_MS[expiry]) };
}

export async function createPeerCall(body: PeerCallBody, key: string): Promise<CreateResult> {
  const outcome = await mutate(peerCallCreate, {}, body, { idempotencyKey: key });
  if (outcome.kind === 'ok' && nonEmpty(outcome.data?.id)) return { kind: 'created', id: outcome.data.id };
  return { kind: 'failed', outcome: outcome.kind === 'ok' ? { kind: 'retry' } : outcome };
}

/** A peer call's refusal as fixed copy; null where the outcome state says it instead. */
export function peerCallText(result: CreateResult): string | null {
  if (result.kind === 'created') return null;
  switch (result.outcome.kind) {
    case 'forbidden': return result.outcome.capability === undefined ? PEER_CALL_REFUSED_TEXT : null;
    case 'conflict': return PEER_CALL_PRECONDITION_TEXT;
    case 'field': return PEER_CALL_INVALID_TEXT;
    case 'not_found': return AGENT_NOT_FOUND_TEXT;
    case 'retry': return PEER_CALL_RETRY_TEXT;
    default: return null;
  }
}
