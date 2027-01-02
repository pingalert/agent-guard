import { type ChangeRequestView, createChangeRequest } from '../../lib/api/calls';
import { type ApiOutcome, LICENCE_REQUIRED } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';

export const BREAK_GLASS_TAB_PATH = '/govern/delegations?view=break-glass';
export const BREAK_GLASS_NEW_PATH = '/govern/delegations/break-glass/new';
export const BREAK_GLASS_KIND = 'break_glass';
export const BREAK_GLASS_FEATURE = 'oversight.maker_checker';
export const REQUEST_LIMIT = 200;
export const REASON_LIMIT = 500;
/** What a new request can be for. The API still takes a tool, but by an ID that no screen or route gives. */
export const TARGET_TYPES = ['agent', 'agent_version'] as const;
export type TargetType = (typeof TARGET_TYPES)[number];
/** Every target a recorded request may name. */
export const TARGET_TEXT: Readonly<Record<TargetType | 'tool', string>> = { agent: 'Agent', agent_version: 'Agent version', tool: 'Tool' };
export const GRANT_EXPIRY = ['1h', '4h', '24h', '3d', '7d'] as const;
export type GrantExpiry = (typeof GRANT_EXPIRY)[number];
const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;
/** The API caps a grant at 7 days from when it receives it, so the longest keeps five minutes in hand for clock drift. */
export const GRANT_EXPIRY_MS: Readonly<Record<GrantExpiry, number>> = {
  '1h': HOUR_MS, '4h': 4 * HOUR_MS, '24h': 24 * HOUR_MS, '3d': 72 * HOUR_MS, '7d': 168 * HOUR_MS - 5 * MINUTE_MS,
};
export const GRANT_EXPIRY_TEXT: Readonly<Record<GrantExpiry, string>> = { '1h': '1 hour', '4h': '4 hours', '24h': '24 hours', '3d': '3 days', '7d': '7 days' };

export const REQUEST_TEXT = 'Request break-glass';
export const ALL_GRANTS_TEXT = 'All break-glass grants';
export const REQUEST_HEADING = 'Request break-glass access';
export const REQUEST_INTRO = 'A break-glass grant is meant to let an agent or an agent version past the controls that stop it, for a short time. A change approver must approve the request.';
/** Nothing that decides about a call reads an approved grant yet. */
export const NO_EFFECT_TEXT = 'An approved grant is recorded, but it does not change what the agent may do yet.';
export const ACTIVE_CAPTION = 'Active grants';
export const PENDING_CAPTION = 'Waiting for approval';
export const ENDED_CAPTION = 'Ended';
export const NO_ACTIVE_TEXT = 'No active break-glass grants';
export const NO_PENDING_TEXT = 'No break-glass requests waiting';
export const NO_ENDED_TEXT = 'No ended break-glass grants';
export const LIMIT_TEXT = 'The API lists at most 200 break-glass requests, oldest first, so newer ones may be missing here.';
export const MAKER_ONLY_TEXT = 'Only operators can request break-glass access.';
export const TARGET_HINT = 'The ID of one version of an agent, not its version number.';
export const PROBLEM_TEXT: Readonly<Record<BreakGlassProblem, string>> = {
  target: 'Choose what the grant is for and give its ID.',
  reason: 'Give a reason of 1 to 500 characters.',
  expiry: 'Choose how long the grant lasts.',
};
export const REQUEST_TITLE = 'Request this break-glass grant?';
export const REQUEST_REFUSED_TEXT = 'The control plane did not accept this request. Check the target and the reason, then try again.';
export const MAKER_REFUSED_TEXT = 'Your organisation does not let your role request break-glass access.';
export const REQUEST_RETRY_TEXT = 'No answer came back, so the request may have been filed. Check the Waiting for approval list before you request again.';

export type BreakGlassProblem = 'target' | 'reason' | 'expiry';
export type BreakGlassInput = { targetType: string; targetId: string; reason: string; expiry: string };
export type BreakGlassBody = { kind: 'break_glass'; payload: { target_type: TargetType; target_id: string; reason: string; expires_at: string } };
export type RequestResult = { kind: 'requested'; id: string } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };
export type GrantRow = {
  id: string; state: string; targetType: string; targetId: string; reason: string; makerPrincipalId: string; createdAt: string;
  /** When the approved grant ends; null until it is approved. */
  grantEndsAt: string | null;
  /** The end the request asked for. */
  requestedEnd: string;
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const text = (value: unknown): string => (typeof value === 'string' ? value : '');
/** An instant as the API takes it: UTC, to the second, ending in Z. */
const utcSecond = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

function grantRow(item: ChangeRequestView): GrantRow {
  const payload = item.payload !== null && typeof item.payload === 'object' ? item.payload : {};
  return {
    id: item.id, state: item.state, targetType: text(payload.target_type), targetId: text(payload.target_id), reason: text(payload.reason),
    makerPrincipalId: item.maker_principal_id, createdAt: item.created_at,
    grantEndsAt: item.state === 'approved' && typeof item.grant_expires_at === 'string' ? item.grant_expires_at : null,
    requestedEnd: text(payload.expires_at),
  };
}

/**
 * Break-glass requests by what they mean now, newest first: active is approved with a grant end still ahead; pending is
 * waiting and unexpired; everything else (rejected, expired, or a grant past its end) has ended.
 */
export function grantRows(items: ChangeRequestView[], now: Date): { active: GrantRow[]; pending: GrantRow[]; ended: GrantRow[] } {
  const groups = { active: [] as GrantRow[], pending: [] as GrantRow[], ended: [] as GrantRow[] };
  for (const item of [...items].reverse()) {
    if (item.kind !== BREAK_GLASS_KIND) continue;
    const row = grantRow(item);
    if (row.grantEndsAt !== null && Date.parse(row.grantEndsAt) > now.getTime()) groups.active.push(row);
    else if (item.state === 'pending' && Date.parse(item.expires_at) > now.getTime()) groups.pending.push(row);
    else groups.ended.push(row);
  }
  return groups;
}

/** What stops a request before it is sent: the API checks each rule again (its reason limit is 1024 bytes). */
export function breakGlassProblems(input: BreakGlassInput): BreakGlassProblem[] {
  const problems: BreakGlassProblem[] = [];
  if (!(TARGET_TYPES as readonly string[]).includes(input.targetType) || !UUID.test(input.targetId)) problems.push('target');
  const length = [...input.reason.trim()].length;
  if (length < 1 || length > REASON_LIMIT) problems.push('reason');
  if (!(GRANT_EXPIRY as readonly string[]).includes(input.expiry)) problems.push('expiry');
  return problems;
}

export function breakGlassBody(input: BreakGlassInput, now: Date): BreakGlassBody {
  return { kind: 'break_glass', payload: {
    target_type: input.targetType as TargetType, target_id: input.targetId, reason: input.reason.trim(),
    expires_at: utcSecond(now.getTime() + GRANT_EXPIRY_MS[input.expiry as GrantExpiry]),
  } };
}

/** Never retried: a second attempt after a lost answer could file a second request. */
export async function requestBreakGlass(body: BreakGlassBody, key: string): Promise<RequestResult> {
  const outcome = await mutate(createChangeRequest, {}, body, { idempotencyKey: key, retry: false });
  if (outcome.kind === 'ok' && typeof outcome.data?.id === 'string' && outcome.data.id !== '') return { kind: 'requested', id: outcome.data.id };
  return { kind: 'failed', outcome: outcome.kind === 'ok' ? { kind: 'retry' } : outcome };
}

/** A request's refusal as fixed copy; null where the outcome state says it instead (the licence and sign-in among them). */
export function requestText(result: RequestResult): string | null {
  if (result.kind === 'requested') return null;
  const { outcome } = result;
  if (outcome.kind === 'forbidden' && outcome.reason === 'conflicting_roles') return MAKER_REFUSED_TEXT;
  if (outcome.kind === 'forbidden' && outcome.reason === LICENCE_REQUIRED) return null;
  if (outcome.kind === 'field') return REQUEST_REFUSED_TEXT;
  if (outcome.kind === 'retry') return REQUEST_RETRY_TEXT;
  return null;
}
