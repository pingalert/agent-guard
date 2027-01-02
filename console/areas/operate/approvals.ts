import type { ConfirmTarget } from '../../design';
import {
  type ApprovalArgumentsView, type ApprovalResultView, type HitlView, approveApproval, coApproveApproval, denyApproval,
} from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { pageQuery } from '../../lib/api/paging';
import type { ConsoleSession } from '../../lib/session/session';
import type { EffectiveAction } from '../account/account';

export type { HitlView } from '../../lib/api/calls';
export const APPROVALS_PATH = '/operate/approvals';
export const READ_CAPABILITY = 'agent.manage';
export const DECIDE_CAPABILITY = 'approval.decide';
export const DENY_CAPABILITY = 'approval.deny';
export const INBOX_LIMIT = 200;
export const ARGUMENTS_LIMIT = 65_536;
export const APPROVAL_FILTERS = { state: ['pending', 'approved', 'denied', 'expired'] } as const;
export type ApprovalState = (typeof APPROVAL_FILTERS.state)[number];
export type Decision = 'approve' | 'deny' | 'co_approve';
export type DecideMode = { approve: boolean; coApprove: boolean; deny: 'any' | 'scoped' | 'none'; note: string | null };
export type DecideResult = { kind: 'done' } | { kind: 'already_decided' } | { kind: 'already_co_approved' } | { kind: 'run_ended' }
  | { kind: 'refused' } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };
export type Viewer = Pick<ConsoleSession, 'principalId' | 'capabilities'>;

export const STATE_TABS: readonly { state: ApprovalState; label: string }[] = [
  { state: 'pending', label: 'Waiting' }, { state: 'approved', label: 'Approved' },
  { state: 'denied', label: 'Denied' }, { state: 'expired', label: 'Expired' },
];
export const MORE_PENDING_TEXT = 'At least 200 requests are waiting. The API lists the 200 oldest, so only those are shown.';
export const MORE_DECIDED_TEXT = 'The API lists at most 200 requests, oldest first, so newer ones may be missing here.';
export const NEEDS_CO_APPROVAL_TEXT = 'This call is high-consequence: another approver must co-approve it before anyone approves it.';
export const CO_APPROVED_TEXT = 'You co-approved this call. Someone else must approve it.';
export const UNKNOWN_CONSEQUENCE_TEXT = 'The console cannot tell whether this call is high-consequence. If it is, it needs a co-approval before the approval, or it will not run.';
export const SCOPED_DENY_TEXT = 'You can deny only requests of agents you sponsor or are bound to.';
export const OWN_REQUEST_TEXT = 'This is your request. Someone else must decide it.';
export const DONE_TEXT: Readonly<Record<Decision, string>> = {
  approve: 'Approved. The call runs once at the gateway.',
  deny: 'Denied. The call will not run.',
  co_approve: 'Co-approved. Another approver can now approve it.',
};
export const ALREADY_DECIDED_TEXT = 'Already decided: this request was decided or expired before your decision arrived. Its current state is shown.';
export const ALREADY_CO_APPROVED_TEXT = 'Already decided or co-approved: the request was decided, or you co-approved it, before this co-approval arrived. Its current state is shown.';
// A refused decision names every cause the API may mean, whichever reason its answer carries.
export const REFUSED_TEXT: Readonly<Record<Decision, string>> = {
  approve: 'The approval was refused. The person who filed a request and the owners of its agent never count as its approvers; or the directory does not list you, so the platform cannot tell whether you own the agent; or your role no longer holds approval.decide. Someone else can approve it, or an administrator can add you to the directory. If your login name changed, sign out and in again.',
  co_approve: 'The co-approval was refused. The person who filed a request and the owners of its agent never count as its approvers; or the directory does not list you, so the platform cannot tell whether you own the agent; or your role no longer holds approval.decide. Someone else can co-approve it, or an administrator can add you to the directory. If your login name changed, sign out and in again.',
  deny: 'The denial was refused. The person who filed a request cannot deny it, an agent-owner can deny only requests of agents they sponsor or are bound to, or your role no longer holds approval.deny.',
};
export const REASON_REFUSED_TEXT = 'The reason was not accepted. Write plain text of at most 500 characters, without line breaks.';
export const RESUMED_TEXT = 'The call has run. Reload to see its result.';
export const NO_RESULT_TEXT = 'There is no result for this call, and there will not be one.';
export const WAITING_RESULT_TEXT = 'The call has not run yet, so it has no result.';
export const CUT_TEXT = 'Only the first 65,536 characters are shown.';
export const WITHHELD_FALLBACK = 'Withheld.';
export const WITHHELD_TEXT: Readonly<Record<string, string>> = {
  classification_withheld: 'Withheld: the call carries data classified confidential or above.',
  classification_unknown: 'Withheld: the call carries a classification label the platform does not recognise.',
  pii_withheld: 'Withheld: the call is labelled as carrying personal data.',
  unsafe_output: 'Withheld: a secret might remain after redaction.',
  too_large: 'Withheld: the result is too large to show.',
  invalid_response: 'Withheld: the tool\'s answer was not in the expected form.',
};
export const TOKEN_TEXT: Readonly<Record<string, string>> = { none: 'None', issued: 'Issued', consumed: 'Used', revoked: 'Revoked' };
export const RESUME_TEXT: Readonly<Record<string, string>> = { waiting: 'Waiting', resumed: 'Ran', failed: 'Failed' };
export const WILL_NOT_RUN_TEXT = 'Will not run';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STATES: readonly string[] = APPROVAL_FILTERS.state;
export const isApprovalId = (id: string): boolean => UUID.test(id);
export const approvalHref = (id: string): string => `${APPROVALS_PATH}/${encodeURIComponent(id)}`;
export const stateHref = (state: ApprovalState): string => (state === 'pending' ? APPROVALS_PATH : `${APPROVALS_PATH}?state=${state}`);

const record = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const text = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const time = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const count = (value: unknown): value is number => Number.isInteger(value) && (value as number) >= 0;
const orNull = <T>(value: unknown, check: (value: unknown) => value is T): T | null | undefined =>
  value === null ? null : check(value) ? value : undefined;

/** The held-call view with only the fields the console shows: anything else, the stored invocation's key included, is dropped. */
export function parseApproval(body: unknown): HitlView | null {
  if (!record(body) || !record(body.resource) || !Array.isArray(body.risk_breakdown) || !Array.isArray(body.co_approver_principal_ids)) return null;
  if (![body.id, body.tenant_id, body.kind, body.agent_run_id, body.capability, body.environment, body.args_sha256,
    body.requester_principal_id, body.token_state, body.resume_state].every(text)) return null;
  if (!text(body.resource.type) || !text(body.resource.id)) return null;
  if (!STATES.includes(body.state as string) || !time(body.created_at) || !time(body.expires_at)) return null;
  if (!count(body.tool_version) || !count(body.risk_score) || !count(body.co_approvals_needed)) return null;
  const breakdown: { factor: string; points: number }[] = [];
  for (const entry of body.risk_breakdown) {
    if (!record(entry) || !text(entry.factor) || !Number.isInteger(entry.points)) return null;
    breakdown.push({ factor: entry.factor, points: entry.points as number });
  }
  if (!body.co_approver_principal_ids.every(text)) return null;
  const decider = orNull(body.decider_principal_id, text);
  const decidedAt = orNull(body.decided_at, time);
  const resumedAt = orNull(body.resumed_at, time);
  const agentId = orNull(body.agent_id, text);
  const agentName = orNull(body.agent_name, text);
  const high = body.high_consequence === null || typeof body.high_consequence === 'boolean' ? body.high_consequence : undefined;
  if (decider === undefined || decidedAt === undefined || resumedAt === undefined || agentId === undefined || agentName === undefined
    || high === undefined) return null;
  return {
    id: body.id as string, tenant_id: body.tenant_id as string, kind: body.kind as string, agent_run_id: body.agent_run_id as string,
    capability: body.capability as string, tool_version: body.tool_version as number,
    resource: { type: body.resource.type, id: body.resource.id }, environment: body.environment as string,
    args_sha256: body.args_sha256 as string, risk_score: body.risk_score as number, risk_breakdown: breakdown,
    state: body.state as HitlView['state'], requester_principal_id: body.requester_principal_id as string,
    decider_principal_id: decider, created_at: body.created_at as string, expires_at: body.expires_at as string,
    decided_at: decidedAt, token_state: body.token_state as string, resume_state: body.resume_state as string,
    resumed_at: resumedAt, agent_id: agentId, agent_name: agentName, high_consequence: high,
    co_approver_principal_ids: [...body.co_approver_principal_ids] as string[], co_approvals_needed: body.co_approvals_needed as number,
  };
}

/** Every item parsed, or null: a list with one malformed item is a retry, never a partial list. */
export function parseApprovals(items: unknown): HitlView[] | null {
  if (!Array.isArray(items)) return null;
  const rows: HitlView[] = [];
  for (const item of items) {
    const row = parseApproval(item);
    if (row === null) return null;
    rows.push(row);
  }
  return rows;
}

/** The state the address asks for: none means pending. A repeated or unknown state, or any cursor, is a bad address. */
export function inboxState(searchParams: URLSearchParams): { state: ApprovalState; invalid: boolean } {
  const page = pageQuery(searchParams, APPROVAL_FILTERS);
  const state = (page.filters.state ?? 'pending') as ApprovalState;
  return { state, invalid: page.invalid || page.cursor !== undefined };
}

/** Waiting requests oldest first, as the API lists them; decided ones newest first. At most 200. */
export function inboxRows(items: readonly HitlView[], state: string): { rows: HitlView[]; more: boolean } {
  const kept = items.slice(0, INBOX_LIMIT);
  return { rows: state === 'pending' ? kept : kept.reverse(), more: items.length >= INBOX_LIMIT };
}

/** A pending request past its deadline is shown as expired; the API moves it there at the deadline. */
export function shownState(view: Pick<HitlView, 'state' | 'expires_at'>, now: Date): ApprovalState {
  return view.state === 'pending' && Date.parse(view.expires_at) <= now.getTime() ? 'expired' : view.state;
}

/** Whether the detail keeps polling: while it waits for a decision, or approved and waiting to run. */
export function liveWhile(view: Pick<HitlView, 'state' | 'expires_at' | 'resume_state'>, now: Date): boolean {
  return shownState(view, now) === 'pending' || (view.state === 'approved' && view.resume_state === 'waiting');
}

const NOTHING: DecideMode = { approve: false, coApprove: false, deny: 'none', note: null };

/** Which decisions to offer. The API decides again on every write; this only hides what it would refuse. */
export function decideMode(session: Viewer, effective: readonly EffectiveAction[] | null, view: HitlView, now: Date): DecideMode {
  if (shownState(view, now) !== 'pending' || view.requester_principal_id === session.principalId) return NOTHING;
  const decider = session.capabilities.includes(DECIDE_CAPABILITY);
  const coApprover = view.co_approver_principal_ids.includes(session.principalId);
  const approve = decider && (view.high_consequence !== true || view.co_approvals_needed === 0) && !(coApprover && view.high_consequence !== false);
  // Co-approve only while a co-approval is still missing, or when the console cannot tell (the API then says 0 needed).
  const coApprove = decider && !coApprover && (view.high_consequence === null || view.co_approvals_needed > 0);
  const held = effective === null
    ? (session.capabilities.includes(DENY_CAPABILITY) ? 'allow' : undefined)
    : effective.find(entry => entry.action === DENY_CAPABILITY)?.decision;
  const deny = held === 'allow' ? 'any' : held === 'scoped' ? 'scoped' : 'none';
  let note: string | null = null;
  if (decider && !approve) note = coApprover ? CO_APPROVED_TEXT : NEEDS_CO_APPROVAL_TEXT;
  else if (approve && view.high_consequence === null) note = UNKNOWN_CONSEQUENCE_TEXT;
  return { approve, coApprove, deny, note };
}

const CALLS = { approve: approveApproval, deny: denyApproval, co_approve: coApproveApproval } as const;

/** The body a decision sends: a reason only with Approve or Deny, and only when one was written. */
export function decisionBody(decision: Decision, reason: string | undefined): { reason: string } | undefined {
  return decision !== 'co_approve' && reason ? { reason } : undefined;
}

/** One keyed decision. A retry of the same intended decision sends the same key; the API replays it. */
export async function decide(id: string, decision: Decision, reason: string | undefined, key: string): Promise<DecideResult> {
  const outcome = await mutate(CALLS[decision], { id }, decisionBody(decision, reason), { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'done' };
  // 409 and 412 are one outcome. Only run_ended names a reason; a key is replayed only with its own body.
  if (outcome.kind === 'conflict' && outcome.reason === 'run_ended') return { kind: 'run_ended' };
  if (outcome.kind === 'conflict') return { kind: decision === 'co_approve' ? 'already_co_approved' : 'already_decided' };
  if (outcome.kind === 'forbidden') return { kind: 'refused' };
  return { kind: 'failed', outcome };
}

/** The confirm dialog's target: the capability and agent of the call, with its ID. */
export function decisionTarget(view: Pick<HitlView, 'id' | 'capability' | 'agent_name'>): ConfirmTarget {
  return { label: 'Held call', name: `${view.capability} by ${view.agent_name ?? 'an unknown agent'}`, id: view.id };
}

/** Arguments or a result as two-space JSON text, cut at 65,536 characters. */
export function argumentsText(value: unknown): { text: string; cut: boolean } {
  const full = JSON.stringify(value, null, 2) ?? 'null';
  return full.length > ARGUMENTS_LIMIT ? { text: full.slice(0, ARGUMENTS_LIMIT), cut: true } : { text: full, cut: false };
}

export function withheldText(reason: string | null): string {
  return reason !== null && Object.hasOwn(WITHHELD_TEXT, reason) ? WITHHELD_TEXT[reason] : WITHHELD_FALLBACK;
}

export function parseArguments(body: unknown): ApprovalArgumentsView | null {
  if (!record(body) || !record(body.redaction) || !text(body.args_sha256) || !text(body.redaction.rules_version)
    || !count(body.redaction.redacted_count)) return null;
  if (body.state === 'redacted' && body.arguments !== null && body.arguments !== undefined) return body as ApprovalArgumentsView;
  if (body.state === 'withheld' && (body.withheld_reason === null || typeof body.withheld_reason === 'string')) {
    return { ...body, arguments: null } as ApprovalArgumentsView;
  }
  return null;
}

export function parseResult(body: unknown): ApprovalResultView | null {
  if (!record(body) || !count(body.redactions)) return null;
  if (body.state === 'available' && body.output !== undefined) return body as ApprovalResultView;
  if (body.state === 'withheld' && (body.withheld_reason === null || typeof body.withheld_reason === 'string')) {
    return { ...body, output: null } as ApprovalResultView;
  }
  return null;
}
