import type { PageState } from '../../design';
import { approveChangeRequest, rejectChangeRequest } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { pageQuery } from '../../lib/api/paging';
import { reasonText } from '../../lib/api/reasons';
import type { ConsoleSession } from '../../lib/session/session';
import { textOf } from '../setup/roles';
import { approvalRecorded } from './actions-change-requests';
import { mayCheck } from './makers';

export const CHANGE_REQUEST_KINDS = ['policy_change', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin', 'tool_classification',
  'trusted_issuer', 'tool_attributes', 'sod_matrix', 'role_mapping'] as const;
export const CHANGE_REQUEST_FILTERS = { state: ['pending', 'approved', 'rejected', 'expired'], kind: CHANGE_REQUEST_KINDS } as const;
export const DECIDE_CAPABILITY = 'change_request.decide';
export const CHANGE_REQUESTS_PATH = '/govern/change-requests';
export const CHANGE_REQUEST_HEADING = 'Change request';
export const ALL_CHANGE_REQUESTS_TEXT = 'All change requests';
/** The most requests the API lists, oldest first; it has no next page. */
export const REQUESTS_LISTED = 200;
export const OFF_TITLE = 'Change requests are turned off';
export const OFF_TEXT = 'They need the packs agp.identity and exec.temporal, and at least one of them is off. Ask your administrator to turn them on.';

/** The list's address: the state and kind filters from their allow-lists, and no cursor (the API returns one page). */
export function changeRequestPage(searchParams: URLSearchParams): PageState {
  const page = pageQuery(searchParams, CHANGE_REQUEST_FILTERS);
  return { filters: page.filters, invalid: page.invalid || searchParams.has('cursor') };
}

export const KIND_TEXT: Readonly<Record<string, string>> = {
  role_mapping: 'Role mapping', policy_change: 'Policy change', break_glass: 'Break-glass grant',
  entitlement_prod: 'Production entitlement', kill_recovery: 'Kill recovery', audit_admin: 'Audit administration',
  tool_classification: 'Tool classification', trusted_issuer: 'Trusted issuer', tool_attributes: 'Tool attributes',
  sod_matrix: 'Separation-of-duties matrix',
};
export const STATE_TEXT: Readonly<Record<string, string>> = {
  pending: 'Pending', approved: 'Approved', rejected: 'Rejected', expired: 'Expired',
};

export function kindText(kind: string): string {
  return textOf(KIND_TEXT, kind, kind);
}

export type ChangeRequestRow = { id: string; kind: string; subject: string; state: string; makerPrincipalId: string; createdAt: string; expiresAt: string; approverPrincipalIds: string[]; approvalsRequired: number; payload: unknown };

/**
 * The list's items, read field by field. One item that does not read makes the whole list null, never a shorter list.
 */
export function changeRequestRows(items: unknown): ChangeRequestRow[] | null {
  if (!Array.isArray(items)) return null;
  const rows: ChangeRequestRow[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') return null;
    const { id, kind, subject, state, maker_principal_id: maker, created_at: createdAt, expires_at: expiresAt,
      approver_principal_ids: approvers, approvals_required: required, payload } = item as Record<string, unknown>;
    if (typeof id !== 'string' || id === '' || typeof kind !== 'string' || typeof subject !== 'string' || typeof state !== 'string'
      || typeof maker !== 'string' || typeof createdAt !== 'string' || typeof expiresAt !== 'string') return null;
    if (!Array.isArray(approvers) || !approvers.every(approver => typeof approver === 'string')) return null;
    if (typeof required !== 'number' || !Number.isInteger(required) || required < 1) return null;
    rows.push({ id, kind, subject, state, makerPrincipalId: maker, createdAt, expiresAt, approverPrincipalIds: approvers, approvalsRequired: required, payload });
  }
  return rows;
}

export function changeRequestHref(id: string): string {
  return `/govern/change-requests/${encodeURIComponent(id)}`;
}

/** A pending request's approvals: those recorded so far against those its kind needs now, as "1 of 2 approvals". */
export function approvalsText(recorded: number, required: number): string {
  return `${recorded} of ${required} ${required === 1 ? 'approval' : 'approvals'}`;
}

export type Decision = 'approve' | 'reject';
type CheckView = Parameters<typeof mayCheck>[1];

/**
 * The decisions offered on a request whose payload the console can show: Approve as mayCheck allows, and Reject to the
 * same people with a recorded approver included, since the API lets them reject. Nothing on a payload that does not read,
 * and Reject alone when what a tool or issuer change replaces (`reviewed`) could not be shown.
 */
export function decisionsFor(session: ConsoleSession, view: CheckView, now: Date, readable: boolean, reviewed: boolean): Decision[] {
  if (!readable) return [];
  const decisions: Decision[] = [];
  if (reviewed && mayCheck(session, view, now)) decisions.push('approve');
  if (mayCheck(session, { ...view, approver_principal_ids: [] }, now)) decisions.push('reject');
  return decisions;
}

/** Whether this person has approved a pending request that still needs another checker. */
export function waitsForAnother(session: ConsoleSession, view: CheckView): boolean {
  return view.state === 'pending' && view.approvals_required > 1 && view.approver_principal_ids.includes(session.principalId);
}

export type DecisionResult =
  | { kind: 'approved' } | { kind: 'not_applied' } | { kind: 'more_needed'; recorded: number; required: number } | { kind: 'rejected' }
  | { kind: 'outdated' } | { kind: 'already_approved' } | { kind: 'needs_security_lead' }
  | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };

/**
 * One intended decision, sent once with the caller's key: a second click after no answer sends the same key, which the API
 * replays instead of recording a second decision. Never retried here.
 */
export async function decideChangeRequest(id: string, decision: Decision, key: string): Promise<DecisionResult> {
  const outcome = await mutate(decision === 'approve' ? approveChangeRequest : rejectChangeRequest, { id }, undefined, { retry: false, idempotencyKey: key });
  if (outcome.kind === 'ok') {
    const state = outcome.data?.state;
    if (decision === 'reject' && state === 'rejected') return { kind: 'rejected' };
    if (decision === 'approve' && state === 'pending') {
      const approvers = outcome.data.approver_principal_ids;
      const required = outcome.data.approvals_required;
      if (!Array.isArray(approvers) || typeof required !== 'number' || !Number.isInteger(required) || required < 1) return { kind: 'failed', outcome: { kind: 'retry' } };
      return { kind: 'more_needed', recorded: approvers.length, required };
    }
    if (decision === 'approve' && state === 'approved') {
      return outcome.data.execution_state === 'failed' ? { kind: 'not_applied' } : { kind: 'approved' };
    }
    return { kind: 'failed', outcome: { kind: 'retry' } };
  }
  const reason = 'reason' in outcome ? outcome.reason : undefined;
  // The change was based on a mapping that has since changed: no checker can apply it, whatever they reload.
  if (outcome.kind === 'conflict' && reason === 'role_mapping_not_applicable') return { kind: 'outdated' };
  if (outcome.kind === 'conflict' && reason === 'break_glass_renewal_cap') return { kind: 'needs_security_lead' };
  // The console reads 409 and 412 alike, so a conflict with no reason is a repeated approval only when the request, read again, lists this person.
  if (outcome.kind === 'conflict' && reason === undefined && decision === 'approve' && await approvalRecorded(id)) return { kind: 'already_approved' };
  if (reason !== undefined && reasonText(reason) !== null) return { kind: 'refused', reason };
  return { kind: 'failed', outcome };
}

export function decisionText(result: DecisionResult): string | null {
  switch (result.kind) {
    case 'approved': return APPROVED_TEXT;
    case 'not_applied': return NOT_APPLIED_TEXT;
    case 'more_needed': return `Your approval is recorded: ${approvalsText(result.recorded, result.required)}. Another approver must approve it before the change takes effect.`;
    case 'rejected': return REJECTED_TEXT;
    case 'outdated': return OUTDATED_TEXT;
    case 'already_approved': return ALREADY_APPROVED_TEXT;
    case 'needs_security_lead': return reasonText('break_glass_renewal_cap');
    case 'refused': return reasonText(result.reason);
    case 'failed': return null;
  }
}

export const APPROVED_TEXT = 'Approved. The details show whether the change has been applied.';
export const NOT_APPLIED_TEXT = 'Approved, but the change could not be applied, so nothing changed. It can be proposed again.';
export const REJECTED_TEXT = 'Rejected. Nothing changes.';
export const ALREADY_APPROVED_TEXT = 'You have already approved this. Another approver must approve it before the change takes effect.';
export const LEAD_NOTE = 'As a security lead you approve break-glass grants only beyond the renewal cap.';
export const OUTDATED_TEXT = 'This change was based on an older role mapping and can no longer be applied. Reject it; the requester can propose it again.';
export const SUMMARY_ONLY_TEXT = 'The details of this change cannot be shown, so only its summary is here and it cannot be decided in the console.';
export const OWN_REQUEST_TEXT = 'You requested this change. Someone else must approve it.';
export const BASE_GONE_TEXT = 'The mapping this change replaces cannot be shown: it is the first mapping, or that revision is no longer stored.';
