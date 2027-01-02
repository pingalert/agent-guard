'use server';

import { approval, approvals } from '../../lib/api/calls';
import { request } from '../../lib/api/request';
import { type HitlView, APPROVAL_FILTERS, inboxRows, isApprovalId, parseApproval, parseApprovals } from './approvals';

export type LiveRead<T> = { kind: 'ok'; data: T } | { kind: 'signed_out' } | { kind: 'failed' };

/** The inbox poll: one passive list read, so it neither slides the idle timer nor marks the session seen. */
export async function refreshInbox(state: string): Promise<LiveRead<{ rows: HitlView[]; more: boolean }>> {
  if (!(APPROVAL_FILTERS.state as readonly string[]).includes(state)) return { kind: 'failed' };
  const outcome = await request(approvals, {}, { passive: true, query: { state } });
  if (outcome.kind === 'unauthenticated') return { kind: 'signed_out' };
  const items = outcome.kind === 'ok' ? parseApprovals(outcome.data?.items) : null;
  return items === null ? { kind: 'failed' } : { kind: 'ok', data: inboxRows(items, state) };
}

/** The held-call detail's poll: one passive read of the view. */
export async function refreshApproval(id: string): Promise<LiveRead<HitlView>> {
  if (!isApprovalId(id)) return { kind: 'failed' };
  const outcome = await request(approval, { id }, { passive: true });
  if (outcome.kind === 'unauthenticated') return { kind: 'signed_out' };
  const view = outcome.kind === 'ok' ? parseApproval(outcome.data) : null;
  return view === null ? { kind: 'failed' } : { kind: 'ok', data: view };
}
