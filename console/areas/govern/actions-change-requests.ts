'use server';

import { changeRequest } from '../../lib/api/calls';
import { request } from '../../lib/api/request';
import { getSession } from '../../lib/session/session';

/** After an approval refused with no reason: whether the request, read again passively, is pending with this person's approval recorded. */
export async function approvalRecorded(id: string): Promise<boolean> {
  const session = await getSession({ passive: true }).catch(() => null);
  if (!session) return false;
  const outcome = await request(changeRequest, { id }, { passive: true });
  if (outcome.kind !== 'ok' || !outcome.data || outcome.data.state !== 'pending') return false;
  const approvers: unknown = outcome.data.approver_principal_ids;
  return Array.isArray(approvers) && approvers.includes(session.principalId);
}
