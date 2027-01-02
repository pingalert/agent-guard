import type { ConsoleSession } from '../../lib/session/session';

/** Who may file a break-glass request: the platform floor allows operators only, and break-glass has no maker capability. A tenant matrix that narrows it answers conflicting_roles. */
export const MAKER_ROLES = { break_glass: ['operator'] } as const;

const DECIDE = 'change_request.decide';
const BEYOND_CAP = 'break_glass.approve_beyond_cap';
// Not the session module's can(): this module is also in the browser bundle, which must not load the server's session reader.
const holds = (session: ConsoleSession, capability: string): boolean => session.capabilities.includes(capability);

/** Whether the console offers this person a new change request of this kind. Kinds made elsewhere, or not yet in the console, are false. */
export function mayMake(session: ConsoleSession, kind: string): boolean {
  switch (kind) {
    case 'kill_recovery': return holds(session, 'kill.recover.make');
    case 'policy_change': return holds(session, 'policy.propose');
    case 'break_glass': return (MAKER_ROLES.break_glass as readonly string[]).includes(session.role);
    case 'tool_classification':
    case 'tool_attributes': return holds(session, 'tool.classify');
    case 'trusted_issuer': return holds(session, 'entitlement.manage');
    default: return false;
  }
}

/**
 * Whether Approve shows: a pending, unexpired request, not made by this person, to a change_request.decide holder, or to a
 * security lead on break-glass only. A recorded approver waits for another checker while more than one is needed; once
 * the matrix needs one, they may decide alone. The API refuses self-approval and repeats in any case.
 */
export function mayCheck(session: ConsoleSession, view: { kind: string; state: string; expires_at: string; maker_principal_id: string; approver_principal_ids: readonly string[]; approvals_required: number }, now: Date): boolean {
  if (view.state !== 'pending' || !(Date.parse(view.expires_at) > now.getTime())) return false;
  if (view.maker_principal_id === session.principalId) return false;
  if (view.approvals_required > 1 && view.approver_principal_ids.includes(session.principalId)) return false;
  return holds(session, DECIDE) || (view.kind === 'break_glass' && holds(session, BEYOND_CAP));
}
