import type { Badge } from '../operate/labels';

/** A change request (`state`). */
export const CHANGE_STATE: Readonly<Record<string, Badge>> = {
  pending: { status: 'held', label: 'Waiting' },
  approved: { status: 'allowed', label: 'Approved' },
  rejected: { status: 'denied', label: 'Rejected' },
  expired: { status: 'pending', label: 'Expired' },
};

/** What became of an approved change (`execution_state`); recorded means the approval itself is the authorisation. */
export const EXECUTION_STATE: Readonly<Record<string, Badge>> = {
  waiting: { status: 'pending', label: 'Not applied yet' },
  executed: { status: 'allowed', label: 'Applied' },
  recorded: { status: 'allowed', label: 'Recorded' },
  failed: { status: 'denied', label: 'Not applied' },
};

/** A policy draft (`state`). */
export const DRAFT_STATE: Readonly<Record<string, Badge>> = {
  draft: { status: 'pending', label: 'Draft' },
  proposed: { status: 'held', label: 'Proposed' },
  published: { status: 'allowed', label: 'Published' },
};

/** A published policy version's signature as the control plane read it (`signature_status`). */
export const SIGNATURE_STATUS: Readonly<Record<string, Badge>> = {
  verified: { status: 'allowed', label: 'Signature verified' },
  invalid: { status: 'denied', label: 'Signature does not verify' },
  unknown_key: { status: 'pending', label: 'Signed with an unknown key' },
  not_configured: { status: 'pending', label: 'Signature checking not set up' },
};

/** A risk-context proposal (`state`: pending, approved, rejected, expired) or a policy-advisor proposal (`status`: open, converted, dismissed). */
export const PROPOSAL_STATE: Readonly<Record<string, Badge>> = {
  pending: { status: 'held', label: 'Waiting' },
  open: { status: 'held', label: 'Open' },
  approved: { status: 'allowed', label: 'Approved' },
  converted: { status: 'allowed', label: 'Added to a draft' },
  rejected: { status: 'denied', label: 'Rejected' },
  dismissed: { status: 'denied', label: 'Dismissed' },
  expired: { status: 'pending', label: 'Expired' },
};

/** A delegation: the API sends active or revoked; expired is an active grant whose expires_at has passed, which the screen works out. */
export const DELEGATION_STATE: Readonly<Record<string, Badge>> = {
  active: { status: 'allowed', label: 'Active' },
  revoked: { status: 'denied', label: 'Revoked' },
  expired: { status: 'pending', label: 'Expired' },
};

/** A delegation's sponsor (`sponsor_status`): orphan when the grantee agent is gone or sponsored by someone else. */
export const SPONSOR_STATUS: Readonly<Record<string, Badge>> = {
  ok: { status: 'allowed', label: 'Sponsored' },
  orphan: { status: 'held', label: 'No sponsor' },
};

/** A marketplace listing (`state`). */
export const LISTING_STATE: Readonly<Record<string, Badge>> = {
  pending: { status: 'held', label: 'Waiting for approval' },
  approved: { status: 'allowed', label: 'Approved' },
};
