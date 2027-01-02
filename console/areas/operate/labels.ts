import type { Status } from '../../design';

export type Badge = { status: Status; label: string };

export function badgeOf(map: Readonly<Record<string, Badge>>, value: string): Badge {
  return Object.hasOwn(map, value) ? map[value] : { status: 'pending', label: value };
}

export const RUN_STATE: Readonly<Record<string, Badge>> = {
  running: { status: 'pending', label: 'Running' },
  succeeded: { status: 'allowed', label: 'Succeeded' },
  failed: { status: 'denied', label: 'Failed' },
  cancelled: { status: 'denied', label: 'Cancelled' },
  taint_lost: { status: 'tainted', label: 'Taint lost' },
};

export const KILL_STATUS: Readonly<Record<string, Badge>> = {
  engaged: { status: 'killed', label: 'Engaged' },
  acknowledged: { status: 'killed', label: 'Acknowledged' },
  reenabled: { status: 'allowed', label: 'Re-enabled' },
  expired: { status: 'pending', label: 'Expired' },
};

export const APPROVAL_STATE: Readonly<Record<string, Badge>> = {
  pending: { status: 'held', label: 'Waiting' },
  approved: { status: 'allowed', label: 'Approved' },
  denied: { status: 'denied', label: 'Denied' },
  expired: { status: 'pending', label: 'Expired' },
};

export const PEER_CALL_STATE: Readonly<Record<string, Badge>> = {
  active: { status: 'allowed', label: 'Active' },
  suspended: { status: 'killed', label: 'Suspended by a kill' },
  revoked: { status: 'denied', label: 'Revoked' },
  expired: { status: 'pending', label: 'Expired' },
};

export const AGENT_STATE: Readonly<Record<string, Badge>> = {
  active: { status: 'allowed', label: 'Active' },
  suspended_pending_sponsor: { status: 'held', label: 'Needs a sponsor' },
};

export const COVERAGE_STATUS: Readonly<Record<string, Badge>> = {
  current: { status: 'allowed', label: 'Current' },
  stale: { status: 'pending', label: 'Stale' },
  never_reported: { status: 'pending', label: 'Never reported' },
  unknown: { status: 'pending', label: 'Unknown' },
};

export const SCOPE_TEXT: Readonly<Record<string, string>> = { agent_version: 'Agent version', agent: 'Agent', tool: 'Tool', purpose: 'Purpose', tenant: 'Whole organisation' };
