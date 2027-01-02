import type { IconName } from './icons';

export const STATUSES = ['allowed', 'denied', 'held', 'killed', 'tainted', 'pending'] as const;
export type Status = (typeof STATUSES)[number];

const META: Record<Status, { label: string; icon: IconName }> = {
  allowed: { label: 'Allowed', icon: 'check' },
  denied: { label: 'Denied', icon: 'block' },
  held: { label: 'Held', icon: 'pause' },
  killed: { label: 'Killed', icon: 'power' },
  tainted: { label: 'Tainted', icon: 'alert' },
  pending: { label: 'Pending', icon: 'clock' },
};

/**
 * Every status has a label and an icon besides its colour, so colour is never the only signal. `token` names the
 * class (and the --<token>-fg / --<token>-bg custom properties) that colour it.
 */
export function statusMeta(s: Status): { label: string; icon: IconName; token: string } {
  return { ...META[s], token: `ag-status-${s}` };
}
