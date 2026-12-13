/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// state badges. The label is always text, so the colour is never the only signal.
import type { HTMLAttributes } from 'react';

export type BadgeTone = 'neutral' | 'info' | 'success' | 'warning' | 'danger' | 'accent';

export function Badge({ tone = 'neutral', className, children, ...rest }: HTMLAttributes<HTMLSpanElement> & { tone?: BadgeTone }) {
  return <span className={`badge badge-${tone}${className ? ` ${className}` : ''}`} {...rest}>{children}</span>;
}

const STATE_TONES: Readonly<Record<string, BadgeTone>> = {
  pending: 'warning', approved: 'success', denied: 'danger', running: 'info', succeeded: 'success', failed: 'danger', blocked: 'danger',
  engaged: 'danger', acknowledged: 'warning',
  reenabled: 'success', recovered: 'success', expired: 'neutral', invalid: 'danger', active: 'info', expiring: 'warning', released: 'neutral',
  on_track: 'success', at_risk: 'warning', breached: 'danger', no_sla: 'neutral', pass: 'success', fail: 'danger', verified: 'success',
  unverified: 'danger', ready: 'success', not_ready: 'warning', available: 'success', degraded: 'warning', unknown: 'neutral',
  // governance states (change requests, notifications, HITL tokens and resumes, hybrid runtimes, listings).
  revoked: 'danger', stale: 'warning', rejected: 'danger', executed: 'success', recorded: 'info',
  waiting: 'neutral', retired: 'neutral', issued: 'info', consumed: 'success', resumed: 'success', completed: 'success', none: 'neutral',
  draft: 'neutral', cancelled: 'neutral', submitted: 'success', validated: 'success',
};

/** "not_ready" becomes "Not ready". */
export function stateLabel(state: string): string {
  const words = state.replace(/[_-]+/g, ' ').trim().toLowerCase();
  return words ? words[0].toUpperCase() + words.slice(1) : state;
}

/** A badge for a workflow state (pending, approved, denied, running, succeeded, failed, blocked, ...). */
export function StateBadge({ state, label, ...rest }: HTMLAttributes<HTMLSpanElement> & { state: string; label?: string }) {
  const key = state.toLowerCase();
  return <Badge tone={STATE_TONES[key] ?? 'neutral'} data-state={key} {...rest}>{label ?? stateLabel(state)}</Badge>;
}
