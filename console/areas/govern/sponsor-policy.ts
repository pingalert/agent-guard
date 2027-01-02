import { type SponsorPolicyView, sponsorPolicyPut } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';

export const SPONSOR_POLICY_PATH = '/govern/sponsor-policy';
export const SPONSOR_CAPABILITY = 'agent.sponsor';
export const MAX_GRACE_HOURS = 720;
export const SOURCE_TEXT: Readonly<Record<string, string>> = { default: 'Platform default', tenant: 'Set by your organisation' };
export const GRACE_TEXT = 'When a sponsor leaves your organisation, the agents they sponsor are suspended. An admin can give each a new sponsor during the grace period; when it ends, the agent is stopped with a kill. A change applies to agents suspended after it.';
export const READ_ONLY_TEXT = 'Only an admin can change the grace period. This needs agent.sponsor.';
export const GRACE_HINT = 'Whole hours, from 1 to 720 (30 days).';
export const SAVED_TEXT = 'Saved. Agents suspended from now on get this grace period.';
export const NEVER_CHANGED_TEXT = 'Never changed';

export type SponsorResult = { kind: 'saved'; policy: SponsorPolicyView } | { kind: 'invalid' } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };

export function hoursText(hours: number): string {
  return hours === 1 ? '1 hour' : `${hours} hours`;
}

/** The grace period typed into the form: whole hours from 1 to 720, else null. */
export function graceHours(text: string): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]{1,3}$/.test(trimmed)) return null;
  const hours = Number(trimmed);
  return hours >= 1 && hours <= MAX_GRACE_HOURS ? hours : null;
}

/** Saves the grace period; hours outside 1 to 720 are refused before any request. */
export async function saveSponsorPolicy(hours: number, key: string): Promise<SponsorResult> {
  if (!Number.isInteger(hours) || hours < 1 || hours > MAX_GRACE_HOURS) return { kind: 'invalid' };
  const outcome = await mutate(sponsorPolicyPut, {}, { grace_period_hours: hours }, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'saved', policy: outcome.data };
  return { kind: 'failed', outcome };
}

export function sponsorText(result: SponsorResult): string {
  if (result.kind === 'saved') return SAVED_TEXT;
  if (result.kind === 'invalid') return GRACE_HINT;
  switch (result.outcome.kind) {
    case 'forbidden': return READ_ONLY_TEXT;
    case 'unauthenticated': return 'Your session has ended. Sign in again.';
    case 'field': return 'The server did not accept this value. Use whole hours from 1 to 720.';
    default: return 'The grace period may not have been saved. Reload to check before you try again.';
  }
}
