import { type SetupStepView, type SetupView, setupFinish, setupStep } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { reasonText } from '../../lib/api/reasons';
import type { ConsoleSession } from '../../lib/session/session';

// The setup checklist's rules and writes. Client safe: it reaches no server-only module.

export type { SetupView } from '../../lib/api/calls';

export const STEP_ORDER = ['identity', 'scim', 'role_mapping', 'licence', 'optional'] as const;
export type Step = typeof STEP_ORDER[number];
export type StepStatus = SetupStepView['status'];

export const STEP_TITLES: Readonly<Record<Step, string>> = {
  identity: 'Confirm identity', scim: 'Connect SCIM', role_mapping: 'Map groups to roles', licence: 'Licence',
  optional: 'Optional connections',
};

const STATUSES: readonly StepStatus[] = ['pending', 'done', 'skipped'];

function time(value: unknown): string | null | undefined {
  if (value === null || value === undefined) return null;
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : undefined;
}

function text(value: unknown): string | null | undefined {
  if (value === null || value === undefined) return null;
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function stepOf(steps: Record<string, unknown>, step: Step): SetupStepView | null {
  const value = Object.hasOwn(steps, step) ? steps[step] : undefined;
  if (!value || typeof value !== 'object') return null;
  const { status, at, by } = value as Record<string, unknown>;
  const when = time(at);
  const who = text(by);
  const known = STATUSES.find(name => name === status);
  if (known === undefined || when === undefined || who === undefined) return null;
  return { status: known, at: when, by: who };
}

/** The setup state as the API sends it, or null when the body does not read as one (never a partial state). */
export function parseSetup(body: unknown): SetupView | null {
  if (!body || typeof body !== 'object') return null;
  const value = body as Record<string, unknown>;
  if (typeof value.open !== 'boolean' || typeof value.bootstrap_group_configured !== 'boolean' ||
      typeof value.scim_enabled !== 'boolean') return null;
  if (!value.steps || typeof value.steps !== 'object' || Array.isArray(value.steps)) return null;
  const steps = {} as SetupView['steps'];
  for (const step of STEP_ORDER) {
    const parsed = stepOf(value.steps as Record<string, unknown>, step);
    if (parsed === null) return null;
    steps[step] = parsed;
  }
  const finishedAt = time(value.finished_at);
  const finishedBy = text(value.finished_by);
  if (finishedAt === undefined || finishedBy === undefined) return null;
  return {
    open: value.open, bootstrap_group_configured: value.bootstrap_group_configured, scim_enabled: value.scim_enabled,
    steps, finished_at: finishedAt, finished_by: finishedBy,
  };
}

export function checklistStamp(setup: SetupView): string {
  return STEP_ORDER.map(step => `${step}:${setup.steps[step].status}:${setup.steps[step].at ?? ''}`).join(',');
}

/** The first pending step in checklist order, 'finish' when none is pending, or null once setup is finished. */
export function nextStep(setup: SetupView): Step | 'finish' | null {
  if (!setup.open) return null;
  return STEP_ORDER.find(step => setup.steps[step].status === 'pending') ?? 'finish';
}

/** Only a bootstrap admin writes setup, only while it is open, and nobody when the install names no bootstrap group. */
export function canWrite(session: ConsoleSession, setup: SetupView): boolean {
  return session.bootstrapAdmin === true && setup.open === true && setup.bootstrap_group_configured === true;
}

export type MarkResult =
  | { kind: 'ok' }
  | { kind: 'refused'; reason: string }
  | { kind: 'failed'; outcome: ApiOutcome<never> };

export async function markStep(step: Step, status: 'done' | 'skipped'): Promise<MarkResult> {
  const outcome = await mutate(setupStep, { step }, { status });
  if (outcome.kind === 'ok') return { kind: 'ok' };
  const reason = 'reason' in outcome ? outcome.reason : undefined;
  if (reason !== undefined && reasonText(reason) !== null) return { kind: 'refused', reason };
  return { kind: 'failed', outcome };
}

export type FinishResult =
  | { kind: 'finished' }
  | { kind: 'missing'; steps: Step[] }
  | { kind: 'already_finished' }
  | { kind: 'failed'; outcome: ApiOutcome<never> };

export async function finishSetup(): Promise<FinishResult> {
  const outcome = await mutate(setupFinish, {}, undefined);
  if (outcome.kind === 'ok') return { kind: 'finished' };
  if (outcome.kind === 'conflict' && outcome.reason === 'setup_finished') return { kind: 'already_finished' };
  if (outcome.kind === 'conflict' && outcome.reason === 'setup_incomplete') {
    const named = outcome.steps ?? [];
    return { kind: 'missing', steps: STEP_ORDER.filter(step => named.includes(step)) };
  }
  return { kind: 'failed', outcome };
}

export const STEP_NOT_READY: Readonly<Partial<Record<Step, string>>> = {
  scim: 'No user has arrived by SCIM yet. Give your identity provider the token, send at least one user, then mark this step done.',
  licence: 'There is no valid licence, so this step cannot be marked done. Continue with the open-source edition instead.',
};
export const NO_GROUPS = 'No groups arrived with your sign-in. Roles come from the groups claim, so check that your identity provider sends it, then sign in again.';
export const NOBODY_WRITES = 'No bootstrap admin group is set for this install, so nobody can change setup. Set idp.bootstrapAdminGroup in the install values, then sign in again as a member of that group.';
export const BOOTSTRAP_WRITES = 'Only members of the bootstrap admin group can change setup. You can follow its progress here.';
export const NO_SETUP_PERMISSION = 'Only members of the bootstrap admin group can change setup.';
export const STEP_FAILED = 'The step could not be saved. Try again in a moment.';
export const FINISHED = 'Setup is finished. From now on every role change needs two people.';
export const ALREADY_FINISHED = 'Setup was already finished. From now on every role change needs two people.';
export const FINISH_FAILED = 'Setup could not be finished. Reload to see whether it finished, then try again if it did not.';

/** The copy for a step write that did not succeed; null when there is nothing to say (success, or sign-in). */
export function stepMessage(step: Step, result: MarkResult): string | null {
  if (result.kind === 'ok') return null;
  if (result.kind === 'refused') {
    if (result.reason === 'setup_step_not_ready') return STEP_NOT_READY[step] ?? reasonText(result.reason);
    return reasonText(result.reason);
  }
  if (result.outcome.kind === 'unauthenticated') return null;
  if (result.outcome.kind === 'forbidden') return NO_SETUP_PERMISSION;
  return STEP_FAILED;
}

/** The copy for a finish answer; never the API's own text. */
export function finishMessage(result: FinishResult): string | null {
  switch (result.kind) {
    case 'finished': return FINISHED;
    case 'already_finished': return ALREADY_FINISHED;
    case 'missing': return result.steps.length > 0
      ? `Setup cannot be finished yet. Not done: ${result.steps.map(step => STEP_TITLES[step]).join(', ')}.`
      : 'Setup cannot be finished yet. Some steps are not done.';
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      if (result.outcome.kind === 'forbidden') return NO_SETUP_PERMISSION;
      return FINISH_FAILED;
  }
}

export type Counts = { users: number; usersMore: boolean; groups: number; groupsMore: boolean };

/** A count read from one page of at most 200: "200+" when the API has another page. */
export function countLabel(count: number, more: boolean): string {
  return more ? `${count}+` : String(count);
}

// The optional step's links. Each shows only when its pack is on and this person may open it.
export const OPTIONAL_TEXT = 'No connection is needed to finish setup: mark this step done or skip it. You can add one at any time under Set up.';
export const NO_OPTIONAL_TEXT = 'No optional connection is available to you now. If your operator turns one on, you can add it at any time under Set up.';
export const NO_COUNT_TEXT = 'the number could not be read';

export function setUpText(count: number, more: boolean): string {
  return count === 0 ? 'none set up yet' : `${countLabel(count, more)} set up`;
}
