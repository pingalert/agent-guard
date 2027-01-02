'use client';

import { useRouter } from 'next/navigation';
import { type ReactElement, useState } from 'react';
import { Button } from '../../design/components/Button';
import { ConfirmDialog } from '../../design/components/ConfirmDialog';
import { Toast } from '../../design/components/Toast';
import { usePoll } from '../../lib/session/poll';
import { goToSignIn } from '../../lib/session/return-path';
import {
  type Counts, type FinishResult, type Step, countLabel, finishMessage, finishSetup, markStep, stepMessage,
} from './checklist';
import { scimCounts } from './checklist-actions';

// The checklist's interactive parts. The page renders everything else on the server.

export const SCIM_POLL_MS = 10_000;
export const FINISH_TITLE = 'Finish setup? Every later role change will need two people: one to propose it and one to approve it.';

export function ScimCountsView({ counts }: { counts: Counts | null }): ReactElement {
  return <dl className="ag-detail-fields" aria-live="polite">
    <div className="ag-detail-field"><dt>Users arrived</dt><dd>{counts ? countLabel(counts.users, counts.usersMore) : 'Not known yet'}</dd></div>
    <div className="ag-detail-field"><dt>Groups arrived</dt><dd>{counts ? countLabel(counts.groups, counts.groupsMore) : 'Not known yet'}</dd></div>
  </dl>;
}

/**
 * Live counts while the SCIM step is pending. The page mounts it only then, so the poll ends when the step is done
 * or skipped; usePoll pauses while the page is hidden. A failed read keeps the counts already shown.
 */
export function ScimCounts({ initial }: { initial: Counts | null }): ReactElement {
  const [counts, setCounts] = useState(initial);
  async function refresh(): Promise<boolean> {
    const next = await scimCounts().catch(() => null);
    if (next === null) return false;
    setCounts(next);
    return true;
  }
  usePoll(refresh, { intervalMs: SCIM_POLL_MS });
  return <ScimCountsView counts={counts} />;
}

export type StepAction = { status: 'done' | 'skipped'; label: string };
export type StepActionState = { busy: boolean; message: string | null };

export function StepActionsView({ actions, state, onMark }: {
  actions: readonly StepAction[]; state: StepActionState; onMark: (status: StepAction['status']) => void;
}): ReactElement {
  return <>
    {state.message ? <Toast tone="error" title={state.message} /> : null}
    <div className="ag-form-actions">
      {actions.map(action => <Button key={action.status} variant={action.status === 'done' ? 'primary' : 'default'}
        disabled={state.busy} onClick={() => onMark(action.status)}>{action.label}</Button>)}
    </div>
  </>;
}

export function StepActions({ step, actions }: { step: Step; actions: readonly StepAction[] }): ReactElement {
  const router = useRouter();
  const [state, setState] = useState<StepActionState>({ busy: false, message: null });
  async function mark(status: StepAction['status']) {
    if (state.busy) return;
    setState({ busy: true, message: null });
    const result = await markStep(step, status);
    setState({ busy: false, message: stepMessage(step, result) });
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    if (result.kind === 'ok' || (result.kind === 'refused' && result.reason === 'setup_finished')) router.refresh();
  }
  return <StepActionsView actions={actions} state={state} onMark={status => void mark(status)} />;
}

export type Organisation = { id: string; name?: string };
export type FinishState = { busy: boolean; confirming: boolean; result: FinishResult | null };
export const INITIAL_FINISH: FinishState = { busy: false, confirming: false, result: null };

export function FinishSetupView({ organisation, state, onAsk, onConfirm, onCancel }: {
  organisation: Organisation; state: FinishState; onAsk: () => void; onConfirm: () => void; onCancel: () => void;
}): ReactElement {
  const closed = state.result?.kind === 'finished' || state.result?.kind === 'already_finished';
  const message = state.result ? finishMessage(state.result) : null;
  return <>
    {message ? <Toast tone={closed ? 'success' : 'error'} title={message} /> : null}
    {closed ? null : <div className="ag-form-actions">
      <Button variant="primary" disabled={state.busy} onClick={onAsk}>Finish setup</Button>
    </div>}
    <ConfirmDialog open={state.confirming && !closed} busy={state.busy} destructive title={FINISH_TITLE} confirmLabel="Finish setup"
      target={organisation.name ? { label: 'Organisation', name: organisation.name, id: organisation.id } : { label: 'Organisation', name: organisation.id }}
      onConfirm={onConfirm} onCancel={onCancel} />
  </>;
}

export function shownFinish(state: FinishState, answeredFor: string | null, stamp: string): FinishState {
  return answeredFor === stamp ? state : { ...state, result: null };
}

export function FinishSetup({ organisation, stamp }: { organisation: Organisation; stamp: string }): ReactElement {
  const router = useRouter();
  const [state, setState] = useState<FinishState>(INITIAL_FINISH);
  const [answered, setAnswered] = useState<string | null>(null);
  async function finish() {
    if (state.busy) return;
    setState(current => ({ ...current, busy: true }));
    const result = await finishSetup();
    setState({ busy: false, confirming: false, result });
    setAnswered(stamp);
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    router.refresh();
  }
  return <FinishSetupView organisation={organisation} state={shownFinish(state, answered, stamp)}
    onAsk={() => { if (!state.busy) setState(current => ({ ...current, confirming: true, result: null })); }}
    onConfirm={() => void finish()} onCancel={() => setState(current => (current.busy ? current : { ...current, confirming: false }))} />;
}
