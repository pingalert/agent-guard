'use client';

import { useRouter } from 'next/navigation';
import { type ReactElement, useState } from 'react';
import { Button, ConfirmDialog, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { reasonText } from '../../lib/api/reasons';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  ALREADY_CO_APPROVED_TEXT, ALREADY_DECIDED_TEXT, DECIDE_CAPABILITY, DENY_CAPABILITY, DONE_TEXT, type DecideMode, type DecideResult,
  type Decision, type HitlView, REASON_REFUSED_TEXT, REFUSED_TEXT, SCOPED_DENY_TEXT, approvalHref, decide, decisionTarget,
} from './approvals';

export type Notice = { decision: Decision; result: DecideResult };
export type DecisionState = { asking: Decision | null; busy: boolean; notice: Notice | null };
export const INITIAL_DECISION: DecisionState = { asking: null, busy: false, notice: null };
const TITLE: Readonly<Record<Decision, string>> = {
  approve: 'Approve this held call?', deny: 'Deny this held call?', co_approve: 'Co-approve this held call?',
};
const LABEL: Readonly<Record<Decision, string>> = { approve: 'Approve', deny: 'Deny', co_approve: 'Co-approve' };

/** A decision's answer as fixed copy, never the API's message. */
export function DecisionNotice({ id, notice }: { id: string; notice: Notice }): ReactElement | null {
  const { result } = notice;
  switch (result.kind) {
    case 'done': return <Toast tone="success" title={DONE_TEXT[notice.decision]} />;
    case 'already_decided': return <Toast tone="info" title={ALREADY_DECIDED_TEXT} />;
    case 'already_co_approved': return <Toast tone="info" title={ALREADY_CO_APPROVED_TEXT} />;
    case 'run_ended': return <Toast tone="error" title={reasonText('run_ended') ?? ''} />;
    case 'refused': return <Toast tone="error" title={REFUSED_TEXT[notice.decision]} />;
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      if (result.outcome.kind === 'field') return <Toast tone="error" title={REASON_REFUSED_TEXT} />;
      return <OutcomeState outcome={result.outcome} capability={notice.decision === 'deny' ? DENY_CAPABILITY : DECIDE_CAPABILITY}
        retryHref={approvalHref(id)} />;
  }
}

export function ApprovalDecisionView({ view, mode, state, onAsk, onConfirm, onCancel }: {
  view: Pick<HitlView, 'id' | 'capability' | 'agent_name'>; mode: DecideMode; state: DecisionState;
  onAsk: (decision: Decision) => void; onConfirm: (reason: string | undefined) => void; onCancel: () => void;
}): ReactElement {
  const asking = state.asking;
  return <>
    {mode.coApprove || mode.approve || mode.deny !== 'none' ? <div className="ag-detail-actions">
      {mode.coApprove ? <Button variant="primary" disabled={state.busy} onClick={() => onAsk('co_approve')}>Co-approve</Button> : null}
      {mode.approve ? <Button variant="primary" disabled={state.busy} onClick={() => onAsk('approve')}>Approve</Button> : null}
      {mode.deny !== 'none' ? <Button variant="danger" disabled={state.busy} onClick={() => onAsk('deny')}>Deny</Button> : null}
    </div> : null}
    {mode.note ? <p className="ag-home-muted">{mode.note}</p> : null}
    {mode.deny === 'scoped' ? <p className="ag-home-muted">{SCOPED_DENY_TEXT}</p> : null}
    {state.notice ? <DecisionNotice id={view.id} notice={state.notice} /> : null}
    <ConfirmDialog open={asking !== null} busy={state.busy} destructive={asking === 'deny'} title={asking ? TITLE[asking] : ''}
      confirmLabel={asking ? LABEL[asking] : ''} target={decisionTarget(view)} reason={asking === 'co_approve' ? 'none' : 'optional'}
      onConfirm={onConfirm} onCancel={onCancel} />
  </>;
}

/** Approve, Co-approve and Deny for one held call. One Idempotency-Key per intended decision, replayed until it is answered. */
export function ApprovalDecision({ view, mode }: { view: HitlView; mode: DecideMode }): ReactElement {
  const router = useRouter();
  const [state, setState] = useState<DecisionState>(INITIAL_DECISION);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  function onAsk(decision: Decision) {
    if (state.busy) return;
    setState(current => ({ ...current, asking: decision, notice: null }));
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: null }));
  }
  async function onConfirm(reason: string | undefined) {
    const decision = state.asking;
    if (state.busy || decision === null) return;
    setState(current => ({ ...current, busy: true }));
    const result = await decide(view.id, decision, reason, keys.keep({ id: view.id, decision, reason: reason ?? '' }));
    setState({ asking: null, busy: false, notice: { decision, result } });
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered decision replays its key; any answer starts the next one with a fresh key.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
    if (result.kind !== 'failed') router.refresh();
  }
  return <ApprovalDecisionView view={view} mode={mode} state={state} onAsk={onAsk} onConfirm={reason => void onConfirm(reason)}
    onCancel={onCancel} />;
}
