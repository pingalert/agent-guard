'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, ConfirmDialog, Toast, type ToastTone } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { type Decision, type DecisionResult, changeRequestHref, decideChangeRequest, decisionText, kindText } from './change-requests';

const TONE: Readonly<Record<Exclude<DecisionResult['kind'], 'failed'>, ToastTone>> = {
  approved: 'success', more_needed: 'success', rejected: 'success', already_approved: 'info',
  not_applied: 'error', outdated: 'error', needs_security_lead: 'error', refused: 'error',
};

/** A decision's answer as a notice: fixed copy only, never the API's message. */
export function DecisionNotice({ id, result }: { id: string; result: DecisionResult }) {
  if (result.kind === 'failed') return <OutcomeState outcome={result.outcome} capability="change_request.decide" retryHref={changeRequestHref(id)} />;
  return <Toast tone={TONE[result.kind]} title={decisionText(result) ?? 'This decision was refused.'} />;
}

export type DecisionState = { asking: Decision | null; busy: boolean; result: DecisionResult | null };
export const INITIAL_DECISION: DecisionState = { asking: null, busy: false, result: null };
export type ChangeRequestDecisionProps = { id: string; kind: string; decisions: readonly Decision[] };

export function ChangeRequestDecisionView({ id, kind, decisions, state, onAsk, onConfirm, onCancel }: ChangeRequestDecisionProps & {
  state: DecisionState; onAsk: (decision: Decision) => void; onConfirm: () => Promise<void>; onCancel: () => void;
}) {
  // A decision the refreshed page no longer offers closes its dialog.
  const asking = state.asking !== null && decisions.includes(state.asking) ? state.asking : null;
  return <>
    {decisions.length > 0 ? <div className="ag-detail-actions">
      {decisions.includes('approve') ? <Button variant="primary" disabled={state.busy} onClick={() => onAsk('approve')}>Approve</Button> : null}
      {decisions.includes('reject') ? <Button variant="danger" disabled={state.busy} onClick={() => onAsk('reject')}>Reject</Button> : null}
    </div> : null}
    {state.result ? <DecisionNotice id={id} result={state.result} /> : null}
    <ConfirmDialog open={asking !== null} busy={state.busy} destructive={asking === 'reject'}
      title={asking === 'reject' ? 'Reject this change request?' : 'Approve this change request?'}
      confirmLabel={asking === 'reject' ? 'Reject' : 'Approve'} target={{ label: 'Change request', name: kindText(kind), id }}
      onConfirm={() => { void onConfirm(); }} onCancel={onCancel} />
  </>;
}

/**
 * Approve and Reject for one change request, mounted whatever its state so a decision's notice outlives the refresh that
 * ends its buttons. Each intended decision holds one Idempotency-Key until it is answered.
 */
export function ChangeRequestDecision(props: ChangeRequestDecisionProps) {
  const { id } = props;
  const router = useRouter();
  const [state, setState] = useState<DecisionState>(INITIAL_DECISION);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  function onAsk(decision: Decision) {
    if (state.busy) return;
    setState(current => ({ ...current, asking: decision, result: null }));
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: null }));
  }
  async function confirm() {
    const decision = state.asking;
    if (state.busy || decision === null || !props.decisions.includes(decision)) return;
    setState(current => ({ ...current, busy: true }));
    const result = await decideChangeRequest(id, decision, keys.keep({ id, decision }));
    setState({ asking: null, busy: false, result });
    // Only an unanswered decision keeps its key, so deciding again replays it; any answer starts the next with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
    if (result.kind !== 'failed' && result.kind !== 'refused' && result.kind !== 'outdated' && result.kind !== 'needs_security_lead') router.refresh();
  }
  return <ChangeRequestDecisionView {...props} state={state} onAsk={onAsk} onConfirm={confirm} onCancel={onCancel} />;
}
