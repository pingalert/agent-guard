'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, ConfirmDialog, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  APPROVED_TEXT, CHANGED_TEXT, type DecideResult, REJECTED_TEXT, RISK_PATH, RISK_REASON_TEXT, type RiskMode, SCOPED_REFUSED_TEXT, decideRisk,
} from './risk-proposals';

export type RiskDecisionState = { asking: 'approve' | 'reject' | null; busy: boolean; result: DecideResult | null };
export const INITIAL_DECISION: RiskDecisionState = { asking: null, busy: false, result: null };
export type RiskDecisionProps = { id: string; label: string; mode: RiskMode };

/** A decision's answer as fixed copy, never the API's message. A scoped rejecter's plain 403 means the agent is not theirs. */
export function RiskNotice({ result, scoped }: { result: DecideResult; scoped: boolean }) {
  switch (result.kind) {
    case 'approved': return <Toast tone="success" title={APPROVED_TEXT} />;
    case 'rejected': return <Toast tone="success" title={REJECTED_TEXT} />;
    case 'changed': return <Toast tone="error" title={CHANGED_TEXT}><a href={RISK_PATH}>Reload</a></Toast>;
    case 'closed': case 'refused': return <Toast tone="error" title={RISK_REASON_TEXT[result.reason]}><a href={RISK_PATH}>Reload</a></Toast>;
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      if (scoped && result.outcome.kind === 'forbidden' && result.outcome.capability === undefined) return <Toast tone="error" title={SCOPED_REFUSED_TEXT} />;
      return <OutcomeState outcome={result.outcome} capability="riskcontext.approve" retryHref={RISK_PATH} />;
  }
}

export function RiskDecisionView({ id, label, mode, state, onAsk, onConfirm, onCancel }: RiskDecisionProps & {
  state: RiskDecisionState; onAsk: (decision: 'approve' | 'reject') => void; onConfirm: () => Promise<void>; onCancel: () => void;
}) {
  if (!mode.approve && mode.reject === 'none' && state.result === null) return null;
  return <>
    <div className="ag-detail-actions">
      {mode.approve ? <Button variant="primary" disabled={state.busy} onClick={() => onAsk('approve')}>Approve</Button> : null}
      {mode.reject !== 'none' ? <Button variant="danger" disabled={state.busy} onClick={() => onAsk('reject')}>Reject</Button> : null}
    </div>
    {mode.note ? <p className="ag-home-muted">{mode.note}</p> : null}
    {state.result ? <RiskNotice result={state.result} scoped={mode.reject === 'scoped'} /> : null}
    <ConfirmDialog open={state.asking !== null} busy={state.busy} destructive={state.asking === 'reject'}
      title={state.asking === 'reject' ? 'Reject this proposal?' : 'Approve this proposal?'}
      confirmLabel={state.asking === 'reject' ? 'Reject' : 'Approve'} target={{ label: 'Proposal', name: label, id }}
      onConfirm={() => { void onConfirm(); }} onCancel={onCancel} />
  </>;
}

/** Approve and Reject for one proposal. Each holds one key per intended decision; a decision is sent once. */
export function RiskDecision(props: RiskDecisionProps) {
  const { id } = props;
  const router = useRouter();
  const [state, setState] = useState<RiskDecisionState>(INITIAL_DECISION);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  function onAsk(decision: 'approve' | 'reject') {
    if (state.busy) return;
    setState(current => ({ ...current, asking: decision, result: null }));
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: null }));
  }
  async function confirm() {
    const decision = state.asking;
    if (state.busy || decision === null) return;
    setState(current => ({ ...current, busy: true }));
    const result = await decideRisk(id, decision, keys.keep({ id, decision }));
    setState({ asking: null, busy: false, result });
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
    if (result.kind === 'approved' || result.kind === 'rejected') router.refresh();
  }
  return <RiskDecisionView {...props} state={state} onAsk={onAsk} onConfirm={confirm} onCancel={onCancel} />;
}
