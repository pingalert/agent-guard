'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, ConfirmDialog, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  ACKNOWLEDGED_TEXT, CHANGED_TEXT, EXPIRED_TEXT, KILL_CAPABILITY, type KillView, REENABLE_HELP, REENABLED_TEXT,
  type RecoveryAction, type RecoveryResult, acknowledgeKill, killHref, reenableKill,
} from './kills';

export type RecoveryNotice = { action: RecoveryAction; result: RecoveryResult };
export type RecoveryState = { asking: RecoveryAction | null; busy: boolean; notice: RecoveryNotice | null };
export const INITIAL_RECOVERY: RecoveryState = { asking: null, busy: false, notice: null };
export type KillRecoveryProps = { view: Pick<KillView, 'id' | 'scope' | 'scope_id'>; actions: readonly RecoveryAction[]; target: string };

/** A recovery write's answer as fixed copy, never the API's message. */
export function RecoveryNoticeView({ id, notice }: { id: string; notice: RecoveryNotice }) {
  const { result } = notice;
  switch (result.kind) {
    case 'ok': return <Toast tone="success" title={notice.action === 'reenable' ? REENABLED_TEXT : ACKNOWLEDGED_TEXT} />;
    case 'expired': return <Toast tone="info" title={EXPIRED_TEXT} />;
    case 'changed': return <Toast tone="error" title={CHANGED_TEXT}><a href={killHref(id)}>Reload</a></Toast>;
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      return <OutcomeState outcome={result.outcome} capability={KILL_CAPABILITY} retryHref={killHref(id)} />;
  }
}

export function KillRecoveryView({ view, actions, target, state, onAsk, onConfirm, onCancel }: KillRecoveryProps & {
  state: RecoveryState; onAsk: (action: RecoveryAction) => void; onConfirm: (evidence: string | undefined) => Promise<void>; onCancel: () => void;
}) {
  const asking = state.asking;
  return <>
    {actions.length > 0 ? <div className="ag-detail-actions">
      {actions.includes('acknowledge') ? <Button variant="primary" disabled={state.busy} onClick={() => onAsk('acknowledge')}>Acknowledge</Button> : null}
      {actions.includes('reenable') ? <Button variant="danger" disabled={state.busy} onClick={() => onAsk('reenable')}>Re-enable</Button> : null}
    </div> : null}
    {actions.includes('reenable') ? <p className="ag-home-muted">{REENABLE_HELP}</p> : null}
    {state.notice ? <RecoveryNoticeView id={view.id} notice={state.notice} /> : null}
    <ConfirmDialog open={asking !== null} busy={state.busy} destructive={asking === 'reenable'}
      title={asking === 'reenable' ? 'Re-enable this kill?' : 'Acknowledge this kill?'}
      confirmLabel={asking === 'reenable' ? 'Re-enable' : 'Acknowledge'} reason={asking === 'reenable' ? 'optional' : 'none'}
      target={{ label: 'Kill on', name: target, id: view.id }} onConfirm={evidence => { void onConfirm(evidence); }} onCancel={onCancel} />
  </>;
}

/** Acknowledge and Re-enable for one kill. Each holds one Idempotency-Key per intended write, replayed until it is answered. */
export function KillRecovery(props: KillRecoveryProps) {
  const { view } = props;
  const router = useRouter();
  const [state, setState] = useState<RecoveryState>(INITIAL_RECOVERY);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  function onAsk(action: RecoveryAction) {
    if (state.busy) return;
    setState(current => ({ ...current, asking: action, notice: null }));
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: null }));
  }
  async function confirm(evidence: string | undefined) {
    const action = state.asking;
    if (state.busy || action === null) return;
    setState(current => ({ ...current, busy: true }));
    const result = action === 'acknowledge'
      ? await acknowledgeKill(view.id, keys.keep({ id: view.id, action }))
      : await reenableKill(view, evidence, keys.keep({ id: view.id, action, evidence: evidence ?? '' }));
    setState({ asking: null, busy: false, notice: { action, result } });
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered write replays its key; any answer starts the next write with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
    if (result.kind !== 'failed') router.refresh();
  }
  return <KillRecoveryView {...props} state={state} onAsk={onAsk} onConfirm={confirm} onCancel={onCancel} />;
}
