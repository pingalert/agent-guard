'use client';

import { useRouter } from 'next/navigation';
import { type ReactElement, useState } from 'react';
import { Button, ConfirmDialog, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  ALREADY_REVOKED_TEXT, REVOKE_CAPABILITY, REVOKE_TITLE, REVOKED_TEXT, type RevokeResult, type RevokeTarget,
  peerCallHref, revokePeerCall, revokeTarget,
} from './peer-calls';

export type RevokeState = { busy: boolean; confirming: boolean; result: RevokeResult | null };

export function RevokeNotice({ id, result }: { id: string; result: RevokeResult }): ReactElement {
  if (result.kind === 'failed') return <OutcomeState outcome={result.outcome} capability={REVOKE_CAPABILITY} retryHref={peerCallHref(id)} />;
  return <Toast tone="success" title={result.kind === 'revoked' ? REVOKED_TEXT : ALREADY_REVOKED_TEXT} />;
}

export function RevokePeerCallView({ target, offered, state, onAsk, onConfirm, onCancel }: { target: RevokeTarget; offered: boolean; state: RevokeState; onAsk: () => void; onConfirm: () => void; onCancel: () => void }): ReactElement {
  return <>
    {offered ? <Button variant="danger" disabled={state.busy} onClick={onAsk}>Revoke</Button> : null}
    {state.result && (offered || state.result.kind !== 'failed') ? <RevokeNotice id={target.id} result={state.result} /> : null}
    <ConfirmDialog open={offered && state.confirming} busy={state.busy} destructive title={REVOKE_TITLE} confirmLabel="Revoke"
      target={revokeTarget(target)} onConfirm={onConfirm} onCancel={onCancel} />
  </>;
}

/**
 * Revoke for one peer call. It stays mounted once the call is over (`offered` false), so the answer that ended the call
 * stays on screen; a failed answer goes, because the state then says what became of the call.
 */
export function RevokePeerCall({ target, offered }: { target: RevokeTarget; offered: boolean }): ReactElement {
  const router = useRouter();
  const [keeper] = useState({ keep: keyKeeper() });
  const [state, setState] = useState<RevokeState>({ busy: false, confirming: false, result: null });

  async function revoke() {
    if (state.busy) return;
    setState({ ...state, busy: true });
    const result = await revokePeerCall(target.id, keeper.keep({ id: target.id }));
    setState({ busy: false, confirming: false, result });
    if (result.kind !== 'failed') router.refresh();
  }

  return <RevokePeerCallView target={target} offered={offered} state={state}
    onAsk={() => setState({ busy: false, confirming: true, result: null })}
    onConfirm={() => void revoke()}
    onCancel={() => { if (!state.busy) setState({ ...state, confirming: false }); }} />;
}
