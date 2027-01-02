'use client';

import { useRouter } from 'next/navigation';
import { type ReactElement, useState } from 'react';
import { Button, ConfirmDialog, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  ALREADY_REVOKED_TEXT, REVOKE_CAPABILITY, REVOKE_TITLE, REVOKED_TEXT, type RevokeMode, type RevokeResult, type RevokeTarget,
  SCOPED_REFUSED_TEXT, SCOPED_REVOKE_TEXT, delegationHref, revokeDelegation, revokeTarget,
} from './delegations';

export type RevokeState = { busy: boolean; confirming: boolean; result: RevokeResult | null };
export type RevokeProps = { target: RevokeTarget; mode: Exclude<RevokeMode, 'none'> };

/** A revoke's answer as fixed copy; a scoped revoker's 403 says the agent is not theirs. */
export function RevokeNotice({ id, mode, result }: { id: string; mode: RevokeProps['mode']; result: RevokeResult }): ReactElement {
  if (result.kind === 'failed' && result.outcome.kind === 'forbidden' && mode === 'scoped') return <Toast tone="error" title={SCOPED_REFUSED_TEXT} />;
  if (result.kind === 'failed') return <OutcomeState outcome={result.outcome} capability={REVOKE_CAPABILITY} retryHref={delegationHref(id)} />;
  return <Toast tone="success" title={result.kind === 'revoked' ? REVOKED_TEXT : ALREADY_REVOKED_TEXT} />;
}

export function RevokeDelegationView({ target, mode, state, onAsk, onConfirm, onCancel }: RevokeProps & {
  state: RevokeState; onAsk: () => void; onConfirm: () => void; onCancel: () => void;
}): ReactElement {
  return <>
    <Button variant="danger" disabled={state.busy} onClick={onAsk}>Revoke</Button>
    {mode === 'scoped' ? <p className="ag-home-muted">{SCOPED_REVOKE_TEXT}</p> : null}
    {state.result ? <RevokeNotice id={target.id} mode={mode} result={state.result} /> : null}
    <ConfirmDialog open={state.confirming} busy={state.busy} destructive title={REVOKE_TITLE} confirmLabel="Revoke"
      target={revokeTarget(target)} onConfirm={onConfirm} onCancel={onCancel} />
  </>;
}

/** Revoke keeps one key per delegation, so a retry or a second click lands on the same revoke. */
export function RevokeDelegation({ target, mode }: RevokeProps): ReactElement {
  const router = useRouter();
  const [keeper] = useState({ keep: keyKeeper() });
  const [state, setState] = useState<RevokeState>({ busy: false, confirming: false, result: null });

  async function revoke() {
    if (state.busy) return;
    setState({ ...state, busy: true });
    const result = await revokeDelegation(target.id, keeper.keep({ id: target.id }));
    setState({ busy: false, confirming: false, result });
    if (result.kind !== 'failed') router.refresh();
  }

  return <RevokeDelegationView target={target} mode={mode} state={state}
    onAsk={() => setState({ busy: false, confirming: true, result: null })}
    onConfirm={() => void revoke()}
    onCancel={() => { if (!state.busy) setState({ ...state, confirming: false }); }} />;
}
