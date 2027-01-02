'use client';

import { useState } from 'react';
import { Button, ConfirmDialog, FIELD_MESSAGE, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { changeRequestHref } from './change-requests';
import { FailureNotice } from './DraftActions';
import { type FileResult, PROPOSE_CAPABILITY, ROLLBACK_TEXT, rollbackTo, studioText, versionHref, versionText } from './policies';

export type RollbackState = { asking: boolean; busy: boolean; result: FileResult | null };
export const INITIAL_ROLLBACK: RollbackState = { asking: false, busy: false, result: null };

export function RollbackView({ version, state, onAsk, onConfirm, onCancel }: {
  version: number; state: RollbackState; onAsk: () => void; onConfirm: () => Promise<void>; onCancel: () => void;
}) {
  const { result } = state;
  return <>
    <Button disabled={state.busy} onClick={onAsk}>Roll back to this version</Button>
    {result?.kind === 'proposed' ? <Toast tone="success" title={ROLLBACK_TEXT}><a href={changeRequestHref(result.changeId)}>Open the change request</a></Toast> : null}
    {result?.kind === 'refused' ? <Toast tone="error" title={studioText(result.reason) ?? FIELD_MESSAGE} /> : null}
    {result?.kind === 'failed' ? <FailureNotice outcome={result.outcome} capability={PROPOSE_CAPABILITY} retryHref={versionHref(version)} /> : null}
    <ConfirmDialog open={state.asking} busy={state.busy} title={`Roll back to ${versionText(version)}?`} confirmLabel="Propose rollback"
      target={{ label: 'Publish again', name: versionText(version) }} onConfirm={() => { void onConfirm(); }} onCancel={onCancel} />
  </>;
}

/** Rollback files a change request to publish this version again. One key per intended rollback, sent once per click. */
export function Rollback({ version }: { version: number }) {
  const [state, setState] = useState<RollbackState>(INITIAL_ROLLBACK);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  async function onConfirm() {
    if (state.busy || !state.asking) return;
    setState(current => ({ ...current, busy: true, result: null }));
    const result = await rollbackTo(version, keys.keep({ version }));
    setState({ asking: false, busy: false, result });
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered rollback replays its key; any answer starts the next with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
  }
  return <RollbackView version={version} state={state} onConfirm={onConfirm}
    onAsk={() => setState(current => (current.busy ? current : { ...current, asking: true, result: null }))}
    onCancel={() => setState(current => (current.busy ? current : { ...current, asking: false }))} />;
}
