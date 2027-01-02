'use client';

import { useState } from 'react';
import { Button, DetailPanel, StatusBadge, Timestamp } from '../../design';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { verifyDecision } from './actions-decisions';
import {
  DECISION_CAPABILITY, NONE_TEXT, NOT_CHECKED_TEXT, STAGE_NOT_SIGNED_TEXT, VERDICT_VERSION_TEXT, VERIFY_HELP, VERIFY_UNKNOWN_TEXT, type VerifyResult,
  decisionPath, textOf,
} from './decision';
import { VERDICT_VERIFY_TEXT, fixedText, verifyBadge } from './labels';

export type VerifyState = { busy: boolean; result: VerifyResult | null };
export const INITIAL_VERIFY: VerifyState = { busy: false, result: null };

export function VerifySignatureView({ decisionId, state, onVerify }: { decisionId: string; state: VerifyState; onVerify: () => Promise<void> }) {
  const result = state.result;
  const view = result?.kind === 'result' ? result.view : null;
  const fields = view === null ? [{ label: 'Result', value: NOT_CHECKED_TEXT }] : [
    { label: 'Result', value: <StatusBadge {...verifyBadge(view.valid, view.reason)} /> },
    { label: 'Key', value: view.key_id === null ? NONE_TEXT : <code className="ag-code">{view.key_id}</code> },
    { label: 'Signed at', value: view.signed_at === null ? NONE_TEXT : <Timestamp value={view.signed_at} /> },
    { label: 'Signature version', value: view.verdict_version === null ? NONE_TEXT : textOf(VERDICT_VERSION_TEXT, String(view.verdict_version)) },
  ];
  return (
    <DetailPanel title="Signature" subtitle={VERIFY_HELP} fields={fields}
      actions={<Button disabled={state.busy} onClick={() => { void onVerify(); }}>Verify signature</Button>}>
      {view !== null ? <p>{fixedText(VERDICT_VERIFY_TEXT, view.reason) ?? VERIFY_UNKNOWN_TEXT}</p> : null}
      {view !== null && view.valid && !view.stage_signed ? <p>{STAGE_NOT_SIGNED_TEXT}</p> : null}
      {result?.kind === 'failed' && result.outcome.kind !== 'unauthenticated'
        ? <OutcomeState outcome={result.outcome} capability={DECISION_CAPABILITY} retryHref={decisionPath(decisionId)} /> : null}
    </DetailPanel>
  );
}

/** Verify signature for one decision: runs only on request, since every check appends an audit row. */
export function VerifySignature({ decisionId }: { decisionId: string }) {
  const [state, setState] = useState<VerifyState>(INITIAL_VERIFY);
  async function onVerify() {
    if (state.busy) return;
    setState(current => ({ ...current, busy: true }));
    const result = await verifyDecision(decisionId);
    setState({ busy: false, result });
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') goToSignIn();
  }
  return <VerifySignatureView decisionId={decisionId} state={state} onVerify={onVerify} />;
}
