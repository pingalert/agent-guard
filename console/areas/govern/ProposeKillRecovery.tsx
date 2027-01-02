'use client';

import { useState } from 'react';
import { Button, ConfirmDialog, Toast } from '../../design';
import { createChangeRequest } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { keyKeeper, mutate } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { killHref } from '../operate/kills';

export const MAKE_CAPABILITY = 'kill.recover.make';
export const PROPOSE_LABEL = 'Propose re-enable by two people';
export const PROPOSE_HELP = 'Or propose it: the kill is re-enabled once a change approver approves your request.';
export const PROPOSED_TEXT = 'Re-enable proposed. The kill is re-enabled once a change approver approves the request.';
export const WAITING_TEXT = 'Re-enable is waiting for approval.';
export const UNCHECKED_TEXT = 'Whether a re-enable is already waiting for approval could not be checked. Look in Change requests before you propose one.';
export const MAKER_REFUSED_TEXT = 'The approval rules of your organisation do not let your role propose this change.';
// Not change-requests.ts: it reaches the decision's server action, and the kill controls carry only the kill poll.
const CHANGE_REQUESTS_PATH = '/govern/change-requests';
const requestHref = (id: string) => `${CHANGE_REQUESTS_PATH}/${encodeURIComponent(id)}`;

type Kill = { id: string; scope: string; scope_id: string };
export type ProposalResult = { kind: 'proposed'; changeId: string } | { kind: 'refused'; reason: string }
  | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };

/**
 * One intended proposal, sent once with the caller's key: a second click after no answer sends the same key, which the
 * API replays instead of filing a second request.
 */
export async function proposeKillRecovery(kill: Kill, key: string): Promise<ProposalResult> {
  const body = { kind: 'kill_recovery', payload: { kill_id: kill.id, scope: kill.scope, scope_id: kill.scope_id } };
  const outcome = await mutate(createChangeRequest, {}, body, { retry: false, idempotencyKey: key });
  if (outcome.kind === 'ok') {
    const id = outcome.data?.id;
    return typeof id === 'string' && id !== '' ? { kind: 'proposed', changeId: id } : { kind: 'failed', outcome: { kind: 'retry' } };
  }
  if (outcome.kind === 'forbidden' && outcome.reason === 'conflicting_roles') return { kind: 'refused', reason: outcome.reason };
  return { kind: 'failed', outcome };
}

export type ProposalState = { asking: boolean; busy: boolean; result: ProposalResult | null };
export const INITIAL_PROPOSAL: ProposalState = { asking: false, busy: false, result: null };
/** A re-enable request already filed for this kill: none, one waiting, or not known because the requests could not all be read. */
export type RecoveryRequest = { kind: 'none' } | { kind: 'waiting'; id: string } | { kind: 'unknown' };
export type ProposeKillRecoveryProps = { kill: Kill; offered: boolean; target: string; request?: RecoveryRequest };

/** A proposal's answer as fixed copy, with a link to the request once it is filed. */
export function ProposalNotice({ killId, result }: { killId: string; result: ProposalResult }) {
  switch (result.kind) {
    case 'proposed': return <Toast tone="success" title={PROPOSED_TEXT}>
      <a href={requestHref(result.changeId)}>View the change request</a>
    </Toast>;
    case 'refused': return <Toast tone="error" title={MAKER_REFUSED_TEXT} />;
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      return <OutcomeState outcome={result.outcome} capability={MAKE_CAPABILITY} retryHref={killHref(killId)} />;
  }
}

export function ProposeKillRecoveryView({ kill, offered, target, request = { kind: 'none' }, state, onAsk, onConfirm, onCancel }: ProposeKillRecoveryProps & {
  state: ProposalState; onAsk: () => void; onConfirm: () => Promise<void>; onCancel: () => void;
}) {
  const proposed = state.result?.kind === 'proposed';
  const waiting = request.kind === 'waiting' && !proposed;
  const shown = offered && !proposed && !waiting;
  return <>
    {shown ? <div className="ag-detail-actions"><Button disabled={state.busy} onClick={onAsk}>{PROPOSE_LABEL}</Button></div> : null}
    {shown ? <p className="ag-home-muted">{PROPOSE_HELP}</p> : null}
    {shown && request.kind === 'unknown' ? <p className="ag-home-muted">{UNCHECKED_TEXT}</p> : null}
    {waiting ? <p>{WAITING_TEXT} <a href={requestHref(request.id)}>View the change request</a></p> : null}
    {state.result && !waiting ? <ProposalNotice killId={kill.id} result={state.result} /> : null}
    <ConfirmDialog open={shown && state.asking} busy={state.busy} title="Propose re-enabling this kill?" confirmLabel="Propose"
      target={{ label: 'Kill on', name: target, id: kill.id }} onConfirm={() => { void onConfirm(); }} onCancel={onCancel} />
  </>;
}

/** The two-person re-enable: files a kill_recovery change request that a change approver decides. */
export function ProposeKillRecovery(props: ProposeKillRecoveryProps) {
  const [state, setState] = useState<ProposalState>(INITIAL_PROPOSAL);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  function onAsk() {
    if (state.busy) return;
    setState(current => ({ ...current, asking: true, result: null }));
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: false }));
  }
  async function confirm() {
    if (state.busy || !state.asking) return;
    setState(current => ({ ...current, busy: true }));
    const { id, scope, scope_id } = props.kill;
    const result = await proposeKillRecovery({ id, scope, scope_id }, keys.keep({ id, scope, scope_id }));
    setState({ asking: false, busy: false, result });
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered proposal keeps its key; any answer starts the next with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
  }
  return <ProposeKillRecoveryView {...props} state={state} onAsk={onAsk} onConfirm={confirm} onCancel={onCancel} />;
}
