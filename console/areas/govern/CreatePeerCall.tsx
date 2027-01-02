'use client';

import { useRouter } from 'next/navigation';
import { type ReactElement, useState } from 'react';
import { Button, ConfirmDialog, Icon, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { TRUST_TIER_TEXT, peerCallHref } from '../operate/peer-calls';
import {
  type CreateResult, NO_CALLEES_TEXT, PEER_CALL_CAPABILITY, PEER_CALL_EXPIRY, PEER_CALL_EXPIRY_TEXT, PEER_CALL_HEADING, PEER_CALL_INTRO,
  PEER_CALL_TITLE, type PeerCallBody, type PeerCallExpiry, TRUST_TIERS, createPeerCall, delegationHref, peerCallBody, peerCallText,
} from './delegations';

export type PeerCallSource = { id: string; callerId: string; callerName: string; capabilities: readonly string[]; environments: readonly string[] };
export type CreatePeerCallProps = { source: PeerCallSource; callees: readonly { value: string; label: string }[] };
export type PeerCallState = {
  callee: string; capability: string; environment: string; tier: string; expiry: PeerCallExpiry; missingCallee: boolean;
  asking: boolean; busy: boolean; held: { intent: string; body: PeerCallBody } | null; result: CreateResult | null;
};
type Choice = 'callee' | 'capability' | 'environment' | 'tier' | 'expiry';

export function initialPeerCall(source: PeerCallSource): PeerCallState {
  return { callee: '', capability: source.capabilities[0] ?? '', environment: source.environments[0] ?? '', tier: 'untrusted', expiry: '1h',
    missingCallee: false, asking: false, busy: false, held: null, result: null };
}

/** A peer call's answer as fixed copy, never the API's message. */
export function PeerCallNotice({ sourceId, result }: { sourceId: string; result: CreateResult }): ReactElement | null {
  if (result.kind === 'created') return null;
  const text = peerCallText(result);
  if (text !== null) return <Toast tone="error" title={text} />;
  return <OutcomeState outcome={result.outcome} capability={PEER_CALL_CAPABILITY} retryHref={delegationHref(sourceId)} />;
}

function Select({ id, label, value, options, onChange }: {
  id: string; label: string; value: string; options: readonly { value: string; label: string }[]; onChange: (value: string) => void;
}): ReactElement {
  return <div className="ag-field">
    <label className="ag-field-label" htmlFor={id}>{label}</label>
    <select className="ag-input" id={id} value={value} onChange={event => onChange(event.target.value)}>
      {options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
    </select>
  </div>;
}

export function CreatePeerCallView({ source, callees, state, onChoice, onCreate, onConfirm, onCancel }: CreatePeerCallProps & {
  state: PeerCallState; onChoice: (choice: Choice, value: string) => void; onCreate: () => void; onConfirm: () => void; onCancel: () => void;
}): ReactElement {
  const calleeName = callees.find(callee => callee.value === state.callee)?.label ?? state.callee;
  const list = (values: readonly string[]) => values.map(value => ({ value, label: value }));
  return <>
    <section className="ag-form" aria-label={PEER_CALL_HEADING}>
      <h3>{PEER_CALL_HEADING}</h3>
      <p>{PEER_CALL_INTRO}</p>
      {callees.length === 0 ? <p>{NO_CALLEES_TEXT}</p> : <>
        <Select id="peer-callee" label="Agent to call" value={state.callee} options={[{ value: '', label: 'Choose an agent' }, ...callees]}
          onChange={value => onChoice('callee', value)} />
        {state.missingCallee ? <p className="ag-field-error"><Icon name="alert" /> Choose the agent to call.</p> : null}
        <Select id="peer-capability" label="Tool" value={state.capability} options={list(source.capabilities)} onChange={value => onChoice('capability', value)} />
        <Select id="peer-environment" label="Environment" value={state.environment} options={list(source.environments)}
          onChange={value => onChoice('environment', value)} />
        <Select id="peer-tier" label="Trust tier" value={state.tier} options={TRUST_TIERS.map(value => ({ value, label: TRUST_TIER_TEXT[value] }))}
          onChange={value => onChoice('tier', value)} />
        <Select id="peer-expiry" label="Expires after" value={state.expiry} options={PEER_CALL_EXPIRY.map(value => ({ value, label: PEER_CALL_EXPIRY_TEXT[value] }))}
          onChange={value => onChoice('expiry', value)} />
        {state.result ? <PeerCallNotice sourceId={source.id} result={state.result} /> : null}
        <div className="ag-form-actions"><Button variant="primary" disabled={state.busy} onClick={onCreate}>Create peer call</Button></div>
      </>}
    </section>
    <ConfirmDialog open={state.asking} busy={state.busy} title={PEER_CALL_TITLE} confirmLabel="Create peer call"
      target={{ label: 'Peer call', name: `${source.callerName} → ${calleeName}: ${state.capability}` }} onConfirm={onConfirm} onCancel={onCancel} />
  </>;
}

/**
 * Peer-call creation from a delegation, with its grantee as the caller. One intended peer call keeps its body, expiry
 * instant included, and its Idempotency-Key until the API answers, so a retry or a second click lands on the same call.
 */
export function CreatePeerCall(props: CreatePeerCallProps): ReactElement {
  const router = useRouter();
  const [state, setState] = useState<PeerCallState>(initialPeerCall(props.source));
  const [keys] = useState({ keep: keyKeeper() });
  function onCreate() {
    if (state.busy) return;
    setState(current => (current.callee === '' ? { ...current, missingCallee: true } : { ...current, missingCallee: false, asking: true, result: null }));
  }
  async function confirm() {
    if (state.busy || !state.asking || state.callee === '') return;
    const choices = { caller_agent_id: props.source.callerId, callee_agent_id: state.callee, capability: state.capability,
      environment: state.environment, trust_tier: state.tier };
    const intent = JSON.stringify({ ...choices, expiry: state.expiry });
    const body = state.held?.intent === intent ? state.held.body : peerCallBody(choices, state.expiry, new Date());
    setState(current => ({ ...current, busy: true, held: { intent, body } }));
    const result = await createPeerCall(body, keys.keep(body));
    const unanswered = result.kind === 'failed' && result.outcome.kind === 'retry';
    setState(current => ({ ...current, busy: false, asking: false, result, held: unanswered ? current.held : null }));
    if (result.kind === 'created') router.push(peerCallHref(result.id));
  }
  return <CreatePeerCallView {...props} state={state}
    onChoice={(choice, value) => setState(current => ({ ...current, [choice]: value }))}
    onCreate={onCreate} onConfirm={() => void confirm()} onCancel={() => setState(current => (current.busy ? current : { ...current, asking: false }))} />;
}
