'use client';

import { useRouter } from 'next/navigation';
import { type ReactElement, useState } from 'react';
import { Button, ConfirmDialog, Icon, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  BREAK_GLASS_NEW_PATH, type BreakGlassBody, type BreakGlassProblem, GRANT_EXPIRY, GRANT_EXPIRY_TEXT, type GrantExpiry, PROBLEM_TEXT,
  REQUEST_TITLE, type RequestResult, TARGET_HINT, TARGET_TEXT, TARGET_TYPES, type TargetType, breakGlassBody, breakGlassProblems,
  requestBreakGlass, requestText,
} from './break-glass';
import { changeRequestHref } from './change-requests';

export type RequestState = {
  targetType: TargetType; targetId: string; reason: string; expiry: GrantExpiry; problems: readonly BreakGlassProblem[];
  asking: boolean; busy: boolean; held: { intent: string; body: BreakGlassBody } | null; result: RequestResult | null;
};
export const INITIAL_REQUEST: RequestState = {
  targetType: 'agent', targetId: '', reason: '', expiry: '1h', problems: [], asking: false, busy: false, held: null, result: null,
};
export type RequestBreakGlassProps = { agents: readonly { value: string; label: string }[] };
type Field = 'targetType' | 'targetId' | 'reason' | 'expiry';

function Problem({ problem }: { problem: BreakGlassProblem }): ReactElement {
  return <p className="ag-field-error"><Icon name="alert" /> {PROBLEM_TEXT[problem]}</p>;
}

/** A request's answer as fixed copy; the licence refusal renders the feature-required state. */
export function RequestNotice({ result }: { result: RequestResult }): ReactElement | null {
  if (result.kind === 'requested') return null;
  const text = requestText(result);
  if (text !== null) return <Toast tone="error" title={text} />;
  return <OutcomeState outcome={result.outcome} capability="agent.manage" retryHref={BREAK_GLASS_NEW_PATH} />;
}

export function RequestBreakGlassView({ agents, state, onField, onRequest, onConfirm, onCancel }: RequestBreakGlassProps & {
  state: RequestState; onField: (field: Field, value: string) => void; onRequest: () => void; onConfirm: () => void; onCancel: () => void;
}): ReactElement {
  const has = (problem: BreakGlassProblem) => state.problems.includes(problem);
  const targetName = state.targetType === 'agent' ? agents.find(agent => agent.value === state.targetId)?.label ?? state.targetId : state.targetId;
  return <>
    <section className="ag-form" aria-label="Request break-glass access">
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="glass-type">Grant for</label>
        <select className="ag-input" id="glass-type" name="target_type" value={state.targetType} onChange={event => onField('targetType', event.target.value)}>
          {TARGET_TYPES.map(type => <option key={type} value={type}>{TARGET_TEXT[type]}</option>)}
        </select>
      </div>
      {state.targetType === 'agent' ? <div className="ag-field">
        <label className="ag-field-label" htmlFor="glass-target">Agent</label>
        <select className="ag-input" id="glass-target" name="target_id" value={state.targetId} aria-invalid={has('target') ? 'true' : undefined}
          onChange={event => onField('targetId', event.target.value)}>
          <option value="">Choose an agent</option>
          {agents.map(agent => <option key={agent.value} value={agent.value}>{agent.label}</option>)}
        </select>
        {has('target') ? <Problem problem="target" /> : null}
      </div> : <div className="ag-field">
        <label className="ag-field-label" htmlFor="glass-target">{TARGET_TEXT[state.targetType]} ID</label>
        <input className="ag-input" type="text" id="glass-target" name="target_id" autoComplete="off" value={state.targetId}
          aria-invalid={has('target') ? 'true' : undefined} onChange={event => onField('targetId', event.target.value)} />
        <span className="ag-field-hint">{TARGET_HINT}</span>
        {has('target') ? <Problem problem="target" /> : null}
      </div>}
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="glass-reason">Reason</label>
        <textarea className="ag-input ag-textarea" id="glass-reason" name="reason" value={state.reason}
          aria-invalid={has('reason') ? 'true' : undefined} onChange={event => onField('reason', event.target.value)} />
        <span className="ag-field-hint">{[...state.reason.trim()].length} / 500</span>
        {has('reason') ? <Problem problem="reason" /> : null}
      </div>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="glass-expiry">Lasts</label>
        <select className="ag-input" id="glass-expiry" name="expiry" value={state.expiry} onChange={event => onField('expiry', event.target.value)}>
          {GRANT_EXPIRY.map(choice => <option key={choice} value={choice}>{GRANT_EXPIRY_TEXT[choice]}</option>)}
        </select>
        {has('expiry') ? <Problem problem="expiry" /> : null}
      </div>
      {state.result ? <RequestNotice result={state.result} /> : null}
      <div className="ag-form-actions"><Button variant="primary" disabled={state.busy} onClick={onRequest}>Request</Button></div>
    </section>
    <ConfirmDialog open={state.asking} busy={state.busy} title={REQUEST_TITLE} confirmLabel="Request"
      target={{ label: TARGET_TEXT[state.targetType], name: targetName }} onConfirm={onConfirm} onCancel={onCancel} />
  </>;
}

/**
 * The break-glass request form. One intended request keeps its body, end instant included, and its Idempotency-Key
 * until the API answers; it is sent once per click, never retried, and a click after no answer replays the same request.
 */
export function RequestBreakGlass(props: RequestBreakGlassProps): ReactElement {
  const router = useRouter();
  const [state, setState] = useState<RequestState>(INITIAL_REQUEST);
  const [keys] = useState({ keep: keyKeeper() });
  const input = () => ({ targetType: state.targetType, targetId: state.targetId, reason: state.reason, expiry: state.expiry });
  function onRequest() {
    if (state.busy) return;
    const problems = breakGlassProblems(input());
    setState(current => (problems.length > 0 ? { ...current, problems } : { ...current, problems: [], asking: true, result: null }));
  }
  async function confirm() {
    if (state.busy || !state.asking || breakGlassProblems(input()).length > 0) return;
    const intent = JSON.stringify(input());
    const body = state.held?.intent === intent ? state.held.body : breakGlassBody(input(), new Date());
    setState(current => ({ ...current, busy: true, held: { intent, body } }));
    const result = await requestBreakGlass(body, keys.keep(body));
    const unanswered = result.kind === 'failed' && result.outcome.kind === 'retry';
    setState(current => ({ ...current, busy: false, asking: false, result, held: unanswered ? current.held : null }));
    if (result.kind === 'requested') router.push(changeRequestHref(result.id));
  }
  return <RequestBreakGlassView {...props} state={state}
    onField={(field, value) => setState(current => field === 'targetType'
      ? { ...current, targetType: value as TargetType, targetId: '' } : { ...current, [field]: value })}
    onRequest={onRequest} onConfirm={() => void confirm()} onCancel={() => setState(current => (current.busy ? current : { ...current, asking: false }))} />;
}
