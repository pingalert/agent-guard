'use client';

import { useState } from 'react';
import { Button, ConfirmDialog, Icon, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  KIND_TEXT, NO_SUBJECT_TEXT, PROBLEM_TEXT, PROPOSE_PATH, PROPOSED_TEXT, type ProposeResult, RANGE_TEXT, RISK_PATH, RISK_REASON_TEXT, type RiskKind,
  proposeRisk, riskBody, riskProblems,
} from './risk-proposals';

export type ProposeState = { value: string; problems: readonly ('subject' | 'version' | 'value')[]; asking: boolean; busy: boolean; result: ProposeResult | null };
export const INITIAL_PROPOSE: ProposeState = { value: '', problems: [], asking: false, busy: false, result: null };
export type ProposeRiskProps = { kind: RiskKind; subject: string; version?: string; baseRevision: number; label: string; agentId?: string };

/** A proposal's answer as fixed copy, never the API's message. */
export function ProposeNotice({ result }: { result: ProposeResult }) {
  switch (result.kind) {
    case 'proposed': return <Toast tone="success" title={PROPOSED_TEXT}><a href={RISK_PATH}>All risk proposals</a></Toast>;
    case 'no_subject': return <Toast tone="error" title={NO_SUBJECT_TEXT} />;
    case 'refused': return <Toast tone="error" title={RISK_REASON_TEXT[result.reason]} />;
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      return <OutcomeState outcome={result.outcome} capability="agent.manage" retryHref={PROPOSE_PATH} />;
  }
}

export function ProposeRiskView({ kind, label, agentId, state, onValue, onPropose, onConfirm, onCancel }: ProposeRiskProps & {
  state: ProposeState; onValue: (value: string) => void; onPropose: () => void; onConfirm: () => Promise<void>; onCancel: () => void;
}) {
  const problems = state.problems;
  return <>
    <section className="ag-form" aria-label="Propose a value">
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="risk-value">Proposed {KIND_TEXT[kind].toLowerCase()}</label>
        <input className="ag-input" type="text" inputMode="numeric" id="risk-value" name="value" autoComplete="off" value={state.value}
          aria-invalid={problems.includes('value') ? 'true' : undefined} onChange={event => onValue(event.target.value)} />
        <span className="ag-field-hint">{RANGE_TEXT[kind]}</span>
      </div>
      {problems.map(problem => <p className="ag-field-error" key={problem}><Icon name="alert" /> {PROBLEM_TEXT[problem]}</p>)}
      {state.result ? <ProposeNotice result={state.result} /> : null}
      <div className="ag-form-actions"><Button variant="primary" disabled={state.busy} onClick={onPropose}>Propose</Button></div>
    </section>
    <ConfirmDialog open={state.asking} busy={state.busy} title={`Propose ${state.value} as the ${KIND_TEXT[kind].toLowerCase()}?`} confirmLabel="Propose"
      target={{ label: KIND_TEXT[kind], name: label, ...(agentId !== undefined ? { id: agentId } : {}) }} onConfirm={() => { void onConfirm(); }} onCancel={onCancel} />
  </>;
}

/** The value form for one chosen subject. One intended proposal keeps its key until the API answers, so a retry lands on it. */
export function ProposeRisk(props: ProposeRiskProps) {
  const { kind, subject, version, baseRevision } = props;
  const [state, setState] = useState<ProposeState>(INITIAL_PROPOSE);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const input = { kind, subject, value: state.value.trim(), ...(version !== undefined ? { version } : {}) };
  function onPropose() {
    if (state.busy) return;
    const problems = riskProblems(input);
    setState(current => (problems.length > 0 ? { ...current, problems } : { ...current, problems: [], asking: true, result: null }));
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: false }));
  }
  async function confirm() {
    if (state.busy || !state.asking || riskProblems(input).length > 0) return;
    const body = riskBody(input, baseRevision);
    setState(current => ({ ...current, busy: true }));
    const result = await proposeRisk(body, keys.keep(body));
    setState(current => ({ ...current, busy: false, asking: false, result }));
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
  }
  return <ProposeRiskView {...props} state={state} onValue={value => setState(current => ({ ...current, value }))}
    onPropose={onPropose} onConfirm={confirm} onCancel={onCancel} />;
}
