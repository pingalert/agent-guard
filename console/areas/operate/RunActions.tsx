'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, ConfirmDialog, Icon, StatusBadge, Toast } from '../../design';
import type { RunView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  CANNOT_RESUME_TEXT, CHANGED_TEXT, CLASSIFICATIONS, CLASSIFICATION_PROBLEM, CLASSIFICATION_TEXT, END_TEXT, ENDED_TEXT, type EndState,
  LABELS_PROBLEM, REFUSED_TEXT, RESUMED_TEXT, type RunWriteResult, endRun, resumeLabels, resumeProblems, resumeRun, runHref,
} from './runs';

export type Asking = { kind: 'end'; state: EndState } | { kind: 'resume' };
export type Notice = { action: 'end' | 'resume'; result: RunWriteResult };
export type RunActionsState = {
  asking: Asking | null; busy: boolean; classification: readonly string[]; labels: string;
  problems: readonly ('classification' | 'labels')[]; notice: Notice | null;
};
export const INITIAL_RUN_ACTIONS: RunActionsState = { asking: null, busy: false, classification: [], labels: '', problems: [], notice: null };
export type RunActionsProps = { run: RunView; actions: { end: readonly EndState[]; resume: boolean }; recordedLabels: readonly string[] };

/** A write's answer as fixed copy, never the API's message. */
export function RunWriteNotice({ runId, notice }: { runId: string; notice: Notice }) {
  const { result } = notice;
  switch (result.kind) {
    case 'ok': return <Toast tone="success" title={notice.action === 'resume' ? RESUMED_TEXT : ENDED_TEXT} />;
    case 'changed': return <Toast tone="error" title={CHANGED_TEXT} />;
    case 'cannot_resume': return <Toast tone="error" title={CANNOT_RESUME_TEXT} />;
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      if (result.outcome.kind === 'field') return <Toast tone="error" title={REFUSED_TEXT} />;
      return <OutcomeState outcome={result.outcome} capability={notice.action === 'resume' ? 'kill.engage' : 'agent.manage'} retryHref={runHref(runId)} />;
  }
}

function resumeTitle(state: RunActionsState): string {
  const levels = state.classification.map(level => CLASSIFICATION_TEXT[level] ?? level).join(', ');
  const labels = resumeLabels(state.labels);
  return `Resume this run as ${levels}${labels.length > 0 ? `, with the labels ${labels.join(', ')}` : ''}?`;
}

export function RunActionsView({ run, actions, recordedLabels, state, onEnd, onToggle, onLabels, onResume, onConfirm, onCancel }: RunActionsProps & {
  state: RunActionsState; onEnd: (state: EndState) => void; onToggle: (level: string) => void; onLabels: (text: string) => void;
  onResume: () => void; onConfirm: () => Promise<void>; onCancel: () => void;
}) {
  const asking = state.asking;
  return <>
    {actions.end.length > 0 ? <div className="ag-detail-actions">
      {actions.end.map(end => <Button key={end} variant="danger" disabled={state.busy} onClick={() => onEnd(end)}>End as {END_TEXT[end]}</Button>)}
    </div> : null}
    {actions.resume ? <section className="ag-form" aria-label="Resume with a declared taint">
      <h3>Resume with a declared taint</h3>
      <p>Its calls are denied while its taint is lost. Declare the data it may hold, and it runs again with that taint and every label it recorded.</p>
      <div className="ag-field" role="group" aria-label="Recorded taint labels">
        <span className="ag-field-label">Recorded taint labels</span>
        <span>{recordedLabels.length > 0 ? recordedLabels.map(label => <StatusBadge key={label} status="tainted" label={label} />) : 'None recorded'}</span>
      </div>
      <div className="ag-field" role="group" aria-label="Classification">
        <span className="ag-field-label">Classification</span>
        {CLASSIFICATIONS.map(level => <label key={level}>
          <input type="checkbox" name="classification" value={level} checked={state.classification.includes(level)} onChange={() => onToggle(level)} /> {CLASSIFICATION_TEXT[level]}
        </label>)}
        {state.problems.includes('classification') ? <p className="ag-field-error"><Icon name="alert" /> {CLASSIFICATION_PROBLEM}</p> : null}
      </div>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="resume-labels">Labels (optional)</label>
        <input className="ag-input" type="text" id="resume-labels" name="labels" value={state.labels} onChange={event => onLabels(event.target.value)} />
        <span className="ag-field-hint">Separate labels with commas, for example finance, payroll.</span>
        {state.problems.includes('labels') ? <p className="ag-field-error"><Icon name="alert" /> {LABELS_PROBLEM}</p> : null}
      </div>
      <div className="ag-form-actions"><Button variant="primary" disabled={state.busy} onClick={onResume}>Resume run</Button></div>
    </section> : null}
    {state.notice ? <RunWriteNotice runId={run.id} notice={state.notice} /> : null}
    <ConfirmDialog open={asking !== null} busy={state.busy} destructive
      title={asking?.kind === 'resume' ? resumeTitle(state) : `End this run as ${asking ? END_TEXT[asking.state] : ''}?`}
      confirmLabel={asking?.kind === 'resume' ? 'Resume run' : 'End run'} target={{ label: 'Run of', name: run.agent_name, id: run.id }}
      onConfirm={() => { void onConfirm(); }} onCancel={onCancel} />
  </>;
}

/** End and Resume for one run. Each holds one Idempotency-Key per intended write, replayed until the write is answered. */
export function RunActions(props: RunActionsProps) {
  const { run } = props;
  const router = useRouter();
  const [state, setState] = useState<RunActionsState>(INITIAL_RUN_ACTIONS);
  const [keys, setKeys] = useState({ end: keyKeeper(), resume: keyKeeper() });
  function onEnd(end: EndState) {
    if (state.busy) return;
    setState(current => ({ ...current, asking: { kind: 'end', state: end }, notice: null }));
  }
  function onToggle(level: string) {
    setState(current => ({ ...current,
      classification: CLASSIFICATIONS.filter(known => known === level ? !current.classification.includes(level) : current.classification.includes(known)) }));
  }
  function onLabels(text: string) {
    setState(current => ({ ...current, labels: text }));
  }
  function onResume() {
    if (state.busy) return;
    const problems = resumeProblems(state.classification, state.labels);
    setState(current => problems.length > 0 ? { ...current, problems } : { ...current, problems: [], asking: { kind: 'resume' }, notice: null });
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: null }));
  }
  async function confirm() {
    const asking = state.asking;
    if (state.busy || asking === null) return;
    setState(current => ({ ...current, busy: true }));
    const action = asking.kind;
    let result: RunWriteResult;
    if (asking.kind === 'end') {
      result = await endRun(run, asking.state, keys.end({ state: asking.state }));
    } else {
      const body = { classification: [...state.classification], labels: resumeLabels(state.labels) };
      result = await resumeRun(run, body.classification, body.labels, keys.resume(body));
    }
    setState(current => ({ ...current, busy: false, asking: null, notice: { action, result } }));
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered write replays its key; any answer starts the next write with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) {
      setKeys(current => (action === 'end' ? { ...current, end: keyKeeper() } : { ...current, resume: keyKeeper() }));
    }
    if (result.kind !== 'failed') router.refresh();
  }
  return <RunActionsView {...props} state={state} onEnd={onEnd} onToggle={onToggle} onLabels={onLabels} onResume={onResume}
    onConfirm={confirm} onCancel={onCancel} />;
}
