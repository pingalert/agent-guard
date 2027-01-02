'use client';

import { useState } from 'react';
import { Button, DetailPanel, Icon, StatusBadge, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { replayTargets } from './actions-decisions';
import {
  ARGS_NOTE, CHOOSE_DRAFT_TEXT, CHOOSE_VERSION_TEXT, DECISION_CAPABILITY, NONE_TEXT, NO_DRAFTS_TEXT, NO_VERSIONS_TEXT, RECORDED_POLICY_UNAVAILABLE,
  REPLAY_CHOICE_TEXT, REPLAY_GONE_TEXT, REPLAY_HELP, REPLAY_REFUSED_TEXT, type ReplayResult, type ReplayTarget, type TargetList, decisionPath,
  replayBody, replayDecision, replaySummary,
} from './decision';
import { REPLAY_REASON_TEXT, fixedText } from './labels';

export const REPLAY_CHOICES = ['recorded', 'version', 'draft'] as const;
export type ReplayChoice = typeof REPLAY_CHOICES[number];
export type NamedChoice = Exclude<ReplayChoice, 'recorded'>;
export type ReplayState = {
  choice: ReplayChoice; picked: Record<NamedChoice, string>; lists: Partial<Record<NamedChoice, TargetList>>;
  busy: boolean; problem: string | null; result: ReplayResult | null;
};
export const INITIAL_REPLAY: ReplayState = { choice: 'recorded', picked: { version: '', draft: '' }, lists: {}, busy: false, problem: null, result: null };

/** The target the form names, or null when a version or a draft is chosen but none is picked. */
export function replayTarget(state: Pick<ReplayState, 'choice' | 'picked'>): ReplayTarget | null {
  if (state.choice === 'recorded') return { kind: 'recorded' };
  if (state.choice === 'version') return state.picked.version === '' ? null : { kind: 'version', version: state.picked.version };
  return state.picked.draft === '' ? null : { kind: 'draft', draftId: state.picked.draft };
}

const code = (value: string) => <code className="ag-code">{value}</code>;

/** A replay's answer: recorded against replayed, as fixed copy; the alternative's arguments only as same or different. */
export function ReplayResultView({ decisionId, result, onChoose }: { decisionId: string; result: ReplayResult; onChoose: (choice: ReplayChoice) => Promise<void> }) {
  switch (result.kind) {
    case 'unavailable':
      return (
        <Toast tone="info" title={fixedText(REPLAY_REASON_TEXT, result.reason) ?? REPLAY_REFUSED_TEXT}>
          {result.reason === RECORDED_POLICY_UNAVAILABLE ? <Button onClick={() => { void onChoose('version'); }}>Choose a published version</Button> : null}
        </Toast>
      );
    case 'gone': return <Toast tone="error" title={REPLAY_GONE_TEXT} />;
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      return <OutcomeState outcome={result.outcome} capability={DECISION_CAPABILITY} retryHref={decisionPath(decisionId)} />;
    case 'result': {
      const view = result.view;
      const summary = replaySummary(view);
      const steered = summary.alternative.recorded !== null || summary.alternative.replayed !== null;
      const fields = [
        { label: 'Result', value: <StatusBadge {...summary.same} /> },
        { label: 'Recorded outcome', value: summary.recorded ?? NONE_TEXT },
        { label: 'Replayed outcome', value: summary.replayed ?? NONE_TEXT },
        { label: 'Replayed policy', value: view.policy === null ? NONE_TEXT : code(view.policy) },
        { label: 'Replayed reasons', value: view.replayed_reasons.length === 0 ? NONE_TEXT
          : <ul className="ag-inline-list">{view.replayed_reasons.map((reason, index) => <li key={`${index}-${reason}`}>{code(reason)}</li>)}</ul> },
        ...(steered ? [
          { label: 'Recorded alternative tool', value: summary.alternative.recorded === null ? NONE_TEXT : code(summary.alternative.recorded) },
          { label: 'Replayed alternative tool', value: summary.alternative.replayed === null ? NONE_TEXT : code(summary.alternative.replayed) },
          { label: 'Alternative arguments', value: summary.alternative.argsSame ? 'Same' : 'Different' },
        ] : []),
      ];
      return (
        <DetailPanel title="Replay result" fields={fields}>
          {summary.reasonText !== null ? <p>{summary.reasonText}</p> : null}
          {summary.stageNote !== null ? <p>{summary.stageNote}</p> : null}
          {steered ? <p className="ag-field-hint">{ARGS_NOTE}</p> : null}
        </DetailPanel>
      );
    }
  }
}

function TargetSelect({ decisionId, choice, list, value, onPick }: {
  decisionId: string; choice: NamedChoice; list: TargetList | undefined; value: string; onPick: (choice: NamedChoice, value: string) => void;
}) {
  if (list === undefined) return <p>Loading…</p>;
  if (list.kind === 'failed') {
    return list.outcome.kind === 'unauthenticated' ? null
      : <OutcomeState outcome={list.outcome} capability={DECISION_CAPABILITY} retryHref={decisionPath(decisionId)} />;
  }
  if (list.options.length === 0) return <p>{choice === 'version' ? NO_VERSIONS_TEXT : NO_DRAFTS_TEXT}</p>;
  const id = `replay-${choice}`;
  return (
    <div className="ag-field">
      <label className="ag-field-label" htmlFor={id}>{choice === 'version' ? 'Published version' : 'Draft'}</label>
      <select className="ag-input" id={id} value={value} onChange={event => onPick(choice, event.target.value)}>
        {list.options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
    </div>
  );
}

export function ReplayDecisionView({ decisionId, state, onChoose, onPick, onReplay }: {
  decisionId: string; state: ReplayState; onChoose: (choice: ReplayChoice) => Promise<void>; onPick: (choice: NamedChoice, value: string) => void;
  onReplay: () => Promise<void>;
}) {
  return <>
    <section className="ag-form" aria-label="Replay">
      <h2>Replay</h2>
      <p>{REPLAY_HELP}</p>
      <div className="ag-field" role="radiogroup" aria-label="Replay against">
        <span className="ag-field-label">Replay against</span>
        {REPLAY_CHOICES.map(choice => <label key={choice}>
          <input type="radio" name="replay-target" value={choice} checked={state.choice === choice} disabled={state.busy}
            onChange={() => { void onChoose(choice); }} /> {REPLAY_CHOICE_TEXT[choice]}
        </label>)}
      </div>
      {state.choice === 'recorded' ? null
        : <TargetSelect decisionId={decisionId} choice={state.choice} list={state.lists[state.choice]} value={state.picked[state.choice]} onPick={onPick} />}
      {state.problem !== null ? <p className="ag-field-error"><Icon name="alert" /> {state.problem}</p> : null}
      <div className="ag-form-actions"><Button variant="primary" disabled={state.busy} onClick={() => { void onReplay(); }}>Replay</Button></div>
    </section>
    {state.result !== null ? <ReplayResultView decisionId={decisionId} result={state.result} onChoose={onChoose} /> : null}
  </>;
}

/** Replay for one decision. One Idempotency-Key per target, replayed until the replay is answered; no confirm dialog. */
export function ReplayDecision({ decisionId }: { decisionId: string }) {
  const [state, setState] = useState<ReplayState>(INITIAL_REPLAY);
  const [keys, setKeys] = useState({ replay: keyKeeper() });
  async function onChoose(choice: ReplayChoice) {
    if (state.busy) return;
    setState(current => ({ ...current, choice, problem: null }));
    if (choice === 'recorded' || state.lists[choice] !== undefined) return;
    const list = await replayTargets(choice);
    setState(current => ({
      ...current, lists: { ...current.lists, [choice]: list },
      picked: list.kind === 'ok' && list.options.length > 0 && current.picked[choice] === '' ? { ...current.picked, [choice]: list.options[0].value } : current.picked,
    }));
    if (list.kind === 'failed' && list.outcome.kind === 'unauthenticated') goToSignIn();
  }
  function onPick(choice: NamedChoice, value: string) {
    setState(current => ({ ...current, picked: { ...current.picked, [choice]: value }, problem: null }));
  }
  async function onReplay() {
    if (state.busy) return;
    const target = replayTarget(state);
    if (target === null) {
      setState(current => ({ ...current, problem: current.choice === 'version' ? CHOOSE_VERSION_TEXT : CHOOSE_DRAFT_TEXT }));
      return;
    }
    setState(current => ({ ...current, busy: true, problem: null, result: null }));
    const result = await replayDecision(decisionId, target, keys.replay(replayBody(target)));
    setState(current => ({ ...current, busy: false, result }));
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered replay keeps its key; any answer starts the next replay with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ replay: keyKeeper() });
  }
  return <ReplayDecisionView decisionId={decisionId} state={state} onChoose={onChoose} onPick={onPick} onReplay={onReplay} />;
}
