'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, ConfirmDialog, FIELD_MESSAGE, Icon, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import { changeRequestHref } from './change-requests';
import {
  DRAFT_CAPABILITY, type DraftAction, type DraftWriteResult, FAILED_TEXT, type Failure, type FileResult, PASSED_TEXT, POLICIES_PATH, PROPOSED_TEXT,
  REOPENED_TEXT, RETRY_TEXT, RUN_ID_PROBLEM_TEXT, type TestResult, deleteDraft, draftHref, isUuid, proposeDraft, reopenDraft, studioText, testDraft,
} from './policies';

export type ActionNotice = { action: 'test'; result: TestResult } | { action: 'propose'; result: FileResult } | { action: 'delete' | 'reopen'; result: DraftWriteResult };
export type ActionsState = { asking: 'propose' | 'delete' | null; busy: boolean; runId: string; runIdProblem: boolean; notice: ActionNotice | null };
export const INITIAL_ACTIONS: ActionsState = { asking: null, busy: false, runId: '', runIdProblem: false, notice: null };
export type DraftActionsProps = { draftId: string; title: string; actions: readonly DraftAction[] };

/** A studio write that got no answer, or a refusal the page shows, as fixed copy; never the API's message. */
export function FailureNotice({ outcome, capability, retryHref }: { outcome: Failure; capability: string; retryHref: string }) {
  switch (outcome.kind) {
    case 'unauthenticated': return null;
    case 'retry': return <Toast tone="error" title={RETRY_TEXT} />;
    case 'field': return <Toast tone="error" title={FIELD_MESSAGE} />;
    default: return <OutcomeState outcome={outcome} capability={capability} retryHref={retryHref} />;
  }
}

export function ActionNoticeView({ draftId, notice }: { draftId: string; notice: ActionNotice }) {
  const { result } = notice;
  switch (result.kind) {
    case 'refused': return <Toast tone="error" title={studioText(result.reason) ?? FIELD_MESSAGE} />;
    case 'failed': return <FailureNotice outcome={result.outcome} capability={DRAFT_CAPABILITY} retryHref={draftHref(draftId)} />;
    case 'tested': return <Toast tone={result.passed ? 'success' : 'error'} title={result.passed ? PASSED_TEXT : FAILED_TEXT} />;
    case 'proposed': return <Toast tone="success" title={PROPOSED_TEXT}><a href={changeRequestHref(result.changeId)}>Open the change request</a></Toast>;
    case 'done': return notice.action === 'reopen' ? <Toast tone="success" title={REOPENED_TEXT} /> : null;
  }
}

export function DraftActionsView({ draftId, title, actions, state, onRunId, onTest, onAsk, onReopen, onConfirm, onCancel }: DraftActionsProps & {
  state: ActionsState; onRunId: (text: string) => void; onTest: () => Promise<void>; onAsk: (action: 'propose' | 'delete') => void;
  onReopen: () => Promise<void>; onConfirm: () => Promise<void>; onCancel: () => void;
}) {
  // A draft whose actions just ended (a proposal) still shows the answer that ended them.
  if (actions.length === 0) return state.notice ? <ActionNoticeView draftId={draftId} notice={state.notice} /> : null;
  const deleting = state.asking === 'delete';
  return <>
    {actions.includes('test') ? <div className="ag-field">
      <label className="ag-field-label" htmlFor="draft-run-id">Agent run to replay (optional)</label>
      <input className="ag-input" type="text" id="draft-run-id" name="run_id" autoComplete="off" value={state.runId}
        aria-invalid={state.runIdProblem ? 'true' : undefined} onChange={event => onRunId(event.target.value)} />
      <span className="ag-field-hint">Paste a run ID to see how this draft would have decided that run&apos;s tool calls.</span>
      {state.runIdProblem ? <p className="ag-field-error"><Icon name="alert" /> {RUN_ID_PROBLEM_TEXT}</p> : null}
    </div> : null}
    <div className="ag-detail-actions">
      {actions.includes('test') ? <Button disabled={state.busy} onClick={() => { void onTest(); }}>Test</Button> : null}
      {actions.includes('propose') ? <Button variant="primary" disabled={state.busy} onClick={() => onAsk('propose')}>Propose</Button> : null}
      {actions.includes('reopen') ? <Button disabled={state.busy} onClick={() => { void onReopen(); }}>Reopen</Button> : null}
      {actions.includes('delete') ? <Button variant="danger" disabled={state.busy} onClick={() => onAsk('delete')}>Delete draft</Button> : null}
    </div>
    {state.notice ? <ActionNoticeView draftId={draftId} notice={state.notice} /> : null}
    <ConfirmDialog open={state.asking !== null} busy={state.busy} destructive={deleting} title={deleting ? 'Delete this draft?' : 'Propose this draft?'}
      confirmLabel={deleting ? 'Delete draft' : 'Propose'} target={{ label: 'Policy draft', name: title, id: draftId }}
      onConfirm={() => { void onConfirm(); }} onCancel={onCancel} />
  </>;
}

/**
 * Test, Propose, Reopen and Delete for one draft. Each intended write holds one Idempotency-Key until it is answered;
 * Propose files a change request, so it is sent once per click and a second click replays the same key.
 */
export function DraftActions(props: DraftActionsProps) {
  const { draftId } = props;
  const router = useRouter();
  const [state, setState] = useState<ActionsState>(INITIAL_ACTIONS);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  function settle(notice: ActionNotice) {
    const { result } = notice;
    setState(current => ({ ...current, asking: null, busy: false, notice }));
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered write replays its key; any answer starts the next write with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
    if (notice.action === 'delete' && result.kind === 'done') return router.push(POLICIES_PATH);
    if (result.kind !== 'failed' && result.kind !== 'refused') router.refresh();
  }
  async function onTest() {
    if (state.busy) return;
    const runId = state.runId.trim();
    if (runId !== '' && !isUuid(runId)) return setState(current => ({ ...current, runIdProblem: true }));
    setState(current => ({ ...current, busy: true, runIdProblem: false, notice: null }));
    const result = await testDraft(draftId, runId === '' ? undefined : runId, keys.keep({ action: 'test', draftId, runId }));
    settle({ action: 'test', result });
  }
  async function onReopen() {
    if (state.busy) return;
    setState(current => ({ ...current, busy: true, notice: null }));
    settle({ action: 'reopen', result: await reopenDraft(draftId, keys.keep({ action: 'reopen', draftId })) });
  }
  async function onConfirm() {
    const action = state.asking;
    if (state.busy || action === null) return;
    setState(current => ({ ...current, busy: true, notice: null }));
    const key = keys.keep({ action, draftId });
    if (action === 'propose') settle({ action, result: await proposeDraft(draftId, key) });
    else settle({ action, result: await deleteDraft(draftId, key) });
  }
  return <DraftActionsView {...props} state={state} onRunId={runId => setState(current => ({ ...current, runId }))} onTest={onTest}
    onAsk={action => setState(current => (current.busy ? current : { ...current, asking: action, notice: null }))} onReopen={onReopen}
    onConfirm={onConfirm} onCancel={() => setState(current => (current.busy ? current : { ...current, asking: null }))} />;
}
