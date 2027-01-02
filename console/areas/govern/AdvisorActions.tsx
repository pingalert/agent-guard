'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, ConfirmDialog, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  ADVISOR_PATH, ADVISOR_REASON_TEXT, CONVERTED_TEXT, type ConvertResult, DISMISS_PROBLEM_TEXT, DISMISSED_TEXT, type DismissResult,
  DRAFT_CAPABILITY, type RunResult, THROTTLED_TEXT, advisorHref, convertProposal, dismissProposal, draftHref, ranText, runAdvisorNow,
} from './advisor';

export type AdvisorAction = 'convert' | 'dismiss';
export type AdvisorNotice = ConvertResult | DismissResult;
export type AdvisorState = { asking: AdvisorAction | null; busy: boolean; notice: AdvisorNotice | null };
export const INITIAL_ADVISOR: AdvisorState = { asking: null, busy: false, notice: null };
/** `open`: whether the suggestion is still open; the buttons show only while it is. */
export type AdvisorActionsProps = { id: string; title: string; convertible: boolean; open: boolean };

/** A convert or dismiss answer as fixed copy, never the API's message. */
export function AdvisorNoticeView({ id, notice }: { id: string; notice: AdvisorNotice }) {
  switch (notice.kind) {
    case 'converted': return <Toast tone="success" title={CONVERTED_TEXT}><a href={draftHref(notice.draftId)}>Open the draft</a></Toast>;
    case 'dismissed': return <Toast tone="success" title={DISMISSED_TEXT} />;
    case 'invalid': return <Toast tone="error" title={DISMISS_PROBLEM_TEXT} />;
    case 'refused': return <Toast tone="error" title={ADVISOR_REASON_TEXT[notice.reason]}><a href={advisorHref(id)}>Reload</a></Toast>;
    case 'failed':
      if (notice.outcome.kind === 'unauthenticated') return null;
      return <OutcomeState outcome={notice.outcome} capability={DRAFT_CAPABILITY} retryHref={advisorHref(id)} />;
  }
}

export function AdvisorActionsView({ id, title, convertible, open, state, onAsk, onConfirm, onCancel }: AdvisorActionsProps & {
  state: AdvisorState; onAsk: (action: AdvisorAction) => void; onConfirm: (reason: string | undefined) => Promise<void>; onCancel: () => void;
}) {
  // A suggestion closed elsewhere closes the dialog too.
  const asking = open ? state.asking : null;
  return <>
    {open ? <div className="ag-detail-actions">
      {convertible ? <Button variant="primary" disabled={state.busy} onClick={() => onAsk('convert')}>Add to policy draft</Button> : null}
      <Button variant="danger" disabled={state.busy} onClick={() => onAsk('dismiss')}>Dismiss</Button>
    </div> : null}
    {state.notice ? <AdvisorNoticeView id={id} notice={state.notice} /> : null}
    <ConfirmDialog open={asking !== null} busy={state.busy} destructive={asking === 'dismiss'}
      title={asking === 'dismiss' ? 'Dismiss this suggestion?' : 'Add this suggestion to the policy draft?'}
      confirmLabel={asking === 'dismiss' ? 'Dismiss' : 'Add to draft'} reason={asking === 'dismiss' ? 'required' : 'none'}
      target={{ label: 'Suggestion', name: title, id }} onConfirm={reason => { void onConfirm(reason); }} onCancel={onCancel} />
  </>;
}

/**
 * Add to policy draft and Dismiss for one proposal, shown while it is open. Each holds one key per intended write until it
 * is answered. It stays mounted once the proposal is no longer open, so the answer that closed it stays on screen.
 */
export function AdvisorActions(props: AdvisorActionsProps) {
  const { id } = props;
  const router = useRouter();
  const [state, setState] = useState<AdvisorState>(INITIAL_ADVISOR);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  function onAsk(action: AdvisorAction) {
    if (state.busy) return;
    setState(current => ({ ...current, asking: action, notice: null }));
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: null }));
  }
  async function confirm(reason: string | undefined) {
    const action = state.asking;
    if (state.busy || action === null) return;
    setState(current => ({ ...current, busy: true }));
    const notice = action === 'convert'
      ? await convertProposal(id, keys.keep({ id, action }))
      : await dismissProposal(id, reason ?? '', keys.keep({ id, action, reason: reason ?? '' }));
    setState({ asking: null, busy: false, notice });
    if (notice.kind === 'failed' && notice.outcome.kind === 'unauthenticated') return goToSignIn();
    if (!(notice.kind === 'failed' && notice.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
    if (notice.kind === 'converted' || notice.kind === 'dismissed') router.refresh();
  }
  return <AdvisorActionsView {...props} state={state} onAsk={onAsk} onConfirm={confirm} onCancel={onCancel} />;
}

/** A run's answer as fixed copy. */
export function RunNotice({ result }: { result: RunResult }) {
  switch (result.kind) {
    case 'ran': return <Toast tone="success" title={ranText(result)} />;
    case 'throttled': return <Toast tone="info" title={THROTTLED_TEXT} />;
    case 'failed':
      if (result.outcome.kind === 'unauthenticated') return null;
      return <OutcomeState outcome={result.outcome} capability={DRAFT_CAPABILITY} retryHref={ADVISOR_PATH} />;
  }
}

/** Run now: one run per click, never retried; the list refreshes after a run. */
export function RunAdvisor() {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<RunResult | null>(null);
  async function run() {
    if (busy) return;
    setBusy(true);
    const answer = await runAdvisorNow(crypto.randomUUID());
    setBusy(false);
    setResult(answer);
    if (answer.kind === 'failed' && answer.outcome.kind === 'unauthenticated') return goToSignIn();
    if (answer.kind === 'ran') router.refresh();
  }
  return <>
    <Button disabled={busy} onClick={() => { void run(); }}>Run now</Button>
    {result ? <RunNotice result={result} /> : null}
  </>;
}
