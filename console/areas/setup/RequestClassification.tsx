'use client';

import { type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { textOf } from './roles';
import { REVERSIBILITY_TEXT, RISK_TEXT } from './setup-labels';
import { FailedNotice } from './ToolFields';
import {
  APPROVALS_OFF_TEXT, ASK_TEXT, CLASSIFY_CAPABILITY, type ClassifiedVersion, MAKER_REFUSED_TEXT, NOT_PENDING_TEXT, OPEN_CLASS_TEXT, REQUEST_TITLE,
  SENT_TEXT, type SendResult, UNCHECKED_TEXT, classificationBody, requestClassification, requestHref, signedOut, unanswered, versionHref, waitingText,
} from './tools';

/** What became of a filed request. `staleText` says what a refused one means on this form. */
export function SendNotice({ result, staleText, retryHref }: { result: SendResult; staleText: string; retryHref: string }): ReactElement {
  switch (result.kind) {
    case 'sent': return <Toast tone="success" title={SENT_TEXT}><a href={requestHref(result.id)}>View the change request</a></Toast>;
    case 'stale': return <Toast tone="error" title={staleText} />;
    case 'maker_refused': return <Toast tone="error" title={MAKER_REFUSED_TEXT} />;
    case 'off': return <Toast tone="error" title={APPROVALS_OFF_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={CLASSIFY_CAPABILITY} retryHref={retryHref} />;
  }
}

/** A pending request as the page read it: its ID, null for none, or undefined when the page could not tell. */
export type OpenRequest = string | null | undefined;
export type RequestClassificationProps = {
  version: ClassifiedVersion; waiting: boolean; pinned: boolean; offered: boolean; approvalsOn: boolean; open: OpenRequest;
};

/**
 * What a waiting version means and, for a person who may ask, the request to approve its class. The page always renders
 * it, so the answer to a request stays on screen through the refresh.
 */
export function RequestClassification({ version, waiting, pinned, offered, approvalsOn, open }: RequestClassificationProps): ReactElement | null {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SendResult | null>(null);
  const href = versionHref(version.name, version.ordinal);

  async function onConfirm() {
    if (busy || !asking) return;
    const body = classificationBody(version);
    setBusy(true);
    const answer = await requestClassification(body, keys.keep(body));
    setBusy(false);
    setAsking(false);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind === 'sent' || answer.kind === 'stale') router.refresh();
  }

  if (!waiting) return result?.kind === 'stale' ? <SendNotice result={result} staleText={NOT_PENDING_TEXT} retryHref={href} /> : null;
  const sent = result?.kind === 'sent';
  const canAsk = offered && approvalsOn && !sent && typeof open !== 'string';
  // A request that waits is the news: the failure of this one is then not shown.
  const hidden = result?.kind === 'failed' && typeof open === 'string';
  const risk = textOf(RISK_TEXT, version.base_risk, version.base_risk).toLowerCase();
  const reversibility = textOf(REVERSIBILITY_TEXT, version.reversibility, version.reversibility).toLowerCase();
  return <>
    <p>{waitingText(pinned)}</p>
    {!sent && typeof open === 'string' ? <p>{OPEN_CLASS_TEXT} <a href={requestHref(open)}>View the change request</a></p> : null}
    {!approvalsOn ? <p>{APPROVALS_OFF_TEXT}</p> : null}
    {approvalsOn && !offered && typeof open !== 'string' ? <p>{ASK_TEXT}</p> : null}
    {canAsk && open === undefined ? <p className="ag-home-muted">{UNCHECKED_TEXT}</p> : null}
    {canAsk ? <Button variant="primary" disabled={busy} onClick={() => { setResult(null); setAsking(true); }}>Request approval</Button> : null}
    <ConfirmDialog open={asking} title={REQUEST_TITLE} confirmLabel="Request approval" busy={busy}
      target={{ label: 'Class', name: `${risk} risk and ${reversibility}, for ${version.name} version ${version.ordinal}` }}
      onConfirm={() => void onConfirm()} onCancel={() => setAsking(false)} />
    {result && !hidden ? <SendNotice result={result} staleText={NOT_PENDING_TEXT} retryHref={href} /> : null}
  </>;
}
