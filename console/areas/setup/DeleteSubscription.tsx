'use client';

import { type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, DetailPanel, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { FailedNotice } from './EventFields';
import { DELETED_TEXT, DELETE_TITLE, type DeleteResult, EVENTS_PATH, GONE_TEXT, removeSubscription, signedOut, subscriptionHref, unanswered } from './events';

export function DeleteNotice({ id, result }: { id: string; result: DeleteResult }): ReactElement {
  switch (result.kind) {
    case 'deleted': return <Toast tone="success" title={DELETED_TEXT}><a href={EVENTS_PATH}>All event subscriptions</a></Toast>;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} retryHref={subscriptionHref(id)} />;
  }
}

/** Deletes the subscription. The page renders it whatever the state, so its notice stays once the refresh shows the deleted record. */
export function DeleteSubscription({ id, address, active }: { id: string; address: string; active: boolean }): ReactElement | null {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<DeleteResult | null>(null);

  async function onConfirm() {
    if (busy || !asking) return;
    setBusy(true);
    const answer = await removeSubscription(id, keys.keep({ id }));
    setBusy(false);
    setAsking(false);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind !== 'failed') router.refresh();
  }

  // A failure says nothing true once the subscription is deleted.
  const notice = result && (active || result.kind !== 'failed') ? <DeleteNotice id={id} result={result} /> : null;
  if (!active || result?.kind === 'deleted') return notice === null ? null : <div className="ag-event-group">{notice}</div>;
  return (
    <DetailPanel title="Delete this subscription" fields={[]}>
      <div className="ag-event-group">
        <p>Deliveries that are still waiting are not sent. The record and its log are kept.</p>
        <Button variant="danger" disabled={busy} onClick={() => { setResult(null); setAsking(true); }}>Delete subscription</Button>
        <ConfirmDialog open={asking} title={DELETE_TITLE} confirmLabel="Delete subscription" destructive busy={busy} target={{ label: 'Address', name: address }}
          onConfirm={() => void onConfirm()} onCancel={() => setAsking(false)} />
        {notice}
      </div>
    </DetailPanel>
  );
}
