'use client';

import { type ReactElement, type ReactNode, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, type Column, ConfirmDialog, DataTable, EmptyState, type PageState, StatusBadge, Timestamp, Toast } from '../../design';
import type { EventDeliveryView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { badgeOf } from '../operate/labels';
import { FailedNotice } from './EventFields';
import {
  GONE_TEXT, NO_DELIVERIES_TEXT, OVERDUE_TEXT, REPLAY_TITLE, type ReplayResult, STATE_FILTER_TEXT, answerText, replayFrom, replayedText, signedOut, subscriptionHref,
  unanswered,
} from './events';
import { textOf } from './roles';
import { DELIVERY_REASON_TEXT, DELIVERY_STATE } from './setup-labels';

export function ReplayNotice({ id, result }: { id: string; result: ReplayResult }): ReactElement {
  switch (result.kind) {
    case 'queued': return <Toast tone={result.count === 0 ? 'info' : 'success'} title={replayedText(result.count)} />;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} retryHref={subscriptionHref(id)} />;
  }
}

/** Whether a replay can start here: at a first delivery that was delivered or has failed. */
export const replayable = (row: EventDeliveryView): boolean => row.state !== 'pending' && row.replay_of === undefined;

function emptyLog(page: PageState): ReactElement {
  if (page.cursor !== undefined) return <EmptyState title="No more deliveries" />;
  if (page.filters.state !== undefined) return <EmptyState title="No deliveries in this state" />;
  return <EmptyState title="No deliveries yet"><p>{NO_DELIVERIES_TEXT}</p></EmptyState>;
}

/**
 * The delivery log and Replay. `rows` is null when the log could not be read: the children then stand in its place, and the
 * answer to a replay stays above them.
 */
export function Deliveries({ id, rows, page, nextCursor, canReplay, children }: {
  id: string; rows: readonly EventDeliveryView[] | null; page: PageState; nextCursor: string | null; canReplay: boolean; children?: ReactNode;
}): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [asked, setAsked] = useState<{ delivery: string; type: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ReplayResult | null>(null);

  async function onConfirm() {
    if (busy || asked === null) return;
    setBusy(true);
    const answer = await replayFrom(id, asked.delivery, keys.keep({ id, from_cursor: asked.delivery }));
    setBusy(false);
    setAsked(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind !== 'failed') router.refresh();
  }

  const columns: Column<EventDeliveryView>[] = [
    { key: 'created', header: 'Created', cell: row => <Timestamp value={row.created_at} /> },
    { key: 'type', header: 'Event type', wrap: true, cell: row => <>{row.event_type}{row.replay_of === undefined ? null : ' (replay)'}</> },
    { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(DELIVERY_STATE, row.state)} /> },
    { key: 'reason', header: 'Problem', wrap: true, cell: row => (row.reason === '' ? 'None' : textOf(DELIVERY_REASON_TEXT, row.reason, row.reason)) },
    { key: 'answer', header: 'Last answer', cell: row => answerText(row.last_status) },
    { key: 'attempts', header: 'Attempts', numeric: true, cell: row => row.attempts },
    { key: 'settled', header: 'Settled', cell: row => (row.settled_at !== undefined ? <Timestamp value={row.settled_at} />
      : row.next_attempt_at !== undefined ? <>Not yet, due <Timestamp value={row.next_attempt_at} /></> : 'Not yet') },
    ...(canReplay ? [{ key: 'replay', header: 'Replay', cell: (row: EventDeliveryView) => (replayable(row)
      ? <Button disabled={busy} onClick={() => { setResult(null); setAsked({ delivery: row.id, type: row.event_type }); }}>Replay from here</Button> : null) }] : []),
  ];
  return (
    <div className="ag-event-group">
      {result ? <ReplayNotice id={id} result={result} /> : null}
      {rows === null ? children : <>
        <DataTable caption="Deliveries, newest first" basePath={subscriptionHref(id)} columns={columns} rows={rows} rowKey={row => row.id} page={page} nextCursor={nextCursor}
          filters={[{ key: 'state', label: 'State', options: Object.entries(DELIVERY_STATE).map(([value, badge]) => ({ value, label: badge.label })) }]} empty={emptyLog(page)} />
        <p className="ag-home-muted">{page.filters.state === undefined ? OVERDUE_TEXT : STATE_FILTER_TEXT}</p>
      </>}
      <ConfirmDialog open={asked !== null} title={REPLAY_TITLE} confirmLabel="Replay from here" busy={busy} target={{ label: 'From', name: asked?.type ?? '', id: asked?.delivery }}
        onConfirm={() => void onConfirm()} onCancel={() => setAsked(null)} />
    </div>
  );
}
