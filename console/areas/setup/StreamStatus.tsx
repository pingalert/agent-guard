'use client';

import { type FormEvent, type ReactElement, type ReactNode, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, CopyableId, type DetailField, DetailPanel, Form, StatusBadge, Timestamp, Toast } from '../../design';
import type { EventStreamView, SubscriptionFormat } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { badgeOf } from '../operate/labels';
import { FailedNotice, TextEntry } from './EventFields';
import {
  EVENT_ID_HINT, EVENT_ID_PROBLEM, GONE_TEXT, HALTED_TEXT, type Problems, RESUMED_TEXT, RESUME_TITLE, REWIND_REFUSED_TEXT, REWIND_TITLE, REWOUND_TEXT, type ResumeResult,
  STREAM_OVERDUE_TEXT, answerText, countText, isId, resumeFrom, signedOut, subscriptionHref, unanswered, valueOf,
} from './events';
import { textOf } from './roles';
import { DELIVERY_REASON_TEXT, STREAM_STATE } from './setup-labels';

export function ResumeNotice({ id, result }: { id: string; result: ResumeResult }): ReactElement {
  switch (result.kind) {
    case 'resumed': return <Toast tone="success" title={result.rewound ? REWOUND_TEXT : RESUMED_TEXT} />;
    case 'refused': return <Toast tone="error" title={REWIND_REFUSED_TEXT} />;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} retryHref={subscriptionHref(id)} />;
  }
}

/** The facts of a stream. A halted one says why first; a deleted subscription's stream has stopped, whatever its own state. */
function facts(stream: EventStreamView, active: boolean): DetailField[] {
  const halted = stream.state === 'halted';
  const waiting = stream.next_event_id !== undefined && stream.oldest_pending_at !== undefined;
  return [
    { label: 'State', value: active ? <StatusBadge {...badgeOf(STREAM_STATE, stream.state)} /> : <StatusBadge status="denied" label="Stopped" /> },
    ...(stream.reason === '' ? [] : [{ label: halted ? 'Why it stopped' : 'Last problem', value: textOf(DELIVERY_REASON_TEXT, stream.reason, stream.reason) }]),
    ...(stream.halted_at === undefined ? [] : [{ label: 'Halted', value: <Timestamp value={stream.halted_at} /> }]),
    { label: 'Last answer', value: answerText(stream.last_status) },
    { label: 'First event not yet sent', value: waiting
      ? <>Recorded <Timestamp value={stream.oldest_pending_at!} /> <CopyableId value={stream.next_event_id!} label="audit event ID" /></> : 'None: every event has been sent' },
    ...(waiting && stream.attempts > 0 ? [{ label: 'Attempts at its batch', value: stream.attempts }] : []),
    // A stream that has sent everything keeps an old attempt time, which would read as overdue.
    ...(waiting && active && !halted && stream.next_attempt_at !== undefined ? [{ label: 'Next attempt', value: <>Due <Timestamp value={stream.next_attempt_at} /></> }] : []),
    { label: 'Events sent', value: `${countText(stream.events_delivered)} in ${countText(stream.batches_delivered)} ${stream.batches_delivered === 1 ? 'batch' : 'batches'}` },
    { label: 'Position in the audit trail', value: `${countText(stream.cursor_sequence)}, from ${countText(stream.start_sequence)}` },
  ];
}

/**
 * The state of an audit stream, with Resume and Rewind. `stream` is null when it could not be read: the children then stand
 * in its place. The page renders it whatever the state, so the answer to a resume stays through the refresh.
 */
export function StreamStatus({ id, format, stream, active, canManage, children }: {
  id: string; format: SubscriptionFormat; stream: EventStreamView | null; active: boolean; canManage: boolean; children?: ReactNode;
}): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [asked, setAsked] = useState<{ event: string | null } | null>(null);
  const [problems, setProblems] = useState<Problems>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ResumeResult | null>(null);

  function ask(event: string | null) {
    setResult(null);
    setAsked({ event });
  }

  function onRewind(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const named = valueOf(event.currentTarget, 'from_event');
    setProblems(isId(named) ? {} : { from_event: EVENT_ID_PROBLEM });
    if (isId(named)) ask(named);
  }

  async function onConfirm() {
    if (busy || asked === null) return;
    setBusy(true);
    const answer = await resumeFrom(id, asked.event, keys.keep({ id, from_event: asked.event }));
    setBusy(false);
    setAsked(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind === 'resumed' || answer.kind === 'gone') router.refresh();
  }

  const halted = active && stream?.state === 'halted';
  const rewinding = asked !== null && asked.event !== null;
  return (
    <div className="ag-event-group">
      {result ? <ResumeNotice id={id} result={result} /> : null}
      {stream === null ? children : <DetailPanel title="Stream" fields={facts(stream, active)}>
        {halted ? <p>{HALTED_TEXT}</p> : active && stream.next_event_id !== undefined ? <p>{STREAM_OVERDUE_TEXT}</p> : null}
        {halted && canManage ? <Button variant="primary" disabled={busy} onClick={() => ask(null)}>Resume</Button> : null}
      </DetailPanel>}
      {stream !== null && active && canManage ? <DetailPanel title="Rewind" fields={[]}>
        <p>Use this when the receiver has lost events. It gets them a second time.</p>
        <Form label="Rewind the stream" submitLabel="Rewind" busy={busy} fields={problems} onSubmit={onRewind}>
          <TextEntry label="Audit event ID" name="from_event" hint={EVENT_ID_HINT[format]} problems={problems} />
        </Form>
      </DetailPanel> : null}
      <ConfirmDialog open={asked !== null} title={rewinding ? REWIND_TITLE : RESUME_TITLE} confirmLabel={rewinding ? 'Rewind' : 'Resume'} busy={busy}
        target={rewinding ? { label: 'From', name: 'audit event', id: asked.event! } : { label: 'Continue', name: 'from where it stopped' }}
        onConfirm={() => void onConfirm()} onCancel={() => setAsked(null)} />
    </div>
  );
}
