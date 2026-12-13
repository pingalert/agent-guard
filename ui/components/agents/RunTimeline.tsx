/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// one run as a single sequence of governed events. The server page renders the first
// read; while the run is "running" this refreshes it every 15 s (paused while the tab is hidden,
// stopped once the run ends) for at most ten minutes, then waits for the Refresh button: every
// timeline read appends an audit row on the server, so an open tab must not read without bound.
// A failed refresh keeps what is shown and says so.
import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { Badge, StateBadge } from '../ui/Badge';
import { Panel } from '../ui/PageHeader';
import { Alert, EmptyState } from '../ui/States';
import {
  fetchTimeline, formatMicros, formatSpan, KIND_LABELS, offsetLabel, outcomeTone, reasonWords, shortBundle, utcSeconds,
  type Timeline, type TimelineEvent,
} from '../../lib/api/runs';

const POLL_MS = 15000;
const MAX_POLLS = 40; // ten minutes of automatic refreshes

export function RunTimeline({ initial }: { initial: Timeline }) {
  const [timeline, setTimeline] = useState<Timeline>(initial);
  const [deniedOnly, setDeniedOnly] = useState(false);
  const [stale, setStale] = useState(false);
  const [polls, setPolls] = useState(0);
  const runId = initial.run.id;
  const running = timeline.run.state === 'running';

  const refresh = useCallback(async () => {
    const result = await fetchTimeline(runId);
    if (result.status === 'ok') { setTimeline(result.value); setStale(false); } else setStale(true);
  }, [runId]);

  useEffect(() => {
    if (!running) return;
    if (polls >= MAX_POLLS) return;
    const tick = () => { if (document.visibilityState === 'visible') { setPolls((n) => n + 1); void refresh(); } };
    const timer = setInterval(tick, POLL_MS);
    return () => clearInterval(timer);
  }, [running, refresh, polls >= MAX_POLLS]);
  const paused = running && polls >= MAX_POLLS;

  const { run, totals } = timeline;
  const events = deniedOnly ? timeline.events.filter((e) => e.outcome === 'denied' || e.outcome === 'failed') : timeline.events;
  const duration = run.ended_at ? formatSpan(Date.parse(run.ended_at) - Date.parse(run.started_at)) : null;

  return <div className="stack">
    <Panel title="Run" data-testid="run-header">
      <dl className="meta-list">
        <Item label="Agent">{run.agent_name || <span className="muted">unnamed agent</span>}</Item>
        <Item label="Version">{run.agent_version_ordinal !== null ? `version ${run.agent_version_ordinal}` : '—'}</Item>
        <Item label="Purpose"><span className="mono">{run.purpose || '—'}</span></Item>
        <Item label="Environment"><span className="mono">{run.environment || '—'}</span></Item>
        <Item label="State"><span className="button-row"><StateBadge state={run.state} />{run.attached ? <Badge tone="info">attached</Badge> : null}</span></Item>
        <Item label="Started"><span className="mono">{utcSeconds(run.started_at)}</span></Item>
        <Item label="Ended"><span className="mono">{run.ended_at ? utcSeconds(run.ended_at) : running ? 'still running' : '—'}</span>{duration ? <span className="cell-sub">took {duration}</span> : null}</Item>
        <Item label="Run id"><code title={run.id}>{run.id}</code></Item>
      </dl>
    </Panel>

    <Panel title="Totals" data-testid="run-totals">
      <dl className="meta-list">
        <Item label="Tool calls">{totals.tool_calls}</Item>
        <Item label="Allowed">{totals.allowed}</Item>
        <Item label="Denied">{totals.denied}</Item>
        <Item label="Approvals">{totals.approvals}</Item>
        <Item label="Model calls">{totals.model_calls}</Item>
        <Item label="Total cost"><span title={`${totals.cost_micros} micros`}>{formatMicros(totals.cost_micros)}</span></Item>
      </dl>
    </Panel>

    <Panel title="Timeline" description={running ? (paused ? 'This run is still going; automatic refresh has paused.' : 'This run is still going; the timeline refreshes every 15 seconds.') : undefined}
      actions={<>{running ? <button type="button" className="btn btn-secondary" onClick={() => { setPolls(0); void refresh(); }} data-testid="timeline-refresh">Refresh</button> : null}<label className="choice"><input type="checkbox" checked={deniedOnly} onChange={(event) => setDeniedOnly(event.target.checked)} data-testid="denied-only" /> Denied only</label></>}>
      {timeline.truncated ? <Alert tone="warning" data-testid="timeline-truncated">This timeline is truncated: only the first events of the run are shown.</Alert> : null}
      {stale ? <Alert tone="neutral" data-testid="timeline-stale">The latest refresh failed. Showing the last events received.</Alert> : null}
      {events.length === 0
        ? <EmptyState title={deniedOnly ? 'No denied events' : 'No events yet'}>{deniedOnly ? 'Nothing in this run was denied or failed.' : 'Events appear here as the run makes governed calls.'}</EmptyState>
        : <ol className="timeline" data-testid="run-timeline">
          {events.map((event) => <EventRow key={event.id} event={event} startedAt={run.started_at} />)}
        </ol>}
    </Panel>
  </div>;
}

function Item({ label, children }: { label: string; children: React.ReactNode }) {
  return <><dt>{label}</dt><dd>{children}</dd></>;
}

const KIND_GLYPH: Readonly<Record<string, string>> = {
  'run.started': '▶', 'run.ended': '■', 'tool.invoke': '⚙', 'tool.execute': '⚙', 'model.complete': '✦',
  'approval.requested': '✋', 'approval.decided': '✔', 'approval.resumed': '↻', 'kill.engaged': '⛔', 'kill.reenabled': '⏻',
};

function EventRow({ event, startedAt }: { event: TimelineEvent; startedAt: string }) {
  const label = KIND_LABELS[event.kind] ?? event.kind;
  const what = event.capability ?? event.model;
  const words = event.reason ? reasonWords(event.reason) : null;
  // The layout is the .timeline-event class in app/globals.css: the CSP drops inline style attributes.
  return <li className="timeline-event" data-kind={event.kind} data-outcome={event.outcome ?? undefined}>
    <div className="button-row">
      <span className="mono muted" title={utcSeconds(event.at)}>{offsetLabel(startedAt, event.at)}</span>
      <Badge tone="neutral" title={event.kind}><span aria-hidden="true">{KIND_GLYPH[event.kind] ?? '•'}</span> {label}</Badge>
      {what ? <span className="mono">{what}{event.tool_version !== null && event.capability ? ` v${event.tool_version}` : ''}</span> : null}
      {event.outcome ? <Badge tone={outcomeTone(event.outcome)}>{event.outcome}</Badge> : null}
      {event.risk_score !== null ? <span className="muted">risk {event.risk_score}</span> : null}
      {event.cost_micros !== null ? <span className="muted" title={`${event.cost_micros} micros`}>{formatMicros(event.cost_micros)}</span> : null}
    </div>
    {event.reason ? <div>{words ? <>{words} <code className="muted">{event.reason}</code></> : <code>{event.reason}</code>}</div> : null}
    <div className="button-row cell-sub">
      {event.policy_bundle ? <span>policy <Copyable value={event.policy_bundle} shown={shortBundle(event.policy_bundle)} /></span> : null}
      {event.approval_id ? <span>approval <Link href="/approvals/inbox" title={event.approval_id}><code>{event.approval_id}</code></Link></span> : null}
      {event.kill_id ? <span>kill <Link href={`/operator/kill?kill=${event.kill_id}`} title={event.kill_id}><code>{event.kill_id}</code></Link></span> : null}
    </div>
  </li>;
}

/** A shortened value with the full value on hover and a copy button. */
function Copyable({ value, shown }: { value: string; shown: string }) {
  const [copied, setCopied] = useState(false);
  return <>
    <code title={value}>{shown}</code>{' '}
    <button type="button" className="btn btn-secondary btn-sm" aria-label={`Copy ${value}`} onClick={() => {
      void navigator.clipboard?.writeText(value).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); }, () => undefined);
    }}>{copied ? 'Copied' : 'Copy'}</button>
  </>;
}
