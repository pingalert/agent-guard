'use client';

import type { ReactNode } from 'react';
import { useState } from 'react';
import { CopyableId, DataTable, type DetailField, DetailPanel, EmptyState, StatusBadge, Timestamp, Toast } from '../../design';
import type { TimelineEvent, TimelineView } from '../../lib/api/calls';
import { useLiveData } from '../../lib/session/live';
import { refreshRun } from './actions-runs';
import { RUN_STATE, badgeOf } from './labels';
import { RunActions } from './RunActions';
import {
  KIND_FILTER_TEXT, TIMELINE_KINDS, TRUNCATED_TEXT, costText, eventBadge, kindText, runActions, runHref, timelineHref, timelineView,
} from './runs';

/** Which linked pages this person can open, as the rail's gates say. */
export type RunLinks = { agent: boolean; approval: boolean; kill: boolean };
export type RunLiveProps = {
  initial: TimelineView; query: string; capabilities: readonly string[]; recordedLabels: readonly string[]; links: RunLinks;
};

function related(event: TimelineEvent, links: RunLinks): ReactNode {
  if (event.approval_id) {
    return links.approval ? <a href={`/operate/approvals/${encodeURIComponent(event.approval_id)}`}>Approval</a>
      : <CopyableId value={event.approval_id} label="approval ID" />;
  }
  if (event.kill_id) {
    return links.kill ? <a href={`/operate/kills/${encodeURIComponent(event.kill_id)}`}>Kill</a>
      : <CopyableId value={event.kill_id} label="kill ID" />;
  }
  return '';
}

/** The run, its totals and one page of its timeline, as the latest read has them. */
export function RunDetailView({ data, query, capabilities, recordedLabels, links }: Omit<RunLiveProps, 'initial'> & { data: TimelineView }) {
  const { run, totals } = data;
  const may = (capability: string) => capabilities.includes(capability);
  const params = new URLSearchParams(query);
  const view = timelineView(data.events, params);
  const kind = view.invalid ? '' : params.get('kind') ?? '';
  const actions = runActions({ capabilities }, run);
  const fields: DetailField[] = [
    { label: 'Agent', value: links.agent ? <a href={`/operate/agents/${encodeURIComponent(run.agent_id)}`}>{run.agent_name}</a> : run.agent_name },
    { label: 'Version', value: String(run.agent_version_ordinal) },
    { label: 'Purpose', value: run.purpose },
    { label: 'Environment', value: run.environment },
    { label: 'State', value: <StatusBadge {...badgeOf(RUN_STATE, run.state)} /> },
    { label: 'Started', value: <Timestamp value={run.started_at} /> },
    { label: 'Ended', value: run.ended_at ? <Timestamp value={run.ended_at} /> : 'Not yet' },
    { label: 'Attached', value: run.attached ? 'Yes' : 'No' },
  ];
  const counted: DetailField[] = [
    { label: 'Tool calls', value: String(totals.tool_calls) },
    { label: 'Allowed', value: String(totals.allowed) },
    { label: 'Denied', value: String(totals.denied) },
    { label: 'Approvals', value: String(totals.approvals) },
    { label: 'Model calls', value: String(totals.model_calls) },
    { label: 'Model cost', value: costText(totals.cost_micros) },
  ];
  return <>
    <DetailPanel title={run.agent_name} subtitle={<CopyableId value={run.id} label="run ID" />} fields={fields}>
      {/* Mounted for anyone who may write, so a write's notice outlives the refresh that ends its controls. */}
      {may('agent.manage') || may('kill.engage') ? <RunActions run={run} actions={actions} recordedLabels={recordedLabels} /> : null}
    </DetailPanel>
    <DetailPanel title="Totals" subtitle="Every recorded call of this run." fields={counted} />
    <h2>Timeline</h2>
    {data.truncated ? <Toast tone="info" title={TRUNCATED_TEXT} /> : null}
    <DataTable caption="Timeline" basePath={runHref(run.id)} page={{ filters: kind ? { kind } : {}, invalid: view.invalid }}
      rows={view.rows} rowKey={event => event.id} empty={<EmptyState title="No events recorded" />}
      filters={[{ key: 'kind', label: 'Kind', options: TIMELINE_KINDS.kind.map(value => ({ value, label: KIND_FILTER_TEXT[value] })) }]}
      columns={[
        { key: 'at', header: 'Time', cell: event => <Timestamp value={event.at} /> },
        { key: 'kind', header: 'Kind', cell: event => kindText(event.kind) },
        { key: 'outcome', header: 'Outcome', cell: event => <StatusBadge {...eventBadge(event.kind, event.outcome)} /> },
        { key: 'capability', header: 'Capability', cell: event => event.capability ?? '' },
        { key: 'reason', header: 'Reason', wrap: true, cell: event => event.reason ?? '' },
        { key: 'risk', header: 'Risk score', numeric: true, cell: event => (event.risk_score === null ? '' : String(event.risk_score)) },
        { key: 'related', header: 'Related', cell: event => related(event, links) },
        { key: 'request', header: 'Request ID', cell: event => (event.request_id ? <CopyableId value={event.request_id} label="request ID" /> : '') },
      ]} />
    {!view.invalid && view.pages > 1 ? <nav className="ag-table-pager" aria-label="Timeline pages">
      <span>{`Page ${view.page} of ${view.pages}`}</span>
      {view.page > 1 ? <a className="ag-table-page" href={timelineHref(run.id, kind, view.page - 1)}>Previous page</a> : null}
      {view.page < view.pages ? <a className="ag-table-page" rel="next" href={timelineHref(run.id, kind, view.page + 1)}>Next page</a> : null}
    </nav> : null}
  </>;
}

/** Polls the timeline passively every 10 s while the run is running; the page and kind in the address stay put. */
export function RunLive({ initial, query, capabilities, recordedLabels, links }: RunLiveProps) {
  const [running, setRunning] = useState(initial.run.state === 'running');
  const data = useLiveData(initial, async () => {
    const read = await refreshRun(initial.run.id);
    if (read.kind === 'failed') throw new Error('The run could not be read.');
    return read.kind === 'ok' ? read.timeline : null;
  }, { active: running });
  if ((data.run.state === 'running') !== running) setRunning(data.run.state === 'running');
  return <RunDetailView data={data} query={query} capabilities={capabilities} recordedLabels={recordedLabels} links={links} />;
}
