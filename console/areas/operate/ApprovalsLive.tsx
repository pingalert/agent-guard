'use client';

import { type ReactElement, type ReactNode, useState } from 'react';
import { CopyableId, DataTable, type DetailField, DetailPanel, EmptyState, StatusBadge, Timestamp, Toast } from '../../design';
import { useLiveData } from '../../lib/session/live';
import type { EffectiveAction } from '../account/account';
import { refreshApproval, refreshInbox } from './actions-approvals';
import { ApprovalDecision } from './ApprovalDecision';
import {
  APPROVALS_PATH, type ApprovalState, type HitlView, MORE_DECIDED_TEXT, MORE_PENDING_TEXT, OWN_REQUEST_TEXT, RESUME_TEXT,
  RESUMED_TEXT, TOKEN_TEXT, type Viewer, WILL_NOT_RUN_TEXT, approvalHref, decideMode, liveWhile, shownState,
} from './approvals';
import { APPROVAL_STATE, badgeOf } from './labels';

export type Inbox = { rows: HitlView[]; more: boolean };
/** Which linked pages this person can open, as the rail's gates say. */
export type ApprovalLinks = { agent: boolean; run: boolean };

const page = { filters: {}, invalid: false };
const textOf = (table: Readonly<Record<string, string>>, key: string) => (Object.hasOwn(table, key) ? table[key] : key);

function principal(id: string, principalId: string, you = 'You'): ReactNode {
  return id === principalId ? you : <CopyableId value={id} label="principal ID" />;
}

function stateBadge(view: HitlView, now: Date): ReactElement {
  return <StatusBadge {...badgeOf(APPROVAL_STATE, shownState(view, now))} />;
}

/** One page of the inbox, as the latest read has it. */
export function InboxView({ inbox, state, principalId }: { inbox: Inbox; state: ApprovalState; principalId: string }): ReactElement {
  const now = new Date();
  return <>
    {inbox.more ? <p className="ag-home-muted">{state === 'pending' ? MORE_PENDING_TEXT : MORE_DECIDED_TEXT}</p> : null}
    <DataTable caption="Held calls" basePath={APPROVALS_PATH} page={page} rows={inbox.rows} rowKey={row => row.id}
      empty={<EmptyState title={state === 'pending' ? 'No held calls are waiting' : 'No held calls to show'} />}
      columns={[
        { key: 'state', header: 'State', cell: row => stateBadge(row, now) },
        { key: 'capability', header: 'Capability', cell: row => <a href={approvalHref(row.id)}>{row.capability}</a> },
        { key: 'agent', header: 'Agent', cell: row => row.agent_name ?? 'Unknown agent' },
        { key: 'environment', header: 'Environment', cell: row => row.environment },
        { key: 'risk', header: 'Risk score', numeric: true, cell: row => row.risk_score },
        { key: 'requester', header: 'Requester', cell: row => principal(row.requester_principal_id, principalId, 'Your request') },
        // A decided request waits for nothing and no longer expires.
        ...(state === 'pending' ? [
          { key: 'since', header: 'Waiting since', cell: (row: HitlView) => <Timestamp value={row.created_at} /> },
          { key: 'expires', header: 'Expires', cell: (row: HitlView) => <Timestamp value={row.expires_at} /> },
        ] : []),
      ]} />
  </>;
}

/** The inbox, polled passively every 10 s while the tab is visible. */
export function InboxLive({ initial, state, principalId }: { initial: Inbox; state: ApprovalState; principalId: string }): ReactElement {
  const inbox = useLiveData(initial, async () => {
    const read = await refreshInbox(state);
    if (read.kind === 'failed') throw new Error('The inbox could not be read.');
    return read.kind === 'ok' ? read.data : null;
  });
  return <InboxView inbox={inbox} state={state} principalId={principalId} />;
}

export type ApprovalLiveProps = {
  initial: HitlView; viewer: Viewer; effective: readonly EffectiveAction[] | null; mayDecide: boolean; links: ApprovalLinks;
};

/** The call, its risk and its decision, as the latest read has them. */
export function ApprovalView({ view, viewer, effective, mayDecide, links, resumed }: Omit<ApprovalLiveProps, 'initial'> & {
  view: HitlView; resumed: boolean;
}): ReactElement {
  const now = new Date();
  const own = view.requester_principal_id === viewer.principalId;
  const shown = shownState(view, now);
  const agent = view.agent_name ?? 'Unknown agent';
  const call: DetailField[] = [
    { label: 'State', value: stateBadge(view, now) },
    { label: 'Tool version', value: view.tool_version },
    { label: 'Agent', value: links.agent && view.agent_id ? <a href={`/operate/agents/${encodeURIComponent(view.agent_id)}`}>{agent}</a> : agent },
    { label: 'Run', value: links.run ? <a href={`/operate/runs/${encodeURIComponent(view.agent_run_id)}`}>{view.agent_run_id}</a>
      : <CopyableId value={view.agent_run_id} label="run ID" /> },
    { label: 'Environment', value: view.environment },
    { label: 'Resource', value: <>{view.resource.type} <CopyableId value={view.resource.id} label="resource ID" /></> },
    { label: 'Requester', value: principal(view.requester_principal_id, viewer.principalId) },
  ];
  const open = shown === 'pending';
  const decision: DetailField[] = [
    { label: 'Created', value: <Timestamp value={view.created_at} /> },
    ...(open ? [{ label: 'Expires', value: <Timestamp value={view.expires_at} /> }] : []),
    { label: 'Decided by', value: view.decider_principal_id ? principal(view.decider_principal_id, viewer.principalId) : 'Not decided' },
    { label: 'Decided', value: view.decided_at ? <Timestamp value={view.decided_at} /> : 'Not decided' },
    { label: 'High consequence', value: view.high_consequence === null ? 'Unknown' : view.high_consequence ? 'Yes' : 'No' },
    ...(open ? [{ label: 'Co-approvals still needed', value: view.co_approvals_needed }] : []),
    { label: 'Co-approvers', value: view.co_approver_principal_ids.length === 0 ? 'None'
      : <>{view.co_approver_principal_ids.map(id => <div key={id}>{principal(id, viewer.principalId)}</div>)}</> },
    { label: 'Run state', value: shown === 'denied' || shown === 'expired' ? WILL_NOT_RUN_TEXT : textOf(RESUME_TEXT, view.resume_state) },
    { label: 'Capability token', value: textOf(TOKEN_TEXT, view.token_state) },
  ];
  if (view.resumed_at) decision.push({ label: 'Ran', value: <Timestamp value={view.resumed_at} /> });
  return <>
    <DetailPanel title={view.capability} subtitle={<CopyableId value={view.id} label="approval ID" />} fields={call}>
      {own && shown === 'pending' ? <p className="ag-home-muted">{OWN_REQUEST_TEXT}</p> : null}
    </DetailPanel>
    <DetailPanel title="Decision" fields={decision}>
      {resumed ? <Toast tone="info" title={RESUMED_TEXT}><a href={approvalHref(view.id)}>Reload</a></Toast> : null}
      {mayDecide ? <ApprovalDecision view={view} mode={decideMode(viewer, effective, view, now)} /> : null}
    </DetailPanel>
    <DetailPanel title="Risk" fields={[{ label: 'Risk score', value: `${view.risk_score} / 100` }]}>
      <DataTable caption="Risk breakdown" basePath={approvalHref(view.id)} page={page} rows={view.risk_breakdown} rowKey={row => row.factor}
        empty={<EmptyState title="No risk factors recorded" />} columns={[
          { key: 'factor', header: 'Factor', cell: row => row.factor },
          { key: 'points', header: 'Points', numeric: true, cell: row => row.points },
        ]} />
    </DetailPanel>
  </>;
}

/** Polls the held call passively every 10 s while it waits for a decision, or approved and waiting to run. */
export function ApprovalLive({ initial, ...rest }: ApprovalLiveProps): ReactElement {
  const [live, setLive] = useState(liveWhile(initial, new Date()));
  const view = useLiveData(initial, async () => {
    const read = await refreshApproval(initial.id);
    if (read.kind === 'failed') throw new Error('The held call could not be read.');
    return read.kind === 'ok' ? read.data : null;
  }, { active: live });
  const still = liveWhile(view, new Date());
  if (still !== live) setLive(still);
  const resumed = initial.resume_state === 'waiting' && view.resume_state !== 'waiting';
  return <ApprovalView view={view} resumed={resumed} {...rest} />;
}
