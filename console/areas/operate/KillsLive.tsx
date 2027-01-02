'use client';

import type { ReactNode } from 'react';
import { useState } from 'react';
import { CopyableId, DataTable, type DetailField, DetailPanel, EmptyState, type PageState, StatusBadge, Timestamp } from '../../design';
import { useLiveData } from '../../lib/session/live';
import { ProposeKillRecovery, type RecoveryRequest } from '../govern/ProposeKillRecovery';
import { refreshKill, refreshKills } from './actions-kills';
import { KillRecovery } from './KillRecovery';
import {
  KILL_FILTERS, KILLS_PATH, type KillList, type KillView, POINT_TEXT, RECOVERY_EXECUTOR, killActions, killHref, liveWhile, mttkText, targetText,
} from './kills';
import { COVERAGE_STATUS, KILL_STATUS, SCOPE_TEXT, badgeOf } from './labels';

/** Who the reader is and what the page could name: agent names (only with the Agents gate open) and the organisation. */
export type KillContext = { principalId: string; agents: Readonly<Record<string, string>>; tenant: string };

/** A person as "You", the change-request executor in words, or the ID. */
export function personCell(id: string | null | undefined, principalId: string, none: string): ReactNode {
  if (!id) return none;
  if (id === principalId) return 'You';
  if (id === RECOVERY_EXECUTOR) return 'An approved change request';
  return <CopyableId value={id} label="person ID" />;
}

/** The target: the agent's name when the page could read it, the dotted name of a tool or purpose, the organisation, else the ID. */
export function targetCell(view: Pick<KillView, 'scope' | 'scope_id' | 'agent_id'>, context: KillContext): ReactNode {
  const named = targetText(view, context.agents, context.tenant);
  if (view.scope === 'tool' || view.scope === 'purpose' || view.scope === 'tenant') return named;
  if (named === view.scope_id) return <CopyableId value={view.scope_id} label="target ID" />;
  return view.scope === 'agent_version' ? <>{named} <CopyableId value={view.scope_id} label="version ID" /></> : named;
}

const scopeText = (scope: string) => (Object.hasOwn(SCOPE_TEXT, scope) ? SCOPE_TEXT[scope] : scope);

export function KillListView({ list, page, context }: { list: KillList; page: PageState; context: KillContext }) {
  return <DataTable caption="Kills" basePath={KILLS_PATH} page={page} rows={list.rows} nextCursor={list.nextCursor} rowKey={row => row.id}
    empty={<EmptyState title="No kills" />}
    filters={[{ key: 'status', label: 'Status', options: KILL_FILTERS.status.map(value => ({ value, label: KILL_STATUS[value].label })) }]}
    columns={[
      { key: 'status', header: 'Status', cell: row => <StatusBadge {...badgeOf(KILL_STATUS, row.status)} /> },
      { key: 'scope', header: 'Scope', cell: row => scopeText(row.scope) },
      { key: 'target', header: 'Target', cell: row => targetCell(row, context) },
      { key: 'reason', header: 'Reason', wrap: true, cell: row => row.reason },
      { key: 'engaged', header: 'Engaged', cell: row => <a href={killHref(row.id)}><Timestamp value={row.created_at} /></a> },
      { key: 'by', header: 'Engaged by', cell: row => personCell(row.actor_principal_id, context.principalId, 'Unknown') },
      { key: 'expires', header: 'Expires', cell: row => (row.expires_at ? <Timestamp value={row.expires_at} /> : 'Never') },
    ]} />;
}

/** Polls the list passively every 10 s while the tab is visible; the status and page in the address stay put. */
export function KillsLive({ initial, query, page, context }: { initial: KillList; query: string; page: PageState; context: KillContext }) {
  const list = useLiveData(initial, async () => {
    const read = await refreshKills(query);
    if (read.kind === 'failed') throw new Error('The kills could not be read.');
    return read.kind === 'ok' ? read.data : null;
  });
  return <KillListView list={list} page={page} context={context} />;
}

export type KillDetailProps = { initial: KillView; capabilities: readonly string[]; context: KillContext; canPropose?: boolean; request?: RecoveryRequest };

export function KillDetailView({ view, capabilities, context, canPropose = false, request = { kind: 'none' } }: Omit<KillDetailProps, 'initial'> & { view: KillView }) {
  const fields: DetailField[] = [
    { label: 'Status', value: <StatusBadge {...badgeOf(KILL_STATUS, view.status)} /> },
    { label: 'Scope', value: scopeText(view.scope) },
    { label: 'Target', value: targetCell(view, context) },
    { label: 'Reason', value: view.reason },
    { label: 'Engaged', value: <Timestamp value={view.created_at} /> },
    { label: 'Engaged by', value: personCell(view.actor_principal_id, context.principalId, 'Unknown') },
    { label: 'Expires', value: view.expires_at ? <Timestamp value={view.expires_at} /> : 'Never' },
    { label: 'Acknowledged', value: view.ack_at ? <Timestamp value={view.ack_at} /> : 'Not yet' },
    { label: 'Acknowledged by', value: personCell(view.ack_principal_id, context.principalId, 'Nobody yet') },
    { label: 'Time to acknowledge', value: mttkText(view.mttk_ms) },
    { label: 'Re-enabled', value: view.reenabled_at ? <Timestamp value={view.reenabled_at} /> : 'Not yet' },
    { label: 'Re-enabled by', value: personCell(view.reenable_principal_id, context.principalId, 'Nobody yet') },
  ];
  return <>
    <DetailPanel title={`${scopeText(view.scope)} kill`} subtitle={<CopyableId value={view.id} label="kill ID" />} fields={fields}>
      {/* Mounted whatever the state, so a write's notice outlives the refresh that ends its buttons. */}
      <KillRecovery view={view} actions={killActions({ capabilities }, view)} target={targetText(view, context.agents, context.tenant)} />
      {canPropose || (liveWhile(view) && request.kind === 'waiting')
        ? <ProposeKillRecovery kill={view} offered={canPropose && view.status === 'acknowledged'} request={liveWhile(view) ? request : { kind: 'none' }}
          target={targetText(view, context.agents, context.tenant)} /> : null}
    </DetailPanel>
    <h2>Enforcement</h2>
    <DataTable caption="Enforcement points" basePath={killHref(view.id)} page={{ filters: {}, invalid: false }} rows={view.enforced_at ?? []}
      rowKey={row => row.point} empty={<EmptyState title="No enforcement reports" />}
      columns={[
        { key: 'point', header: 'Point', cell: row => (Object.hasOwn(POINT_TEXT, row.point) ? POINT_TEXT[row.point] : row.point) },
        { key: 'applies', header: 'Applies to this kill', cell: row => (row.applies ? 'Yes' : 'No') },
        { key: 'status', header: 'Coverage', cell: row => <StatusBadge {...badgeOf(COVERAGE_STATUS, row.status)} /> },
        { key: 'poll', header: 'Last poll', cell: row => (row.last_poll_at ? <Timestamp value={row.last_poll_at} /> : 'Never') },
      ]} />
  </>;
}

/** Polls the kill passively every 10 s while it is engaged or acknowledged, and stops once it is re-enabled or expired. */
export function KillLive({ initial, capabilities, context, canPropose = false, request }: KillDetailProps) {
  const [live, setLive] = useState(liveWhile(initial));
  const view = useLiveData(initial, async () => {
    const read = await refreshKill(initial.id);
    if (read.kind === 'failed') throw new Error('The kill could not be read.');
    return read.kind === 'ok' ? read.data : null;
  }, { active: live });
  if (liveWhile(view) !== live) setLive(liveWhile(view));
  return <KillDetailView view={view} capabilities={capabilities} context={context} canPropose={canPropose} request={request} />;
}
