import type { ReactElement } from 'react';
import {
  ACTIVE_CAPTION, ENDED_CAPTION, LIMIT_TEXT as REQUEST_LIMIT_TEXT, NO_ACTIVE_TEXT, NO_EFFECT_TEXT, NO_ENDED_TEXT, NO_PENDING_TEXT, PENDING_CAPTION,
  REQUEST_LIMIT, REQUEST_TEXT, BREAK_GLASS_NEW_PATH, BREAK_GLASS_TAB_PATH, type GrantRow, TARGET_TEXT, grantRows,
} from '../../../../areas/govern/break-glass';
import { changeRequestHref, changeRequestRows } from '../../../../areas/govern/change-requests';
import {
  BREAK_GLASS_TAB, DELEGATION_FILTERS, DELEGATIONS_HEADING, DELEGATIONS_PATH, DELEGATIONS_TAB, GRANT_CAPABILITY, LIMIT_TEXT, LIST_LIMIT,
  NEW_DELEGATION_PATH, NEW_DELEGATION_TEXT, NONE_TEXT, READ_CAPABILITY, delegationAddress, delegationHref, delegationPage, delegationState,
  readDelegations,
} from '../../../../areas/govern/delegations';
import { CHANGE_STATE, DELEGATION_STATE, SPONSOR_STATUS } from '../../../../areas/govern/labels';
import { mayMake } from '../../../../areas/govern/makers';
import { badgeOf } from '../../../../areas/operate/labels';
import { agentNames, nameOf } from '../../../../areas/operate/peer-calls';
import { searchParamsOf, textOf } from '../../../../areas/setup/roles';
import { CopyableId, DataTable, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../design';
import { agents, changeRequests, delegations } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { changeRequestsOn, gateFor } from '../../../../lib/nav';
import { type ConsoleSession, can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

const NO_PAGE = { filters: {}, invalid: false };

function Tabs({ breakGlass }: { breakGlass: boolean }): ReactElement {
  return <nav aria-label="Delegations">
    <ul className="ag-tabs">
      <li><a className="ag-rail-link" href={DELEGATIONS_PATH} aria-current={!breakGlass ? 'page' : undefined}>{DELEGATIONS_TAB}</a></li>
      <li><a className="ag-rail-link" href={BREAK_GLASS_TAB_PATH} aria-current={breakGlass ? 'page' : undefined}>{BREAK_GLASS_TAB}</a></li>
    </ul>
  </nav>;
}

function GrantTable({ caption, rows, empty }: { caption: string; rows: readonly GrantRow[]; empty: string }): ReactElement {
  return <DataTable caption={caption} basePath={BREAK_GLASS_TAB_PATH} page={NO_PAGE} rows={rows} rowKey={row => row.id} empty={<EmptyState title={empty} />}
    columns={[
      { key: 'target', header: 'Target', wrap: true, cell: row => <>
        <a href={changeRequestHref(row.id)}>{textOf(TARGET_TEXT, row.targetType, row.targetType)}</a> {row.targetId ? <CopyableId value={row.targetId} /> : null}
      </> },
      { key: 'reason', header: 'Reason', wrap: true, cell: row => row.reason },
      { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(CHANGE_STATE, row.state)} /> },
      { key: 'ends', header: 'Ends', cell: row => { const end = row.grantEndsAt ?? row.requestedEnd; return end ? <Timestamp value={end} /> : NONE_TEXT; } },
      { key: 'requested', header: 'Requested', cell: row => <Timestamp value={row.createdAt} /> },
    ]} />;
}

async function BreakGlass({ session }: { session: ConsoleSession }): Promise<ReactElement> {
  const outcome = await request(changeRequests, {}, { query: { kind: 'break_glass' } });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={BREAK_GLASS_TAB_PATH} />;
  // Every item must read before any is shown: one that does not makes the whole tab a retry.
  if (changeRequestRows(outcome.data?.items) === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: BREAK_GLASS_TAB_PATH }} />;
  const groups = grantRows(outcome.data.items, new Date());
  return <>
    <p>{NO_EFFECT_TEXT}</p>
    {mayMake(session, 'break_glass') ? <p><a className="ag-button ag-button-primary" href={BREAK_GLASS_NEW_PATH}>{REQUEST_TEXT}</a></p> : null}
    {outcome.data.items.length >= REQUEST_LIMIT ? <p>{REQUEST_LIMIT_TEXT}</p> : null}
    <GrantTable caption={ACTIVE_CAPTION} rows={groups.active} empty={NO_ACTIVE_TEXT} />
    <GrantTable caption={PENDING_CAPTION} rows={groups.pending} empty={NO_PENDING_TEXT} />
    <GrantTable caption={ENDED_CAPTION} rows={groups.ended} empty={NO_ENDED_TEXT} />
  </>;
}

export default async function DelegationsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'delegations');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { breakGlass, page } = delegationAddress(searchParamsOf(await searchParams));
  if (page.invalid) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: DELEGATIONS_PATH }} />;
  const glass = changeRequestsOn(packs);
  if (breakGlass && !glass) return <ErrorState variant="not_found" />;
  const header = <>
    <h1>{DELEGATIONS_HEADING}</h1>
    <RefreshOnFocus />
    {glass ? <Tabs breakGlass={breakGlass} /> : null}
  </>;
  if (breakGlass) return <>{header}{await BreakGlass({ session })}</>;

  const [list, named] = await Promise.all([request(delegations, {}), request(agents, {})]);
  if (list.kind !== 'ok') return <OutcomeState outcome={list} capability={READ_CAPABILITY} retryHref={DELEGATIONS_PATH} />;
  const all = readDelegations(list.data?.items);
  if (all === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: DELEGATIONS_PATH }} />;
  const now = new Date();
  const shown = delegationPage(all, page, now);
  if (shown === null) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: DELEGATIONS_PATH }} />;
  const names = agentNames(named.kind === 'ok' ? named.data?.items : null);
  return <>
    {header}
    {can(session, GRANT_CAPABILITY) ? <p><a className="ag-button ag-button-primary" href={NEW_DELEGATION_PATH}>{NEW_DELEGATION_TEXT}</a></p> : null}
    {all.length >= LIST_LIMIT ? <p>{LIMIT_TEXT}</p> : null}
    <DataTable caption="Delegations" basePath={DELEGATIONS_PATH} page={page} rows={shown.rows} rowKey={row => row.id}
      nextCursor={shown.nextCursor} empty={<EmptyState title="No delegations to show" />}
      filters={[{ key: 'state', label: 'State', options: DELEGATION_FILTERS.state.map(value => ({ value, label: badgeOf(DELEGATION_STATE, value).label })) }]}
      columns={[
        { key: 'grantee', header: 'Agent', cell: row => <a href={delegationHref(row.id)}>{nameOf(names, row.grantee_principal_id)}</a> },
        { key: 'capabilities', header: 'Tools', wrap: true, cell: row => row.capabilities.join(', ') },
        { key: 'environments', header: 'Environments', wrap: true, cell: row => row.environments.join(', ') },
        { key: 'sponsor', header: 'Sponsor', cell: row => <StatusBadge {...badgeOf(SPONSOR_STATUS, row.sponsor_status)} /> },
        { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(DELEGATION_STATE, delegationState(row, now))} /> },
        { key: 'starts', header: 'Not before', cell: row => <Timestamp value={row.not_before} /> },
        { key: 'expires', header: 'Expires', cell: row => <Timestamp value={row.expires_at} /> },
      ]} />
  </>;
}
