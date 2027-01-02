import {
  CONNECTORS_PAGE, CONNECTORS_PATH, LIST_TEXT, MANAGE_CAPABILITY, NEW_CONNECTOR_PATH, READ_CAPABILITY, connectorHref, connectorState, isId, readPage, sourceText,
} from '../../../../areas/setup/connectors';
import { searchParamsOf, textOf } from '../../../../areas/setup/roles';
import { CONNECTOR_KIND_TEXT } from '../../../../areas/setup/setup-labels';
import { DataTable, EmptyState, ErrorState, PermissionDenied, StatusBadge, pageHref } from '../../../../design';
import { connectorConfigs } from '../../../../lib/api/calls';
import { pageQuery } from '../../../../lib/api/paging';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function ConnectorsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'connectors');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = pageQuery(searchParamsOf(await searchParams), {});
  if (page.invalid || (page.cursor !== undefined && !isId(page.cursor))) {
    return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: CONNECTORS_PATH }} />;
  }
  const here = pageHref(CONNECTORS_PATH, {}, page.cursor);
  const outcome = await request(connectorConfigs, {}, { query: { limit: String(CONNECTORS_PAGE), ...(page.cursor === undefined ? {} : { cursor: page.cursor }) } });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={here} />;
  const list = readPage(outcome.data);
  if (list === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: here }} />;
  return <>
    <h1>Connectors</h1>
    <RefreshOnFocus />
    <p>{LIST_TEXT}</p>
    {can(session, MANAGE_CAPABILITY) ? <p><a className="ag-button" href={NEW_CONNECTOR_PATH}>New connector</a></p> : null}
    <DataTable caption="Connectors" basePath={CONNECTORS_PATH} page={page} rows={list.rows} rowKey={row => row.id} nextCursor={list.nextCursor}
      empty={page.cursor === undefined ? <EmptyState title="No connectors yet"><p>Agents that other systems list are not shown here until a connector reads them.</p></EmptyState>
        : <EmptyState title="No more connectors" />}
      columns={[
        { key: 'name', header: 'Name', wrap: true, cell: row => <a href={connectorHref(row.id)}>{row.name}</a> },
        { key: 'kind', header: 'Kind', wrap: true, cell: row => textOf(CONNECTOR_KIND_TEXT, row.kind, row.kind) },
        { key: 'source', header: 'Source', wrap: true, cell: row => sourceText(row.config) },
        { key: 'state', header: 'State', cell: row => <StatusBadge {...connectorState(row)} /> },
      ]} />
  </>;
}
