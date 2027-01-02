import { searchParamsOf } from '../../../../areas/setup/roles';
import { ToolTabs } from '../../../../areas/setup/ToolFields';
import { NEW_TOOL_PATH, READ_CAPABILITY, REGISTER_CAPABILITY, TOOLS_PATH, readAll, readTool, serverHref, toolHref } from '../../../../areas/setup/tools';
import { DataTable, EmptyState, ErrorState, PermissionDenied, Timestamp } from '../../../../design';
import { tools } from '../../../../lib/api/calls';
import { pageQuery } from '../../../../lib/api/paging';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function ToolsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'tools');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = pageQuery(searchParamsOf(await searchParams), {});
  // The API returns every tool at once, so a cursor in the address is not valid.
  if (page.invalid || page.cursor !== undefined) return <ErrorState variant="bad_address" action={{ label: 'Show all tools', href: TOOLS_PATH }} />;
  const outcome = await request(tools, {});
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={TOOLS_PATH} />;
  const rows = readAll(outcome.data?.items, readTool);
  if (rows === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: TOOLS_PATH }} />;
  return <>
    <h1>Tools</h1>
    <RefreshOnFocus />
    <ToolTabs current="tools" />
    {can(session, REGISTER_CAPABILITY) ? <p><a className="ag-button" href={NEW_TOOL_PATH}>New tool</a></p> : null}
    <DataTable caption="Tools" basePath={TOOLS_PATH} page={page} rows={rows} rowKey={row => row.name}
      empty={<EmptyState title="No tools yet"><p>An agent can call a tool once it is registered here and has a version.</p></EmptyState>}
      columns={[
        { key: 'name', header: 'Name', cell: row => <a href={toolHref(row.name)}>{row.name}</a> },
        { key: 'description', header: 'Description', wrap: true, cell: row => row.description || 'None' },
        { key: 'server', header: 'MCP server', cell: row => (row.mcp_server_ref === null ? 'None' : <a href={serverHref(row.mcp_server_ref)}>{row.mcp_server_ref}</a>) },
        { key: 'updated', header: 'Last edited', cell: row => <Timestamp value={row.updated_at} /> },
      ]} />
  </>;
}
