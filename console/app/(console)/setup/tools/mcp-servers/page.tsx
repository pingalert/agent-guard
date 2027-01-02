import { MCP_CAPABILITY, OPERATOR_TEXT, PERMANENT_TEXT, readServer } from '../../../../../areas/setup/mcp-servers';
import { NewMcpServer } from '../../../../../areas/setup/NewMcpServer';
import { searchParamsOf } from '../../../../../areas/setup/roles';
import { ToolTabs } from '../../../../../areas/setup/ToolFields';
import { MCP_SERVERS_PATH, READ_CAPABILITY, readAll, serverHref } from '../../../../../areas/setup/tools';
import { DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, Timestamp } from '../../../../../design';
import { mcpServers } from '../../../../../lib/api/calls';
import { pageQuery } from '../../../../../lib/api/paging';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function McpServersPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'tools');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = pageQuery(searchParamsOf(await searchParams), {});
  if (page.invalid || page.cursor !== undefined) return <ErrorState variant="bad_address" action={{ label: 'Show all MCP servers', href: MCP_SERVERS_PATH }} />;
  const outcome = await request(mcpServers, {});
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={MCP_SERVERS_PATH} />;
  const rows = readAll(outcome.data?.items, readServer);
  if (rows === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: MCP_SERVERS_PATH }} />;
  return <>
    <h1>MCP servers</h1>
    <RefreshOnFocus />
    <ToolTabs current="servers" />
    <p>{PERMANENT_TEXT} {OPERATOR_TEXT}</p>
    <DataTable caption="MCP servers" basePath={MCP_SERVERS_PATH} page={page} rows={rows} rowKey={row => row.name}
      empty={<EmptyState title="No MCP servers yet" />}
      columns={[
        { key: 'name', header: 'Name', cell: row => <a href={serverHref(row.name)}>{row.name}</a> },
        { key: 'reference', header: 'Address reference', cell: row => row.endpoint_ref },
        { key: 'tools', header: 'Tools it serves', numeric: true, cell: row => row.declared_tools.length },
        { key: 'created', header: 'Registered', cell: row => <Timestamp value={row.created_at} /> },
      ]} />
    {can(session, MCP_CAPABILITY) ? <DetailPanel title="Register an MCP server" fields={[]}><NewMcpServer /></DetailPanel> : null}
  </>;
}
