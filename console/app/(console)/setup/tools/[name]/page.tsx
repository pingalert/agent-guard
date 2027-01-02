import { DeleteTool } from '../../../../../areas/setup/DeleteTool';
import { readServer } from '../../../../../areas/setup/mcp-servers';
import { badgeOf } from '../../../../../areas/operate/labels';
import { textOf } from '../../../../../areas/setup/roles';
import { CLASSIFICATION_STATE, REVERSIBILITY_TEXT, RISK_TEXT } from '../../../../../areas/setup/setup-labels';
import { ToolBinding } from '../../../../../areas/setup/ToolBinding';
import {
  READ_CAPABILITY, REGISTER_CAPABILITY, TOOLS_PATH, environmentsText, isToolName, newVersionHref, readAll, readTool, readVersion, serverHref, toolHref, versionHref,
} from '../../../../../areas/setup/tools';
import { DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../design';
import { mcpServers, tool as toolCall, toolVersions } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function ToolPage({ params }: { params: Promise<{ name: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'tools');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { name } = await params;
  if (!isToolName(name)) return <ErrorState variant="not_found" />;
  const href = toolHref(name);
  const register = can(session, REGISTER_CAPABILITY);
  const [outcome, listed, bound] = await Promise.all([request(toolCall, { name }), request(toolVersions, { name }), register ? request(mcpServers, {}) : null]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={href} />;
  if (listed.kind !== 'ok') return <OutcomeState outcome={listed} capability={READ_CAPABILITY} retryHref={href} />;
  const tool = readTool(outcome.data);
  const versions = readAll(listed.data?.items, readVersion);
  if (tool === null || versions === null) return <ErrorState variant="retry" action={{ label: 'Try again', href }} />;
  const servers = bound?.kind === 'ok' ? readAll(bound.data?.items, readServer) : null;
  return <>
    <h1>{tool.name}</h1>
    <p><a href={TOOLS_PATH}>All tools</a></p>
    <RefreshOnFocus />
    <DetailPanel title="Details" fields={[
      { label: 'Description', value: tool.description || 'None' },
      { label: 'MCP server', value: tool.mcp_server_ref === null ? 'None' : <a href={serverHref(tool.mcp_server_ref)}>{tool.mcp_server_ref}</a> },
      { label: 'Registered', value: <Timestamp value={tool.created_at} /> },
      { label: 'Last edited', value: <Timestamp value={tool.updated_at} /> },
    ]} />
    {register ? <p><a className="ag-button" href={newVersionHref(name)}>Add a version</a></p> : null}
    <DataTable caption="Versions, newest first" basePath={href} page={{ filters: {}, invalid: false }} rows={[...versions].reverse()} rowKey={row => String(row.ordinal)}
      empty={<EmptyState title="No versions yet"><p>No agent can call this tool until it has a version.</p></EmptyState>}
      columns={[
        { key: 'version', header: 'Version', cell: row => <a href={versionHref(name, row.ordinal)}>Version {row.ordinal}</a> },
        { key: 'class', header: 'Class', cell: row => <>
          <StatusBadge {...badgeOf(CLASSIFICATION_STATE, row.classification)} />
          {row.mcp_definition?.quarantine ? <> <StatusBadge status="denied" label="Definition changed" /></> : null}
        </> },
        { key: 'risk', header: 'Base risk', cell: row => textOf(RISK_TEXT, row.base_risk, row.base_risk) },
        { key: 'reversibility', header: 'Reversibility', cell: row => textOf(REVERSIBILITY_TEXT, row.reversibility, row.reversibility) },
        { key: 'environments', header: 'Environments', wrap: true, cell: row => environmentsText(row.environments) },
        { key: 'created', header: 'Added', cell: row => <Timestamp value={row.created_at} /> },
      ]} />
    {register ? <DetailPanel title="MCP server" fields={[]}>
      {servers === null
        ? <p>The MCP servers could not be read, so the server of this tool cannot be changed now. Reload to try again.</p>
        : <ToolBinding tool={{ name: tool.name, version: tool.version, server: tool.mcp_server_ref }} servers={servers.map(server => server.name)} />}
    </DetailPanel> : null}
    {register ? <DetailPanel title="Delete this tool" fields={[]}><DeleteTool name={tool.name} version={tool.version} /></DetailPanel> : null}
  </>;
}
