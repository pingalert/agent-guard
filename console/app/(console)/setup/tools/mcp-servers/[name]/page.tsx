import { OPERATOR_TEXT, PERMANENT_TEXT, gatewaySecrets, readServer } from '../../../../../../areas/setup/mcp-servers';
import { MCP_SERVERS_PATH, READ_CAPABILITY, isToolName, serverHref } from '../../../../../../areas/setup/tools';
import { CopyableId, DetailPanel, ErrorState, PermissionDenied, Timestamp } from '../../../../../../design';
import { mcpServer } from '../../../../../../lib/api/calls';
import { request } from '../../../../../../lib/api/request';
import { gateFor } from '../../../../../../lib/nav';
import { getSession } from '../../../../../../lib/session/session';
import { OutcomeState } from '../../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../../lib/shell/reads';

export default async function McpServerPage({ params }: { params: Promise<{ name: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'tools');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { name } = await params;
  if (!isToolName(name)) return <ErrorState variant="not_found" />;
  const outcome = await request(mcpServer, { name });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={serverHref(name)} />;
  const server = readServer(outcome.data);
  if (server === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: serverHref(name) }} />;
  const secrets = gatewaySecrets(session.tenantId, server.name);
  return <>
    <h1>{server.name}</h1>
    <p><a href={MCP_SERVERS_PATH}>All MCP servers</a></p>
    <RefreshOnFocus />
    <p>{PERMANENT_TEXT}</p>
    <DetailPanel title="Details" fields={[
      { label: 'Address reference', value: server.endpoint_ref },
      { label: 'Registered', value: <Timestamp value={server.created_at} /> },
      { label: 'Tools it serves', value: server.declared_tools.length === 0 ? 'None listed' : <ul>{server.declared_tools.map(tool => <li key={tool}>{tool}</li>)}</ul> },
    ]} />
    <DetailPanel title="For your operator" fields={[
      { label: 'Address, stored at', value: <CopyableId value={secrets.address} label="address path" /> },
      { label: 'Access token, stored at', value: <CopyableId value={secrets.token} label="token path" /> },
    ]}>
      <p>{OPERATOR_TEXT}</p>
    </DetailPanel>
  </>;
}
