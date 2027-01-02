import { readServer } from '../../../../../areas/setup/mcp-servers';
import { NewTool } from '../../../../../areas/setup/NewTool';
import { REGISTER_CAPABILITY, TOOLS_PATH, readAll } from '../../../../../areas/setup/tools';
import { ErrorState, PermissionDenied } from '../../../../../design';
import { mcpServers } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function NewToolPage() {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'tools');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!can(session, REGISTER_CAPABILITY)) return <PermissionDenied capability={REGISTER_CAPABILITY} />;
  const outcome = await request(mcpServers, {});
  const servers = outcome.kind === 'ok' ? readAll(outcome.data?.items, readServer) : null;
  return <>
    <h1>New tool</h1>
    <p><a href={TOOLS_PATH}>All tools</a></p>
    <p>Register the name an agent calls. Then add a version, which says what the tool takes, how risky it is and where it may run.</p>
    <NewTool servers={servers === null ? null : servers.map(server => server.name)} />
  </>;
}
