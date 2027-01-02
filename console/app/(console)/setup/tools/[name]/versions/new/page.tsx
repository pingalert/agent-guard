import { NewToolVersion } from '../../../../../../../areas/setup/NewToolVersion';
import { READ_CAPABILITY, REGISTER_CAPABILITY, isToolName, newVersionHref, readTool, toolHref } from '../../../../../../../areas/setup/tools';
import { ErrorState, PermissionDenied } from '../../../../../../../design';
import { tool as toolCall } from '../../../../../../../lib/api/calls';
import { request } from '../../../../../../../lib/api/request';
import { gateFor } from '../../../../../../../lib/nav';
import { can, getSession } from '../../../../../../../lib/session/session';
import { OutcomeState } from '../../../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../../../lib/shell/reads';

export default async function NewToolVersionPage({ params }: { params: Promise<{ name: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'tools');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!can(session, REGISTER_CAPABILITY)) return <PermissionDenied capability={REGISTER_CAPABILITY} />;
  const { name } = await params;
  if (!isToolName(name)) return <ErrorState variant="not_found" />;
  const outcome = await request(toolCall, { name });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={newVersionHref(name)} />;
  const tool = readTool(outcome.data);
  if (tool === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: newVersionHref(name) }} />;
  return <>
    <h1>New version</h1>
    <p><a href={toolHref(name)}>{tool.name}</a></p>
    <p>A version cannot be changed or removed. A call that names no version uses the newest one that is not waiting for approval.</p>
    <NewToolVersion tool={tool.name} server={tool.mcp_server_ref} />
  </>;
}
