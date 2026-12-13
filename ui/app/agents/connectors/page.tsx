import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead } from '../../../lib/api/gov';
import { CONNECTORS_PATH, parseConnectors } from '../../../lib/api/connectors';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { guardPrimary, ReadProblem } from '../../../components/governance/ReadState';
import { ConnectorsPanel } from '../../../components/agents/ConnectorsPanel';

// Discovery connectors: the shadow connector registry (GET/POST /v1/shadow/connector-configs, PATCH/DELETE on
// {id}, POST /v1/shadow/connectors/{id}/sync). A 404 is shadow discovery being off (ordinary 404); reads need
// agent.manage, writes entitlement.manage. Vendor kinds need an enterprise licence.
export const dynamic = 'force-dynamic';

export default async function Connectors() {
  if (authMode() === 'none') redirect('/login');
  const read = await govRead(`${CONNECTORS_PATH}?limit=100`);
  guardPrimary(read);
  const rows = read.status === 'ok' ? parseConnectors(read.body) : [];
  return <main className="content">
    <PageHeader eyebrow="Agents / discovery connectors" title="Discovery connectors"
      subtitle="Connectors pull agent inventories from other platforms (HTTP feeds, AWS and Google agent registries). Discovered agents are observe-only: never executed from here." />
    <div className="stack">
      <Panel title="Connectors">
        <ReadProblem result={read} what="Discovery connectors" retryHref="/agents/connectors" />
        {read.status === 'ok' ? <ConnectorsPanel rows={rows} /> : null}
      </Panel>
    </div>
  </main>;
}
