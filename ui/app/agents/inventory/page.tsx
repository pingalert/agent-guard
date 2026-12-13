import { notFound, redirect } from 'next/navigation';
import { fetchInventory } from '../../../lib/api/agents';
import { RegisterAgent } from '../../../components/agents/AgentRegister';
import { InventoryList } from '../../../components/agents/InventoryList';
import { PageHeader } from '../../../components/ui/PageHeader';
import { Alert, ErrorState } from '../../../components/ui/States';
import { getSessionIdentity } from '../../../lib/session';
import { forbiddenCopy } from '../../../lib/access';
import { SourceFilter, filterBySource, sourceParam } from '../../../components/agents/SourceFilter';

// origin-honest agent estate list. Route registers only if
// the agp.core pack is entitled -- fetchInventory's 'not_entitled' result
// (an unmounted/disabled route 404, indistinguishable per the P0 pack
// contract) renders this route as an ordinary Next.js 404 rather than any
// estate data, matching the pack-off precedent of ui/app/agents/graph/page.tsx.
export const dynamic = 'force-dynamic';

export default async function AgentsInventory({ searchParams }: { searchParams?: Promise<Record<string, string | string[] | undefined>> }) {
  const source = sourceParam(searchParams ? await searchParams : {});
  const result = await fetchInventory();
  if (result.status === 'unauthorized') redirect('/login');
  if (result.status === 'not_entitled') notFound();
  const header = <PageHeader eyebrow="Agents / estate inventory" title="Agent estate"
    subtitle="Attachment mode, origin, and coverage for every agent this tenant knows about. Discovered and shadow agents are observe-only: no Execute action, ever." />;
  // the role is refused (403): say so instead of reporting an outage.
  if (result.status === 'forbidden') {
    const identity = await getSessionIdentity();
    return (
      <main className="content">
        {header}
        <Alert tone="warning" data-testid="read-forbidden">{forbiddenCopy(identity?.role)} Reading the agent estate needs agent.manage.</Alert>
      </main>
    );
  }
  if (result.status === 'unavailable') {
    return (
      <main className="content">
        {header}
        <ErrorState title="Connection interrupted" retryHref="/agents/inventory" retryLabel="Retry connection"><p>The agent registry is unavailable; the estate list cannot be verified.</p></ErrorState>
      </main>
    );
  }
  return (
    <main className="content">
        {header}
        <RegisterAgent />
        <SourceFilter rows={result.rows} active={source} />
        <InventoryList rows={filterBySource(result.rows, source)} />
    </main>
  );
}
