import { notFound, redirect } from 'next/navigation';
import { fetchCapabilityGraph } from '../../../lib/agents/capability-graph';
import { CapabilityGraph } from '../../../components/agents/CapabilityGraph';
import { PageHeader } from '../../../components/ui/PageHeader';
import { Alert, ErrorState } from '../../../components/ui/States';
import { forbiddenCopy } from '../../../lib/access';
import { getSessionIdentity } from '../../../lib/session';

// registered-only capability graph (agents, tools and delegations, joined
// by can-invoke edges). Route registers only if the agp.graph pack is entitled -- an
// unmounted/disabled route 404s exactly like a disabled pack, indistinguishable per the P0
// pack contract, and this route renders as an ordinary Next.js 404 in that case (same
// precedent as ui/app/agents/inventory/page.tsx). No
// loading.tsx sibling is added here (this change's exact scope does not list one), so
// this async component resolves fully -- notFound()/redirect() included -- before any
// response streams, unlike ui/app/agents/inventory/page.tsx's documented Suspense caveat.
export const dynamic = 'force-dynamic';

export default async function AgentsCapabilityGraph() {
  const result = await fetchCapabilityGraph();
  if (result.status === 'unauthorized') redirect('/login');
  if (result.status === 'not_entitled') notFound();
  const header = <PageHeader eyebrow="Agents / capability graph" title="Capability graph"
    subtitle="Registered agents, registered tools and live delegations for this tenant, joined by can-invoke edges. Discovered, shadow, unregistered and vendor-mediated tools are never nodes here." />;
  if (result.status === 'forbidden') {
    // said as a refusal for this role (it used to read "Connection interrupted").
    const identity = await getSessionIdentity();
    return <main className="content">{header}<Alert tone="warning" data-testid="read-forbidden">{forbiddenCopy(identity?.role)} (The capability graph needs a role this account does not hold.)</Alert></main>;
  }
  if (result.status === 'unavailable') {
    return (
      <main className="content">
        {header}
        <ErrorState title="Connection interrupted" retryHref="/agents/graph" retryLabel="Retry connection"><p>The capability graph is unavailable; the registered capability landscape cannot be verified.</p></ErrorState>
      </main>
    );
  }
  return (
    <main className="content">
        {header}
        <CapabilityGraph graph={result.graph} />
    </main>
  );
}
