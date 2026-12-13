import { notFound, redirect } from 'next/navigation';
import { fetchA2ACoverage } from '../../lib/api/a2a';
import { CoverageBadge } from '../../components/a2a/CoverageBadge';
import { PageHeader } from '../../components/ui/PageHeader';
import { Alert, ErrorState } from '../../components/ui/States';
import { forbiddenCopy } from '../../lib/access';
import { getSessionIdentity } from '../../lib/session';

// A2A peer-call coverage. The route registers only if the
// agp.a2a pack is entitled: fetchA2ACoverage's 'not_entitled' result (a
// disabled pack or unmounted route, an indistinguishable 404 per the P0 pack
// contract) renders an ordinary Next.js 404 rather than any coverage data.
export const dynamic = 'force-dynamic';

export default async function A2ACoverage() {
  const result = await fetchA2ACoverage();
  if (result.status === 'unauthorized') redirect('/login');
  if (result.status === 'not_entitled') notFound();
  const header = <PageHeader eyebrow="Agents / peer calls" title="Peer-call coverage"
    subtitle="Every agent-to-agent call goes through the tool gateway with a delegation depth of at most three and a trust tier no higher than the calling agent's own. This view shows which live peer calls reach enforce-mode agents and which reach observe-mode agents." />;
  if (result.status === 'forbidden') {
    // said as a refusal for this role (it used to read "Connection interrupted").
    const identity = await getSessionIdentity();
    return <main className="content">{header}<Alert tone="warning" data-testid="read-forbidden">{forbiddenCopy(identity?.role)} (Peer-call coverage needs a role this account does not hold.)</Alert></main>;
  }
  if (result.status === 'unavailable') {
    return (
      <main className="content">
        {header}
        <ErrorState title="Connection interrupted" retryHref="/a2a" retryLabel="Retry connection"><p>The A2A coverage service is unavailable; peer-call coverage cannot be verified.</p></ErrorState>
      </main>
    );
  }
  return (
    <main className="content">
        {header}
        <CoverageBadge coverage={result.coverage} />
    </main>
  );
}
