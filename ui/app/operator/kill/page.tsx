import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { KillConsole } from '../../../components/operator/KillConsole';
import { PageHeader } from '../../../components/ui/PageHeader';
import { fetchKillRecovery, fetchKills } from '../../../lib/api/kill';
import { param, UUID, type SearchParams } from '../../../lib/api/gov';

// operator kill console + recovery wizard. Kill is Shared Plane (spec
// "Entitlement And Pack Behavior": agp.core off still allows fabric kill recovery), so
// this route is not pack-gated like ui/app/agents/inventory --
// it registers for any authenticated operator context, the same local-mode gate every
// fetch in ui/lib/api/kill.ts already applies. Nav visibility (spec "nav hidden when the
// operator pack list omits the route") belongs to the app shell (done)
// and is out of this change's file boundary; this page renders standalone at /operator/kill
// until that wiring lands (recorded in evidence blocked_by).
export const dynamic = 'force-dynamic';

// the console opens with the tenant's kills, read from GET /v1/kill (newest first, the first page of 50;
// the console reads older pages on demand). The route admits the roles GET /v1/kill/{id} admits (operator and admin);
// for anyone else the console says so and lists nothing. A link may still name one kill (?kill=<id>: run timelines
// and the decision log link here): it is read by id as well, because it may be older than the first page, and the
// console puts it first. The detour through pending kill_recovery change requests is gone: every kill such a
// request names is in the list.
export default async function OperatorKill({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const linked = param(await searchParams, 'kill', UUID);
  // The kills that still deny calls are read by status as well: one of them may be older than the newest 50.
  const [list, engaged, acknowledged, named] = await Promise.all([fetchKills(), fetchKills(undefined, 'engaged'), fetchKills(undefined, 'acknowledged'),
    linked ? fetchKillRecovery(linked) : Promise.resolve(null)]);
  if (list.status === 'unauthorized') redirect('/login');
  const seen = new Set<string>();
  const rows = [...(engaged.status === 'ok' ? engaged.data.rows : []), ...(acknowledged.status === 'ok' ? acknowledged.data.rows : []), ...(list.status === 'ok' ? list.data.rows : [])]
    .filter((row) => (seen.has(row.id) ? false : (seen.add(row.id), true)));
  const initial = named?.status === 'ok' && !rows.some((row) => row.id === named.data.id) ? [named.data, ...rows] : rows;
  return (
    <main className="content">
        <PageHeader eyebrow="Operations / kill switch" title="Kill console"
          subtitle="Engage a scoped kill against one agent version, agent, tool, purpose, or the whole tenant. Every kill requires a reason and is durably audited; recovery always requires explicit acknowledgement and a confirmed, scoped re-enable." />
        <KillConsole initial={initial} focusId={linked} nextCursor={list.status === 'ok' ? list.data.nextCursor : null} listStatus={list.status} />
    </main>
  );
}
