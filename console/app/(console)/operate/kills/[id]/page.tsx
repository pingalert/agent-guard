import { ErrorState, PermissionDenied } from '../../../../../design';
import { mayMake } from '../../../../../areas/govern/makers';
import { agentNames, loadKillAgents, loadRecoveryRequest } from '../../../../../areas/operate/kill-reads';
import { KILL_CAPABILITY, KILLS_PATH, isKillId, killHref, liveWhile, parseKill, tenantLabel } from '../../../../../areas/operate/kills';
import { KillLive } from '../../../../../areas/operate/KillsLive';
import { kill } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { changeRequestsOn, gateFor } from '../../../../../lib/nav';
import { getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';

export default async function KillPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'kills');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  if (!isKillId(id)) return <ErrorState variant="not_found" />;
  const [outcome, roster] = await Promise.all([request(kill, { id }), loadKillAgents(session, packs)]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={KILL_CAPABILITY} retryHref={killHref(id)} />;
  const view = parseKill(outcome.data);
  if (view === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: killHref(id) }} />;
  const context = { principalId: session.principalId, agents: agentNames(roster), tenant: tenantLabel(session) };
  // The two-person re-enable files a change request, so it needs their packs as well as the maker's capability.
  const canPropose = mayMake(session, 'kill_recovery') && changeRequestsOn(packs);
  const waiting = liveWhile(view) ? await loadRecoveryRequest(session, packs, view.id, new Date()) : undefined;
  return <>
    <h1>Kill</h1>
    <p><a href={KILLS_PATH}>All kills</a></p>
    <RefreshOnFocus />
    <KillLive initial={view} capabilities={session.capabilities} context={context} canPropose={canPropose} request={waiting} />
  </>;
}
