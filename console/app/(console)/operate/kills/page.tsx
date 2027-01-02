import { ErrorState, PermissionDenied } from '../../../../design';
import { agentNames, loadKillAgents } from '../../../../areas/operate/kill-reads';
import { ENGAGE_PATH, INTRO_TEXT, KILL_CAPABILITY, KILLS_PATH, type KillList, killListPage, killListQuery, parseKillPage, tenantLabel } from '../../../../areas/operate/kills';
import { KillListView, KillsLive } from '../../../../areas/operate/KillsLive';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { pageHref } from '../../../../design';
import { kills } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function KillsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'kills');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = killListPage(searchParamsOf(await searchParams));
  let list: KillList = { rows: [], nextCursor: null };
  let names: Record<string, string> = {};
  if (!page.invalid) {
    const [outcome, roster] = await Promise.all([request(kills, {}, { query: killListQuery(page) }), loadKillAgents(session, packs)]);
    if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={KILL_CAPABILITY} retryHref={KILLS_PATH} />;
    const parsed = parseKillPage(outcome.data);
    if (parsed === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: KILLS_PATH }} />;
    list = parsed;
    names = agentNames(roster);
  }
  const query = pageHref('', page.filters, page.cursor).replace(/^\?/, '');
  const context = { principalId: session.principalId, agents: names, tenant: tenantLabel(session) };
  return <>
    <h1>Kill switch</h1>
    <p>{INTRO_TEXT}</p>
    <p><a className="ag-button ag-button-danger" href={ENGAGE_PATH}>Engage a kill</a></p>
    {/* A bad address has nothing to poll: it shows the bad-address list once. */}
    {page.invalid ? <KillListView list={list} page={page} context={context} /> : <KillsLive initial={list} query={query} page={page} context={context} />}
  </>;
}
