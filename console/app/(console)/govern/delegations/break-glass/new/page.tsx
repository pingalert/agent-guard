import {
  ALL_GRANTS_TEXT, BREAK_GLASS_NEW_PATH, BREAK_GLASS_TAB_PATH, MAKER_ONLY_TEXT, NO_EFFECT_TEXT, REQUEST_HEADING, REQUEST_INTRO,
} from '../../../../../../areas/govern/break-glass';
import { READ_CAPABILITY } from '../../../../../../areas/govern/delegations';
import { mayMake } from '../../../../../../areas/govern/makers';
import { RequestBreakGlass } from '../../../../../../areas/govern/RequestBreakGlass';
import { agentNames } from '../../../../../../areas/operate/peer-calls';
import { EmptyState, ErrorState, PermissionDenied } from '../../../../../../design';
import { agents } from '../../../../../../lib/api/calls';
import { request } from '../../../../../../lib/api/request';
import { changeRequestsOn, gateFor } from '../../../../../../lib/nav';
import { getSession } from '../../../../../../lib/session/session';
import { OutcomeState } from '../../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../../lib/shell/reads';

export default async function RequestBreakGlassPage() {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'delegations');
  if (gate.kind === 'not_found' || !changeRequestsOn(packs)) return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!mayMake(session, 'break_glass')) return <EmptyState title={MAKER_ONLY_TEXT} />;
  const outcome = await request(agents, {});
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={BREAK_GLASS_NEW_PATH} />;
  const options = [...agentNames(outcome.data?.items)].map(([value, label]) => ({ value, label }));
  return <>
    <h1>{REQUEST_HEADING}</h1>
    <p><a href={BREAK_GLASS_TAB_PATH}>{ALL_GRANTS_TEXT}</a></p>
    <p>{REQUEST_INTRO}</p>
    <p>{NO_EFFECT_TEXT}</p>
    <RequestBreakGlass agents={options} />
  </>;
}
