import {
  ALL_DELEGATIONS_TEXT, DELEGATIONS_PATH, GRANT_CAPABILITY, NEW_DELEGATION_HEADING, NEW_DELEGATION_INTRO, NEW_DELEGATION_PATH, NO_AGENTS_TEXT,
  READ_CAPABILITY, grantees,
} from '../../../../../areas/govern/delegations';
import { NewDelegation } from '../../../../../areas/govern/NewDelegation';
import { ErrorState, PermissionDenied } from '../../../../../design';
import { agents } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function NewDelegationPage() {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'delegations');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!can(session, GRANT_CAPABILITY)) return <PermissionDenied capability={GRANT_CAPABILITY} />;
  const outcome = await request(agents, {});
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={NEW_DELEGATION_PATH} />;
  const options = grantees(outcome.data?.items);
  return <>
    <h1>{NEW_DELEGATION_HEADING}</h1>
    <p><a href={DELEGATIONS_PATH}>{ALL_DELEGATIONS_TEXT}</a></p>
    <p>{NEW_DELEGATION_INTRO}</p>
    {options.length === 0 ? <p>{NO_AGENTS_TEXT}</p> : <NewDelegation grantor={session.principalId} grantees={options} />}
  </>;
}
