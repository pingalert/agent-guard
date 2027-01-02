import { EVENTS_PATH, MANAGE_CAPABILITY, NO_EDIT_TEXT, SIEM_FEATURE } from '../../../../../areas/setup/events';
import { NewSubscription } from '../../../../../areas/setup/NewSubscription';
import { ErrorState, PermissionDenied } from '../../../../../design';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { enabledPacks, readEdition } from '../../../../../lib/shell/reads';

export default async function NewSubscriptionPage() {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'events');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!can(session, MANAGE_CAPABILITY)) return <PermissionDenied capability={MANAGE_CAPABILITY} />;
  const { features } = await readEdition();
  return <>
    <h1>New event subscription</h1>
    <p><a href={EVENTS_PATH}>All event subscriptions</a></p>
    <p>{NO_EDIT_TEXT}</p>
    <NewSubscription tenantId={session.tenantId} streams={features.includes(SIEM_FEATURE)} />
  </>;
}
