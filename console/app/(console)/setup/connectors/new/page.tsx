import {
  ADD_FIXED_TEXT, CONNECTORS_PATH, INVENTORY_PACK, MANAGE_CAPABILITY, NO_INVENTORY_TEXT, NO_KIND_TITLE, NO_VENDOR_TEXT, VENDOR_FEATURE, kindsOffered,
} from '../../../../../areas/setup/connectors';
import { NewConnector } from '../../../../../areas/setup/NewConnector';
import { EmptyState, ErrorState, PermissionDenied } from '../../../../../design';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { enabledPacks, readEdition } from '../../../../../lib/shell/reads';

export default async function NewConnectorPage() {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'connectors');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!can(session, MANAGE_CAPABILITY)) return <PermissionDenied capability={MANAGE_CAPABILITY} />;
  const { features } = await readEdition();
  const [first, ...rest] = kindsOffered(packs, features);
  const missing = <>
    {packs.includes(INVENTORY_PACK) ? null : <p>{NO_INVENTORY_TEXT}</p>}
    {features.includes(VENDOR_FEATURE) ? null : <p>{NO_VENDOR_TEXT}</p>}
  </>;
  return <>
    <h1>New connector</h1>
    <p><a href={CONNECTORS_PATH}>All connectors</a></p>
    {first === undefined ? <EmptyState title={NO_KIND_TITLE}>{missing}</EmptyState> : <>
      <p>{ADD_FIXED_TEXT}</p>
      {missing}
      <NewConnector tenantId={session.tenantId} kinds={[first, ...rest]} />
    </>}
  </>;
}
