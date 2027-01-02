import { LISTING_STATE } from '../../../../../areas/govern/labels';
import { ApproveListing, CloneListing } from '../../../../../areas/govern/ListingActions';
import {
  CONTROL_TEXT, KIND_TEXT, MARKETPLACE_PATH, NO_SBOM_TEXT, NOT_APPROVED_TEXT, NOT_SIGNED_TEXT, READ_CAPABILITY, STATEMENT_CUT_TEXT,
  canApprove, canClone, listingHref, readListing, statementOf,
} from '../../../../../areas/govern/marketplace';
import { badgeOf } from '../../../../../areas/operate/labels';
import { sponsorOptions } from '../../../../../areas/operate/agents';
import { agentNames, nameOf } from '../../../../../areas/operate/peer-calls';
import { principalNames } from '../../../../../areas/setup/bindings';
import { textOf } from '../../../../../areas/setup/roles';
import { CopyableId, DetailPanel, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../design';
import { agents, marketplaceListing } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function ListingPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'marketplace');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  const [outcome, named] = await Promise.all([request(marketplaceListing, { id }), request(agents, {})]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={listingHref(id)} />;
  const listing = readListing(outcome.data);
  if (listing === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: listingHref(id) }} />;
  const name = nameOf(agentNames(named.kind === 'ok' ? named.data?.items : null), listing.agent_id);
  const cloning = canClone(session, listing);
  const people = cloning && can(session, 'directory.read') ? sponsorOptions(await principalNames(), '') : [];
  const statement = statementOf(listing.signed_statement);
  const target = { id: listing.id, name };
  return <>
    <h1>Marketplace listing</h1>
    <p><a href={MARKETPLACE_PATH}>All listings</a></p>
    <RefreshOnFocus />
    <DetailPanel title={name} subtitle={<CopyableId value={listing.id} label="listing ID" />} fields={[
      { label: 'State', value: <StatusBadge {...badgeOf(LISTING_STATE, listing.state)} /> },
      { label: 'Kind', value: textOf(KIND_TEXT, listing.kind, listing.kind) },
      { label: 'Agent', value: <CopyableId value={listing.agent_id} label="agent ID" /> },
      { label: 'Agent version', value: <CopyableId value={listing.agent_version_id} label="version ID" /> },
      { label: 'Control mode', value: textOf(CONTROL_TEXT, listing.control_mode, listing.control_mode) },
      { label: 'Artifact digest', value: <CopyableId value={listing.artifact_digest} label="digest" /> },
      { label: 'Config digest', value: <CopyableId value={listing.config_digest} label="digest" /> },
      { label: 'SBOM digest', value: listing.sbom_digest ? <CopyableId value={listing.sbom_digest} label="digest" /> : NO_SBOM_TEXT },
      { label: 'Signing key', value: listing.signing_key_id ?? NOT_SIGNED_TEXT },
      { label: 'Submitted', value: <Timestamp value={listing.created_at} /> },
      { label: 'Approved', value: listing.approved_at ? <Timestamp value={listing.approved_at} /> : NOT_APPROVED_TEXT },
    ]} />
    <DetailPanel title="Signed statement" fields={[]}>
      <pre className="ag-pre">{statement.text}</pre>
      {statement.cut ? <p className="ag-field-hint">{STATEMENT_CUT_TEXT}</p> : null}
    </DetailPanel>
    {canApprove(session, listing) ? <DetailPanel title="Approve" fields={[]}><ApproveListing listing={target} /></DetailPanel> : null}
    {cloning ? <DetailPanel title="Clone" fields={[]}><CloneListing listing={target} people={people} me={session.principalId} /></DetailPanel> : null}
  </>;
}
