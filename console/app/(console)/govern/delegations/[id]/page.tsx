import { loadEffective } from '../../../../../areas/account/account';
import { CreatePeerCall } from '../../../../../areas/govern/CreatePeerCall';
import {
  ALL_DELEGATIONS_TEXT, DELEGATION_HEADING, DELEGATIONS_PATH, NONE_TEXT, READ_CAPABILITY, YOU_TEXT, calleeOptions, delegationHref,
  delegationMode, delegationState, mayCreatePeerCall, readDelegation,
} from '../../../../../areas/govern/delegations';
import { DELEGATION_STATE, SPONSOR_STATUS } from '../../../../../areas/govern/labels';
import { RevokeDelegation } from '../../../../../areas/govern/RevokeDelegation';
import { agentHref } from '../../../../../areas/operate/agents';
import { badgeOf } from '../../../../../areas/operate/labels';
import { PEER_CALLS_PATH, agentNames, nameOf } from '../../../../../areas/operate/peer-calls';
import { CopyableId, type DetailField, DetailPanel, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../design';
import { agents, delegation as delegationCall } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function DelegationPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'delegations');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  const [outcome, named] = await Promise.all([request(delegationCall, { id }), request(agents, {})]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={delegationHref(id)} />;
  const grant = readDelegation(outcome.data);
  if (grant === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: delegationHref(id) }} />;
  const now = new Date();
  const shown = delegationState(grant, now);
  // Revoke follows the RBAC explanation, read only for a grant that can still be revoked.
  const effective = shown === 'active' ? await loadEffective() : null;
  const mode = shown === 'active' ? delegationMode(session, effective?.kind === 'ok' ? effective.data : null) : 'none';
  const items = named.kind === 'ok' ? named.data?.items : null;
  const names = agentNames(items);
  const grantee = nameOf(names, grant.grantee_principal_id);
  const fields: DetailField[] = [
    { label: 'State', value: <StatusBadge {...badgeOf(DELEGATION_STATE, shown)} /> },
    { label: 'Agent', value: <>{grantee} <CopyableId value={grant.grantee_principal_id} label="agent ID" /></> },
    { label: 'Grantor', value: <>{grant.grantor_principal_id === session.principalId ? `${YOU_TEXT} ` : null}<CopyableId value={grant.grantor_principal_id} label="principal ID" /></> },
    { label: 'Tools', value: grant.capabilities.join(', ') },
    { label: 'Environments', value: grant.environments.join(', ') },
    { label: 'Sponsor', value: <><StatusBadge {...badgeOf(SPONSOR_STATUS, grant.sponsor_status)} /> <CopyableId value={grant.sponsor_principal_id} label="principal ID" /></> },
    { label: 'Chain depth', value: grant.chain_depth },
    { label: 'Extends', value: grant.parent_delegation_id ? <a href={delegationHref(grant.parent_delegation_id)}>{grant.parent_delegation_id}</a> : NONE_TEXT },
    { label: 'Not before', value: <Timestamp value={grant.not_before} /> },
    { label: 'Expires', value: <Timestamp value={grant.expires_at} /> },
    { label: 'Created', value: <Timestamp value={grant.created_at} /> },
  ];
  const links = [
    gateFor(session, packs, 'agents').kind === 'ok' ? <li key="agent"><a href={agentHref(grant.grantee_principal_id)}>The agent</a></li> : null,
    gateFor(session, packs, 'peer-calls').kind === 'ok' ? <li key="peer-calls"><a href={PEER_CALLS_PATH}>Peer calls</a></li> : null,
  ].filter(link => link !== null);
  return <>
    <h1>{DELEGATION_HEADING}</h1>
    <p><a href={DELEGATIONS_PATH}>{ALL_DELEGATIONS_TEXT}</a></p>
    <RefreshOnFocus />
    <DetailPanel title={grantee} subtitle={<CopyableId value={grant.id} />} fields={fields}
      actions={mode !== 'none' ? <RevokeDelegation target={{ id: grant.id, grantee, capabilities: grant.capabilities }} mode={mode} /> : undefined}>
      {links.length > 0 ? <ul className="ag-inline-list">{links}</ul> : null}
    </DetailPanel>
    {mayCreatePeerCall(session, grant, packs, now)
      ? <CreatePeerCall source={{ id: grant.id, callerId: grant.grantee_principal_id, callerName: grantee, capabilities: grant.capabilities,
        environments: grant.environments }} callees={calleeOptions(items, grant.grantee_principal_id)} />
      : null}
  </>;
}
