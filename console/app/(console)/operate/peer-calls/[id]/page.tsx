import { PEER_CALL_STATE, badgeOf } from '../../../../../areas/operate/labels';
import {
  ALL_PEER_CALLS_TEXT, PEER_CALL_HEADING, PEER_CALLS_PATH, REVOKE_CAPABILITY, SOURCE_TEXT, SUSPENDED_TEXT, TRUST_TIER_TEXT, agentNames, canRevoke, coverageOf, coverageText,
  nameOf, peerCallHref, peerCallState, readCoverage, readPeerCall,
} from '../../../../../areas/operate/peer-calls';
import { RevokePeerCall } from '../../../../../areas/operate/RevokePeerCall';
import { textOf } from '../../../../../areas/setup/roles';
import { CopyableId, type DetailField, DetailPanel, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../design';
import { a2aCoverage, agents, peerCall } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function PeerCallPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'peer-calls');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  const [outcome, covered, named] = await Promise.all([request(peerCall, { id }), request(a2aCoverage, {}), request(agents, {})]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability="agent.manage" retryHref={peerCallHref(id)} />;
  const call = readPeerCall(outcome.data);
  if (call === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: peerCallHref(id) }} />;
  const now = new Date();
  const shown = peerCallState(call, now);
  const badge = badgeOf(PEER_CALL_STATE, shown);
  const names = agentNames(named.kind === 'ok' ? named.data?.items : null);
  const coverage = covered.kind === 'ok' ? readCoverage(covered.data) : null;
  const caller = nameOf(names, call.caller_agent_id);
  const callee = nameOf(names, call.callee_agent_id);
  const fields: DetailField[] = [
    { label: 'State', value: <StatusBadge status={badge.status} label={badge.label} /> },
    { label: 'Caller', value: <>{caller} <CopyableId value={call.caller_agent_id} label="agent ID" /></> },
    { label: 'Callee', value: <>{callee} <CopyableId value={call.callee_agent_id} label="agent ID" /></> },
    { label: 'Capability', value: call.capability },
    { label: 'Environment', value: call.environment },
    { label: 'Trust tier', value: textOf(TRUST_TIER_TEXT, call.trust_tier, call.trust_tier) },
    { label: 'Depth', value: call.chain_depth },
    // Coverage counts live calls only, so a revoked one has no mode to show.
    ...(shown === 'revoked' ? [] : [{ label: 'Mode', value: coverageText(coverageOf(coverage, call.id)) }]),
    { label: 'Source', value: <>{textOf(SOURCE_TEXT, call.source_kind, call.source_kind)} <CopyableId value={call.source_id} /></> },
    { label: 'Root principal', value: <CopyableId value={call.root_principal_id} /> },
    { label: 'Created', value: <Timestamp value={call.created_at} /> },
  ];
  if (shown !== 'revoked') fields.push({ label: 'Expires', value: <Timestamp value={call.expires_at} /> });
  if (call.suspended_at) fields.push({ label: 'Suspended', value: <Timestamp value={call.suspended_at} /> });
  if (call.revoked_at) fields.push({ label: 'Revoked', value: <Timestamp value={call.revoked_at} /> });
  return <>
    <h1>{PEER_CALL_HEADING}</h1>
    <p><a href={PEER_CALLS_PATH}>{ALL_PEER_CALLS_TEXT}</a></p>
    <RefreshOnFocus />
    <DetailPanel title={`${caller} → ${callee}`} subtitle={<CopyableId value={call.id} />} fields={fields}
      actions={can(session, REVOKE_CAPABILITY)
        ? <RevokePeerCall target={{ id: call.id, caller, callee, capability: call.capability }} offered={canRevoke(session, call, now)} /> : undefined}>
      {shown === 'suspended' ? <p>{SUSPENDED_TEXT}</p> : null}
    </DetailPanel>
  </>;
}
