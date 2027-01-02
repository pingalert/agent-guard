import { CopyableId, DetailPanel, type DetailField, EmptyState, ErrorState, StatusBadge, Timestamp } from '../../../../../design';
import { ChangeRequestDecision } from '../../../../../areas/govern/ChangeRequestDecision';
import { NO_EFFECT_TEXT } from '../../../../../areas/govern/break-glass';
import {
  ALL_CHANGE_REQUESTS_TEXT, CHANGE_REQUEST_HEADING, CHANGE_REQUESTS_PATH, OFF_TITLE, OFF_TEXT,
  ALREADY_APPROVED_TEXT, BASE_GONE_TEXT, DECIDE_CAPABILITY, LEAD_NOTE, OWN_REQUEST_TEXT, SUMMARY_ONLY_TEXT, approvalsText, changeRequestHref, changeRequestRows,
  decisionsFor, kindText, waitsForAnother,
} from '../../../../../areas/govern/change-requests';
import { CHANGE_STATE, EXECUTION_STATE } from '../../../../../areas/govern/labels';
import { Person, Subject, readNames } from '../../../../../areas/govern/names';
import { baseMapping, payloadFields } from '../../../../../areas/govern/payloads';
import { ReviewPanel, readReview } from '../../../../../areas/govern/ReviewPanel';
import { badgeOf } from '../../../../../areas/operate/labels';
import { MappingTable } from '../../../../../areas/setup/MappingEditor';
import { diffSummary, mappingDiff, parseRoleMappingPayload } from '../../../../../areas/setup/roles';
import { changeRequest } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { changeRequestsOn } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function ChangeRequestPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const { id } = await params;
  const outcome = await request(changeRequest, { id });
  if (outcome.kind === 'not_found' && !changeRequestsOn(await enabledPacks())) return <EmptyState title={OFF_TITLE}><p>{OFF_TEXT}</p></EmptyState>;
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={DECIDE_CAPABILITY} retryHref={changeRequestHref(id)} />;
  const change = outcome.data;
  // The fields every decision reads must read, or nothing is shown as decidable.
  if (changeRequestRows([change]) === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: changeRequestHref(id) }} />;
  const mine = change.maker_principal_id === session.principalId;
  const names = readNames(change.names);
  const details = payloadFields(change.kind, change.payload, { killLinks: can(session, 'kill.manage'), names });
  const review = readReview(change.kind, change.review);
  const decisions = decisionsFor(session, change, new Date(), details !== null, review.kind !== 'unreadable');
  const fields: DetailField[] = [
    { label: 'State', value: <StatusBadge {...badgeOf(CHANGE_STATE, change.state)} /> },
    { label: 'Subject', value: <Subject kind={change.kind} subject={change.subject} payload={change.payload} names={names} /> },
    { label: 'Requested by', value: <Person id={change.maker_principal_id} names={names} me={session.principalId} /> },
    { label: 'Requested', value: <Timestamp value={change.created_at} /> },
    { label: 'Expires', value: <Timestamp value={change.expires_at} /> },
  ];
  if (change.state === 'pending') fields.push({ label: 'Approvals', value: approvalsText(change.approver_principal_ids.length, change.approvals_required) });
  if (change.approver_principal_ids.length > 0) fields.push({ label: 'Approved by', value: <ul className="ag-inline-list">
    {change.approver_principal_ids.map(id => <li key={id}><Person id={id} names={names} me={session.principalId} /></li>)}
  </ul> });
  if (change.state === 'approved') fields.push({ label: 'Result', value: <StatusBadge {...badgeOf(EXECUTION_STATE, change.execution_state)} /> });
  if (change.checker_principal_id) fields.push({ label: 'Decided by', value: <Person id={change.checker_principal_id} names={names} me={session.principalId} /> });
  if (change.decided_at) fields.push({ label: 'Decided', value: <Timestamp value={change.decided_at} /> });
  if (change.kind === 'break_glass') {
    if (change.grant_expires_at) fields.push({ label: 'Grant ends', value: <Timestamp value={change.grant_expires_at} /> });
    fields.push({ label: 'Renewal chain reset', value: change.chain_reset ? 'Yes' : 'No' });
  }
  let note: string | null = null;
  if (mine && change.state === 'pending') note = OWN_REQUEST_TEXT;
  else if (waitsForAnother(session, change)) note = ALREADY_APPROVED_TEXT;
  else if (decisions.length > 0 && !can(session, DECIDE_CAPABILITY)) note = LEAD_NOTE;
  const proposed = change.kind === 'role_mapping' && details !== null ? parseRoleMappingPayload(change.payload) : null;
  const base = proposed ? baseMapping(change.base_document) : null;
  return <>
    <h1>{CHANGE_REQUEST_HEADING}</h1>
    <p><a href={CHANGE_REQUESTS_PATH}>{ALL_CHANGE_REQUESTS_TEXT}</a></p>
    <DetailPanel title={kindText(change.kind)} subtitle={<CopyableId value={change.id} />} fields={fields}>
      {note ? <p>{note}</p> : null}
      {change.kind === 'break_glass' ? <p>{NO_EFFECT_TEXT}</p> : null}
      <ChangeRequestDecision id={change.id} kind={change.kind} decisions={decisions} />
    </DetailPanel>
    <DetailPanel title="What changes" fields={details ?? []}>
      {details === null ? <p>{SUMMARY_ONLY_TEXT}</p> : null}
      {proposed ? <>
        <p>{base ? `Changes from revision ${proposed.baseRevision}: ${diffSummary(mappingDiff(base, proposed.document))}.` : BASE_GONE_TEXT}</p>
        <MappingTable document={proposed.document} bootstrapGroup={null} caption="Proposed mapping" />
        {base ? <MappingTable document={base} bootstrapGroup={null} caption={`Revision ${proposed.baseRevision}, which this replaces`} /> : null}
      </> : null}
    </DetailPanel>
    {details === null ? null : <ReviewPanel kind={change.kind} review={review} payload={change.payload} names={names} waiting={change.state === 'pending'} />}
  </>;
}
