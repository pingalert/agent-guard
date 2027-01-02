import {
  ACTION_TEXT, ADVISOR_PATH, RULE_NAME, RULE_TEXT, advisorHref, draftHref, isAdvisorId, mayDraft, mayReadAdvisor, readProposal,
} from '../../../../../../areas/govern/advisor';
import { AdvisorActions } from '../../../../../../areas/govern/AdvisorActions';
import { PROPOSAL_STATE } from '../../../../../../areas/govern/labels';
import { badgeOf } from '../../../../../../areas/operate/labels';
import { textOf } from '../../../../../../areas/setup/roles';
import { CopyableId, type DetailField, DetailPanel, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../../design';
import { advisorProposal } from '../../../../../../lib/api/calls';
import { request } from '../../../../../../lib/api/request';
import { gateFor } from '../../../../../../lib/nav';
import { getSession } from '../../../../../../lib/session/session';
import { OutcomeState } from '../../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../../lib/shell/reads';

const person = (id: string, me: string) => (id === me ? 'You' : <CopyableId value={id} label="principal ID" />);

export default async function AdvisorProposalPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'policies');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!mayReadAdvisor(session)) return <PermissionDenied capability="agent.manage" />;
  const { id } = await params;
  if (!isAdvisorId(id)) return <ErrorState variant="not_found" />;
  const outcome = await request(advisorProposal, { id });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability="agent.manage" retryHref={advisorHref(id)} />;
  const proposal = readProposal(outcome.data);
  if (proposal === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: advisorHref(id) }} />;
  const badge = badgeOf(PROPOSAL_STATE, proposal.status);
  const { counts } = proposal.evidence;
  const actionParams = proposal.action.params;
  const fields: DetailField[] = [
    { label: 'Status', value: <StatusBadge status={badge.status} label={badge.label} /> },
    { label: 'Rule', value: textOf(RULE_NAME, proposal.rule, proposal.rule) },
    { label: 'Capability', value: proposal.capability },
    { label: 'Agent', value: proposal.agent_name ?? (proposal.agent_id ? <CopyableId value={proposal.agent_id} label="agent ID" /> : 'Any agent') },
    { label: 'Suggested change', value: textOf(ACTION_TEXT, proposal.action.kind, proposal.action.kind) },
    { label: 'Raised', value: <Timestamp value={proposal.created_at} /> },
  ];
  if (typeof actionParams.max_per_day === 'number') fields.push({ label: 'Daily limit', value: String(actionParams.max_per_day) });
  if (typeof actionParams.delegation_id === 'string') fields.push({ label: 'Delegation', value: <CopyableId value={actionParams.delegation_id} label="delegation ID" /> });
  if (proposal.reason !== null) fields.push({ label: 'Denial reason', value: proposal.reason });
  if (proposal.dismissed_by !== null) fields.push({ label: 'Dismissed by', value: person(proposal.dismissed_by, session.principalId) });
  if (proposal.dismissed_at !== null) fields.push({ label: 'Dismissed', value: <Timestamp value={proposal.dismissed_at} /> });
  if (proposal.dismiss_reason !== null) fields.push({ label: 'Reason for dismissing', value: proposal.dismiss_reason });
  if (proposal.converted_by !== null) fields.push({ label: 'Added by', value: person(proposal.converted_by, session.principalId) });
  if (proposal.converted_at !== null) fields.push({ label: 'Added', value: <Timestamp value={proposal.converted_at} /> });
  if (proposal.draft_id !== null) fields.push({ label: 'Policy draft', value: <a href={draftHref(proposal.draft_id)}>Open the draft</a> });
  // Mounted whatever the status, so the answer that closed the suggestion stays on screen after the refresh.
  const actions = mayDraft(session)
    ? <AdvisorActions id={proposal.id} title={proposal.title} convertible={proposal.action.convertible} open={proposal.status === 'open'} /> : undefined;
  return <>
    <h1>Suggestion</h1>
    <p><a href={ADVISOR_PATH}>All suggestions</a></p>
    <RefreshOnFocus />
    <DetailPanel title={proposal.title} subtitle={<CopyableId value={proposal.id} />} fields={fields} actions={actions}>
      <p>{proposal.summary}</p>
      <p className="ag-home-muted">{textOf(RULE_TEXT, proposal.rule, '')}</p>
    </DetailPanel>
    <DetailPanel title="Evidence" fields={[
      { label: 'From', value: <Timestamp value={proposal.evidence.from} /> },
      { label: 'To', value: <Timestamp value={proposal.evidence.to} /> },
      { label: 'Calls', value: String(counts.calls) },
      { label: 'Allowed', value: String(counts.allowed) },
      { label: 'Denied', value: String(counts.denied) },
      { label: 'Held', value: String(counts.held) },
      { label: 'Approved', value: String(counts.approved) },
    ]}>
      {proposal.evidence.sample_decision_ids.length > 0 ? <ul className="ag-inline-list" aria-label="Sample decisions">
        {proposal.evidence.sample_decision_ids.map(decision => <li key={decision}><CopyableId value={decision} label="decision ID" /></li>)}
      </ul> : null}
    </DetailPanel>
  </>;
}
