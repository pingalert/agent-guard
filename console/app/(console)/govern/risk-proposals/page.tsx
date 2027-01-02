import { PROPOSAL_STATE } from '../../../../areas/govern/labels';
import { RiskDecision } from '../../../../areas/govern/RiskDecision';
import {
  INTRO_TEXT, KIND_TEXT, PROPOSE_PATH, RISK_FILTERS, RISK_PATH, type RiskProposalView, readRiskPage, riskMode, riskPage, riskQuery, subjectKey,
  subjectText, valueText,
} from '../../../../areas/govern/risk-proposals';
import { badgeOf } from '../../../../areas/operate/labels';
import { agentNames } from '../../../../areas/operate/peer-calls';
import { searchParamsOf, textOf } from '../../../../areas/setup/roles';
import { CopyableId, DataTable, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../design';
import { agents, agentTrust, rbacEffective, riskProposals, toolBlast } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

/** The current value of each pending proposal's subject: null when it has none yet (404); left out when it could not be read. */
async function currentValues(rows: readonly RiskProposalView[]): Promise<Map<string, number | null>> {
  const subjects = new Map<string, RiskProposalView['subject']>();
  for (const row of rows) {
    const key = subjectKey(row.kind, row.subject);
    if (row.state === 'pending' && key !== null) subjects.set(key, row.subject);
  }
  const values = new Map<string, number | null>();
  await Promise.all([...subjects].map(async ([key, subject]) => {
    if (typeof subject === 'string') {
      const outcome = await request(agentTrust, { agent_id: subject });
      if (outcome.kind === 'ok' && typeof outcome.data?.trust_score === 'number') values.set(key, outcome.data.trust_score);
      else if (outcome.kind === 'not_found') values.set(key, null);
    } else {
      const outcome = await request(toolBlast, { name: subject.tool_name, version: subject.tool_version });
      if (outcome.kind === 'ok' && typeof outcome.data?.blast_radius === 'number') values.set(key, outcome.data.blast_radius);
      else if (outcome.kind === 'not_found') values.set(key, null);
    }
  }));
  return values;
}

export default async function RiskProposalsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'risk-proposals');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = riskPage(searchParamsOf(await searchParams));
  if (page.invalid) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: RISK_PATH }} />;
  const [list, named, effective] = await Promise.all([
    request(riskProposals, {}, { query: riskQuery(page) }), request(agents, {}),
    request(rbacEffective, {}, { query: { action: 'riskcontext.reject' } }),
  ]);
  if (list.kind !== 'ok') return <OutcomeState outcome={list} capability="agent.manage" retryHref={RISK_PATH} />;
  const proposals = readRiskPage(list.data);
  if (proposals === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: RISK_PATH }} />;
  const names = agentNames(named.kind === 'ok' ? named.data?.items : null);
  const actions = effective.kind === 'ok' && Array.isArray(effective.data?.actions) ? effective.data.actions : null;
  const current = await currentValues(proposals.rows);
  const now = new Date();
  return <>
    <h1>Risk proposals</h1>
    <p>{INTRO_TEXT}</p>
    <p><a className="ag-button ag-button-primary" href={PROPOSE_PATH}>Propose a change</a></p>
    <RefreshOnFocus />
    <DataTable caption="Risk proposals" basePath={RISK_PATH} page={page} rows={proposals.rows} rowKey={row => row.id}
      nextCursor={proposals.nextCursor} empty={<EmptyState title="No risk proposals to show" />}
      filters={[{ key: 'state', label: 'State', options: RISK_FILTERS.state.map(value => ({ value, label: badgeOf(PROPOSAL_STATE, value).label })) }]}
      columns={[
        { key: 'kind', header: 'Change', cell: row => textOf(KIND_TEXT, row.kind, row.kind) },
        { key: 'subject', header: 'Subject', wrap: true, cell: row => subjectText(row, names) },
        { key: 'value', header: 'Value', cell: row => valueText(row, current.get(subjectKey(row.kind, row.subject) ?? '')) },
        { key: 'state', header: 'State', cell: row => {
          const badge = badgeOf(PROPOSAL_STATE, row.state);
          return <StatusBadge status={badge.status} label={badge.label} />;
        } },
        { key: 'by', header: 'Proposed by', cell: row => (row.proposed_by === session.principalId ? 'You' : <CopyableId value={row.proposed_by} label="principal ID" />) },
        { key: 'created', header: 'Proposed', cell: row => <Timestamp value={row.created_at} /> },
        { key: 'expires', header: 'Expires', cell: row => <Timestamp value={row.expires_at} /> },
        { key: 'decide', header: 'Decision', wrap: true, cell: row => (
          <RiskDecision id={row.id} label={`${textOf(KIND_TEXT, row.kind, row.kind)} of ${subjectText(row, names)}`} mode={riskMode(session, actions, row, now)} />
        ) },
      ]} />
  </>;
}
