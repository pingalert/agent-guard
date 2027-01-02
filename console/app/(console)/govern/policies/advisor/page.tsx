import {
  ADVISOR_FILTERS, ADVISOR_PATH, INTRO_TEXT, POLICIES_PATH, RULE_NAME, advisorHref, advisorPage, advisorQuery, mayDraft, mayReadAdvisor,
  readProposalPage,
} from '../../../../../areas/govern/advisor';
import { RunAdvisor } from '../../../../../areas/govern/AdvisorActions';
import { PROPOSAL_STATE } from '../../../../../areas/govern/labels';
import { badgeOf } from '../../../../../areas/operate/labels';
import { searchParamsOf, textOf } from '../../../../../areas/setup/roles';
import { CopyableId, DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../design';
import { advisorProposals, advisorStatus } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

const STATUS_OPTIONS = ADVISOR_FILTERS.status.map(value => ({ value, label: badgeOf(PROPOSAL_STATE, value).label }));
const RULE_OPTIONS = ADVISOR_FILTERS.rule.map(value => ({ value, label: RULE_NAME[value] }));

export default async function AdvisorPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'policies');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!mayReadAdvisor(session)) return <PermissionDenied capability="agent.manage" />;
  const page = advisorPage(searchParamsOf(await searchParams));
  if (page.invalid) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: ADVISOR_PATH }} />;
  const [status, list] = await Promise.all([request(advisorStatus, {}), request(advisorProposals, {}, { query: advisorQuery(page) })]);
  if (list.kind !== 'ok') return <OutcomeState outcome={list} capability="agent.manage" retryHref={ADVISOR_PATH} />;
  const proposals = readProposalPage(list.data);
  if (proposals === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: ADVISOR_PATH }} />;
  const runner = status.kind === 'ok' && status.data && typeof status.data === 'object' ? status.data : null;
  return <>
    <h1>Policy advisor</h1>
    <p><a href={POLICIES_PATH}>Policies</a></p>
    <p>{INTRO_TEXT}</p>
    <RefreshOnFocus />
    <DetailPanel title="Advisor runs" actions={mayDraft(session) ? <RunAdvisor /> : undefined} fields={[
      { label: 'Scheduled runs', value: runner === null ? 'Unknown' : runner.enabled === true ? 'On' : 'Off' },
      { label: 'Window', value: typeof runner?.window_days === 'number' ? `${runner.window_days} days` : 'Unknown' },
      { label: 'Last run', value: typeof runner?.last_run_at === 'string' ? <Timestamp value={runner.last_run_at} /> : runner === null ? 'Unknown' : 'Never' },
      { label: 'Open suggestions', value: typeof runner?.open === 'number' ? String(runner.open) : 'Unknown' },
    ]} />
    <DataTable caption="Suggestions" basePath={ADVISOR_PATH} page={page} rows={proposals.rows} rowKey={row => row.id}
      nextCursor={proposals.nextCursor} empty={<EmptyState title="No suggestions to show" />}
      filters={[{ key: 'status', label: 'Status', options: STATUS_OPTIONS }, { key: 'rule', label: 'Rule', options: RULE_OPTIONS }]}
      columns={[
        { key: 'rule', header: 'Rule', cell: row => <a href={advisorHref(row.id)}>{textOf(RULE_NAME, row.rule, row.rule)}</a> },
        { key: 'title', header: 'Suggestion', wrap: true, cell: row => row.title },
        { key: 'capability', header: 'Capability', cell: row => row.capability },
        { key: 'agent', header: 'Agent', cell: row => row.agent_name ?? (row.agent_id ? <CopyableId value={row.agent_id} label="agent ID" /> : 'Any agent') },
        { key: 'status', header: 'Status', cell: row => {
          const badge = badgeOf(PROPOSAL_STATE, row.status);
          return <StatusBadge status={badge.status} label={badge.label} />;
        } },
        { key: 'created', header: 'Raised', cell: row => <Timestamp value={row.created_at} /> },
      ]} />
  </>;
}
