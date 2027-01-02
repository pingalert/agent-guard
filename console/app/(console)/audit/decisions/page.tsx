import {
  DECISION_CAPABILITY, DECISION_FILTERS, DECISIONS_HEADING, DECISIONS_INTRO, DECISIONS_PATH, MORE_GROUPS_TEXT, NO_DECISIONS_TEXT,
  ONLY_AGENT_TEXT, SUMMARY_TITLE, TOP_REASONS_CAPTION, agentOptions, decisionHref, decisionQuery, filterHref, filterableReason, summaryOf,
  summaryQuery,
} from '../../../../areas/audit/decisions';
import { type FilterField, FilterForm } from '../../../../areas/audit/FilterForm';
import { DECISION_OUTCOME, STAGE_TEXT, fixedText } from '../../../../areas/audit/labels';
import { WINDOW_PRESETS, presetWindow } from '../../../../areas/audit/query';
import { badgeOf } from '../../../../areas/operate/labels';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp, utcTitle } from '../../../../design';
import { type PolicyDecisionView, agents, policyDecisionSummary, policyDecisions } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../lib/shell/reads';

type Reason = { reason: string; count: number; lastAt: string };

export default async function DecisionsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'decisions');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const params = searchParamsOf(await searchParams);
  const now = new Date();
  const { query, page, invalid } = decisionQuery(params, now);
  if (invalid) {
    return <><h1>{DECISIONS_HEADING}</h1><ErrorState variant="bad_address" action={{ label: 'Show the first page', href: DECISIONS_PATH }} /></>;
  }
  const roster = can(session, 'agent.manage') && packs.includes('agp.core');
  const [listed, summary, known] = await Promise.all([
    request(policyDecisions, {}, { query }),
    request(policyDecisionSummary, {}, { query: summaryQuery(page) }),
    roster ? request(agents, {}) : null,
  ]);
  if (listed.kind !== 'ok') return <OutcomeState outcome={listed} capability={DECISION_CAPABILITY} retryHref={DECISIONS_PATH} />;
  if (summary.kind !== 'ok') return <OutcomeState outcome={summary} capability={DECISION_CAPABILITY} retryHref={DECISIONS_PATH} />;
  if (!Array.isArray(listed.data?.items) || !Array.isArray(summary.data?.groups)) {
    return <ErrorState variant="retry" action={{ label: 'Try again', href: DECISIONS_PATH }} />;
  }
  const totals = summaryOf(summary.data);
  const { from, to, ...values } = page.filters;
  const roll = known?.kind === 'ok' && Array.isArray(known.data?.items) ? known.data.items : null;
  const fields: FilterField[] = [
    { kind: 'select', name: 'outcome', label: 'Outcome', options: DECISION_FILTERS.outcome.map(value => ({ value, label: DECISION_OUTCOME[value].label })) },
    { kind: 'select', name: 'stage', label: 'Stage', options: DECISION_FILTERS.stage.map(value => ({ value, label: STAGE_TEXT[value] })) },
    roll !== null ? { kind: 'select', name: 'agent_id', label: 'Agent', options: agentOptions(roll, values.agent_id) } : { kind: 'text', name: 'agent_id', label: 'Agent ID' },
    { kind: 'text', name: 'capability', label: 'Capability' },
    { kind: 'text', name: 'reason', label: 'Reason code' },
    { kind: 'text', name: 'run_id', label: 'Run ID' },
    { kind: 'text', name: 'policy_bundle', label: 'Policy bundle' },
  ];
  const search = params.toString();
  const reasons: Reason[] = totals.topReasons;
  const decisions: PolicyDecisionView[] = listed.data.items;
  return <>
    <h1>{DECISIONS_HEADING}</h1>
    <p>{DECISIONS_INTRO}</p>
    <a className="ag-button" href={search === '' ? DECISIONS_PATH : `${DECISIONS_PATH}?${search}`}>Refresh</a>
    <FilterForm basePath={DECISIONS_PATH} window={{ from, to }} values={values} fields={fields}
      presets={WINDOW_PRESETS.map(([id, label]) => ({ label, window: presetWindow(id, now) }))} />
    <DetailPanel title={SUMMARY_TITLE} subtitle={`${utcTitle(new Date(from))} to ${utcTitle(new Date(to))}`}
      fields={[{ label: 'Total', value: String(totals.total) },
        ...totals.byOutcome.map(({ outcome, count }) => ({ label: DECISION_OUTCOME[outcome].label, value: String(count) }))]}>
      <DataTable caption={TOP_REASONS_CAPTION} basePath={DECISIONS_PATH} page={{ filters: {}, invalid: false }} rows={reasons}
        rowKey={row => row.reason} empty={<EmptyState title={NO_DECISIONS_TEXT} />}
        columns={[
          { key: 'reason', header: 'Reason', wrap: true, cell: row => (filterableReason(row.reason)
            ? <a href={filterHref(page.filters, 'reason', row.reason)}><code className="ag-code">{row.reason}</code></a>
            : <code className="ag-code">{row.reason}</code>) },
          { key: 'count', header: 'Decisions', numeric: true, cell: row => String(row.count) },
          { key: 'last', header: 'Last seen', cell: row => <Timestamp value={row.lastAt} /> },
        ]} />
      {totals.truncated ? <p>{MORE_GROUPS_TEXT}</p> : null}
    </DetailPanel>
    <DataTable caption={DECISIONS_HEADING} basePath={DECISIONS_PATH} page={page} rows={decisions}
      nextCursor={listed.data.next_cursor} rowKey={row => row.id} empty={<EmptyState title={NO_DECISIONS_TEXT} />}
      columns={[
        { key: 'at', header: 'At', cell: row => <a href={decisionHref(row.id)}><Timestamp value={row.at} /></a> },
        { key: 'outcome', header: 'Outcome', cell: row => <StatusBadge {...badgeOf(DECISION_OUTCOME, row.outcome)} /> },
        { key: 'stage', header: 'Stage', cell: row => fixedText(STAGE_TEXT, row.stage) ?? <code className="ag-code">{row.stage}</code> },
        { key: 'capability', header: 'Capability', wrap: true, cell: row => <code className="ag-code">{row.capability}</code> },
        { key: 'agent', header: 'Agent', wrap: true, cell: row => (row.agent_id === null ? 'None' : <>
          {row.agent_name ?? <code className="ag-code">{row.agent_id}</code>} <a href={filterHref(page.filters, 'agent_id', row.agent_id)}>{ONLY_AGENT_TEXT}</a>
        </>) },
        { key: 'reason', header: 'Reason', wrap: true, cell: row => <code className="ag-code">{row.reason}</code> },
        { key: 'risk', header: 'Risk score', numeric: true, cell: row => (row.risk_score === null ? 'None' : String(row.risk_score)) },
        { key: 'dry-run', header: 'Dry run', cell: row => (row.dry_run ? 'Yes' : 'No') },
      ]} />
  </>;
}
