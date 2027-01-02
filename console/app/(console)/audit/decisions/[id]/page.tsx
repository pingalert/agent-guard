import type { ReactNode } from 'react';
import { CopyableId, DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../design';
import {
  CALLER_TEXT, DECISION_CAPABILITY, DECISIONS_BASE, NONE_TEXT, RISK_DECISION_TEXT, decisionPath, explainOf, isDecisionId, relatedLinks, textOf,
} from '../../../../../areas/audit/decision';
import { DECISION_OUTCOME } from '../../../../../areas/audit/labels';
import { ReplayDecision } from '../../../../../areas/audit/ReplayDecision';
import { VerifySignature } from '../../../../../areas/audit/VerifySignature';
import { badgeOf } from '../../../../../areas/operate/labels';
import { runHref } from '../../../../../areas/operate/runs';
import { policyDecision } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';

const code = (value: string): ReactNode => <code className="ag-code">{value}</code>;
const idOrNone = (value: string | null, label: string): ReactNode => (value === null ? NONE_TEXT : <CopyableId value={value} label={label} />);
const codes = (values: readonly string[]): ReactNode => (values.length === 0 ? NONE_TEXT
  : <ul className="ag-inline-list">{values.map((value, index) => <li key={`${index}-${value}`}>{code(value)}</li>)}</ul>);

/** One policy decision: why it was made, what the policy saw, its signature and its replay. No poll: Refresh only. */
export default async function DecisionPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'decisions');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  if (!isDecisionId(id)) return <ErrorState variant="not_found" />;
  const outcome = await request(policyDecision, { id });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={DECISION_CAPABILITY} retryHref={decisionPath(id)} />;
  const d = outcome.data;
  if (d === null || typeof d !== 'object' || d.id !== id) return <ErrorState variant="retry" action={{ label: 'Try again', href: decisionPath(id) }} />;
  const explain = explainOf(d);
  const links = relatedLinks(session, packs, d);
  const runLinks = gateFor(session, packs, 'runs').kind === 'ok';
  const facts = [
    { label: 'Decided at', value: <Timestamp value={d.at} /> },
    { label: 'Outcome', value: <StatusBadge {...badgeOf(DECISION_OUTCOME, d.outcome)} /> },
    { label: 'Stage', value: explain.stage },
    { label: 'Reason', value: code(d.reason) },
    { label: 'All reasons', value: codes(explain.reasons) },
    { label: 'Capability', value: code(d.capability) },
    { label: 'Tool version', value: d.tool_version === null ? NONE_TEXT : String(d.tool_version) },
    { label: 'Environment', value: code(d.environment) },
    { label: 'Dry run', value: d.dry_run ? 'Yes' : 'No' },
    { label: 'Caller', value: textOf(CALLER_TEXT, d.principal_type) },
    { label: 'Agent', value: d.agent_id === null ? NONE_TEXT : d.agent_name ?? <CopyableId value={d.agent_id} label="agent ID" /> },
    { label: 'Run', value: idOrNone(d.agent_run_id, 'run ID') },
    { label: 'Risk score', value: d.risk_score === null ? NONE_TEXT : String(d.risk_score) },
    { label: 'Risk decision', value: d.risk_decision === null ? NONE_TEXT : textOf(RISK_DECISION_TEXT, d.risk_decision) },
    { label: 'Policy bundle', value: code(d.policy_bundle) },
    { label: 'Delegation', value: idOrNone(d.delegation_id, 'delegation ID') },
    { label: 'Request', value: <CopyableId value={d.request_id} label="request ID" /> },
    { label: 'Trace', value: idOrNone(d.trace_id, 'trace ID') },
    { label: 'Audit event', value: <CopyableId value={d.audit_event_id} label="audit event ID" /> },
    ...(d.alternative_tool !== null ? [{ label: 'Steered to', value: code(d.alternative_tool) }] : []),
  ];
  const page = { filters: {}, invalid: false };
  return <>
    <h1>Policy decision</h1>
    <p><a href={DECISIONS_BASE}>All policy decisions</a></p>
    <a className="ag-button" href={decisionPath(id)}>Refresh</a>
    <DetailPanel title="Decision" fields={facts}>
      {links.length > 0
        ? <nav aria-label="Related"><ul className="ag-inline-list">{links.map(link => <li key={link.label}><a href={link.href}>{link.label}</a></li>)}</ul></nav>
        : null}
    </DetailPanel>
    {explain.injection !== null ? <DetailPanel title="Injection evidence" fields={[
      { label: 'Score', value: explain.injection.score },
      { label: 'Origin', value: explain.injection.origin },
      { label: 'Signal', value: explain.injection.signal === null ? NONE_TEXT : code(explain.injection.signal) },
      { label: 'Method', value: explain.injection.method },
    ]} /> : null}
    <h2>History the policy saw</h2>
    <DataTable caption="Earlier calls" basePath={decisionPath(id)} page={page} rows={explain.history} rowKey={row => String(row.seq)}
      empty={<EmptyState title="No history">The stored policy input holds no earlier calls of this run.</EmptyState>}
      columns={[
        { key: 'seq', header: 'Seq', numeric: true, cell: row => String(row.seq) },
        { key: 'tool', header: 'Tool', wrap: true, cell: row => code(row.tool) },
        { key: 'outcome', header: 'Outcome', cell: row => <StatusBadge {...badgeOf(DECISION_OUTCOME, row.outcome)} /> },
        { key: 'taint', header: 'Taint labels', cell: row => (row.taint_labels.length === 0 ? NONE_TEXT
          : row.taint_labels.map((label, index) => <StatusBadge key={`${index}-${label}`} status="tainted" label={label} />)) },
        { key: 'at', header: 'At', cell: row => <Timestamp value={row.at} /> },
        { key: 'run', header: 'Run', cell: row => (row.run_id === null ? NONE_TEXT
          : runLinks ? <a href={runHref(row.run_id)}>{code(row.run_id)}</a> : <CopyableId value={row.run_id} label="run ID" />) },
      ]} />
    {explain.chain.length > 0 ? <>
      <h2>Chain checks</h2>
      <DataTable caption="Chain checks" basePath={decisionPath(id)} page={page} rows={explain.chain} rowKey={row => String(row.position)}
        columns={[
          { key: 'position', header: 'Position', numeric: true, cell: row => String(row.position) },
          { key: 'kind', header: 'Link', cell: row => row.kind },
          { key: 'id', header: 'ID', cell: row => idOrNone(row.id, 'link ID') },
          { key: 'result', header: 'Result', cell: row => row.text },
          { key: 'detail', header: 'Detail', wrap: true, cell: row => (row.field !== undefined ? `Differs in: ${row.field}`
            : row.have !== undefined || row.need !== undefined ? `Trust tier ${row.have ?? NONE_TEXT}, needs ${row.need ?? NONE_TEXT}` : NONE_TEXT) },
        ]} />
    </> : null}
    <VerifySignature decisionId={id} />
    <ReplayDecision decisionId={id} />
  </>;
}
