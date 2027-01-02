import { type Column, CopyableId, DataTable, DetailPanel, EmptyState, StatusBadge, Timestamp } from '../../design';
import type { PolicyDiffView, TestRunView } from '../../lib/api/calls';
import { badgeOf } from '../operate/labels';
import { CASE_STATUS, CUT_TEXT, POLICIES_PATH, STALE_RUN_TEXT, TEMPLATE_TEST_OUTCOME, TIMED_OUT_TEXT, jsonText, testBadge, versionText } from './policies';

type TemplateTest = TestRunView['template_tests'][number];
type CaseResult = TestRunView['cases'][number];
const NO_PAGE = { filters: {}, invalid: false };

/** JSON from the API or the person as literal text in a frame, cut at 65,536 characters with a note. */
export function JsonBlock({ value, label }: { value: unknown; label: string }) {
  const shown = jsonText(value);
  return <>
    <pre className="ag-code ag-pre" aria-label={label}>{shown.text}</pre>
    {shown.cut ? <p className="ag-home-muted">{CUT_TEXT}</p> : null}
  </>;
}

const TEMPLATE_COLUMNS: readonly Column<TemplateTest>[] = [
  { key: 'name', header: 'Template test', cell: row => <code className="ag-code">{row.name}</code>, wrap: true },
  { key: 'outcome', header: 'Result', cell: row => <StatusBadge {...badgeOf(TEMPLATE_TEST_OUTCOME, row.outcome)} /> },
];
const CASE_COLUMNS: readonly Column<CaseResult>[] = [
  { key: 'name', header: 'Test case', cell: row => row.name, wrap: true },
  { key: 'status', header: 'Result', cell: row => <StatusBadge {...badgeOf(CASE_STATUS, row.status)} /> },
  { key: 'expected', header: 'Expected', cell: row => (row.expected_reason ? `${row.expected_outcome} (${row.expected_reason})` : row.expected_outcome) },
  { key: 'actual', header: 'Got', cell: row => (row.actual === null ? 'Not run' : [row.actual.outcome, ...row.actual.reasons].join(', ')), wrap: true },
];

/** The draft's last test run: the template's own tests and the person's cases, as the server ran them. */
export function TestRunPanel({ run }: { run: TestRunView | null }) {
  if (run === null) return <EmptyState title="Not tested yet">Test the draft to run the template&apos;s tests and your test cases on the server.</EmptyState>;
  const badge = testBadge(run);
  const fields = [
    { label: 'Result', value: <StatusBadge status={badge.status} label={badge.label} /> },
    { label: 'Ran', value: <Timestamp value={run.ran_at} /> },
    { label: 'Template tests failed', value: run.template_failed },
    { label: 'Test cases failed', value: run.cases_failed },
    { label: 'Tested with', value: run.source === 'run' && run.run_id ? <CopyableId value={run.run_id} label="agent run ID" /> : 'Your test cases' },
  ];
  return <DetailPanel title="Last test run" fields={fields}>
    {run.current ? null : <p>{STALE_RUN_TEXT}</p>}
    {run.timed_out ? <p>{TIMED_OUT_TEXT}</p> : null}
    {run.replay ? <p>Replayed decisions: {run.replay.totals.same} the same, {run.replay.totals.different} different, {run.replay.totals.not_evaluated} not evaluated, of {run.replay.totals.decisions}.</p> : null}
    <DataTable caption="Template tests" basePath={POLICIES_PATH} columns={TEMPLATE_COLUMNS} rows={run.template_tests} rowKey={row => row.name} page={NO_PAGE}
      empty={<EmptyState title="The template has no tests" />} />
    <DataTable caption="Test cases" basePath={POLICIES_PATH} columns={CASE_COLUMNS} rows={run.cases} rowKey={row => row.name} page={NO_PAGE}
      empty={<EmptyState title="No test cases" />} />
  </DetailPanel>;
}

/** A structured difference between two overlays: one block per changed setting. */
export function DiffPanel({ title, diff }: { title: string; diff: PolicyDiffView }) {
  return <DetailPanel title={title} fields={[
    { label: 'From', value: versionText(diff.from.version) },
    { label: 'To', value: diff.to.draft_id ? 'This draft' : versionText(diff.to.version) },
    { label: 'Summary', value: diff.summary },
  ]}>
    {diff.identical ? <p>No differences.</p> : null}
    {diff.template_changed ? <p>The template itself is different between these two.</p> : null}
    {diff.sections.map(section => <section key={section.property} aria-label={section.property}>
      <h3><code className="ag-code">{section.property}</code></h3>
      <JsonBlock value={{ added: section.added, removed: section.removed, changed: section.changed }} label={section.property} />
    </section>)}
  </DetailPanel>;
}
