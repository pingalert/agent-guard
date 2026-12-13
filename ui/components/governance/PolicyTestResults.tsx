/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// the result of the last server test run: the template's own tests and each of the draft's
// cases (expected against actual outcome and reasons), with a stale marker when the draft changed
// after the run. Server-safe.
import { utc } from '../../lib/api/gov';
import type { TestRun } from '../../lib/api/policy';
import { Badge, type BadgeTone } from '../ui/Badge';
import { DataTable } from '../ui/DataTable';
import { Alert } from '../ui/States';

const TEST_TONE: Readonly<Record<string, BadgeTone>> = { pass: 'success', fail: 'danger', error: 'danger', timeout: 'warning' };
const CASE_TONE: Readonly<Record<string, BadgeTone>> = { passed: 'success', failed: 'danger', not_run: 'warning' };
const CASE_LABEL: Readonly<Record<string, string>> = { passed: 'Passed', failed: 'Failed', not_run: 'Not run' };

export function TestResults({ run }: { run: TestRun | null }) {
  if (!run) return <p className="muted" data-testid="test-run-none">The tests have not been run on this draft. Save your changes, then run the tests.</p>;
  return <div className="stack" data-testid="test-run">
    <div className="button-row">
      {run.passed ? <Badge tone="success">All passed</Badge> : <Badge tone="danger">Did not pass</Badge>}
      {run.current ? null : <Badge tone="warning" data-testid="test-run-stale">Stale</Badge>}
      <span className="muted small">Ran {utc(run.ran_at)}: {run.template_failed} template test{run.template_failed === 1 ? '' : 's'} and {run.cases_failed} case{run.cases_failed === 1 ? '' : 's'} failed.</span>
    </div>
    {run.current ? null : <Alert tone="warning">The draft changed after this run, so these results describe an older version. Run the tests again before proposing.</Alert>}
    {run.timed_out ? <Alert tone="warning">The run ran out of time; the cases marked &quot;Not run&quot; were skipped. Remove cases or simplify, then run again.</Alert> : null}
    <div>
      <h3>Template tests</h3>
      <DataTable label="Template tests" rows={run.template_tests} rowKey={(t, i) => `${t.name}-${i}`} empty={<p className="muted">The template has no tests.</p>}
        columns={[
          { key: 'name', header: 'Test', cell: (t) => <code>{t.name}</code> },
          { key: 'outcome', header: 'Result', cell: (t) => <Badge tone={TEST_TONE[t.outcome] ?? 'neutral'} data-state={t.outcome}>{t.outcome || 'unknown'}</Badge> },
        ]} />
    </div>
    <div>
      <h3>Your test cases</h3>
      <DataTable label="Test case results" rows={run.cases} rowKey={(c, i) => `${c.name}-${i}`} rowAttrs={(c) => ({ 'data-status': c.status })}
        empty={<p className="muted">This draft has no test cases.</p>}
        columns={[
          { key: 'name', header: 'Case', cell: (c) => c.name },
          { key: 'status', header: 'Result', cell: (c) => <Badge tone={CASE_TONE[c.status] ?? 'neutral'} data-state={c.status}>{CASE_LABEL[c.status] ?? (c.status || 'unknown')}</Badge> },
          { key: 'expected', header: 'Expected', cell: (c) => <span><code>{c.expected_outcome}</code>{c.expected_reason ? <span className="cell-sub mono">{c.expected_reason}</span> : null}</span> },
          { key: 'actual', header: 'Actual', cell: (c) => c.actual ? <span><code>{c.actual.outcome}</code>{c.actual.reasons.map((r) => <span key={r} className="cell-sub mono">{r}</span>)}</span> : <span className="muted">—</span> },
        ]} />
    </div>
  </div>;
}
