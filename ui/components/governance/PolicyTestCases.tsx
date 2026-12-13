/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the draft's own test cases. Each case is an input in the Tool Gateway's policy input shape and
// the outcome (and optionally a reason) the tenant expects. The common parts of the input are fields;
// everything else (purpose, resource, classification, labels, risk score, delegation chain) is a JSON
// text area. The server runs the cases ("Run tests"); nothing is evaluated in the browser.
// "Replay a recorded run" picks one of the tenant's agent runs (GET /v1/agent-runs, newest first)
// and has the server evaluate the draft against every decision that run recorded
// (POST /v1/policy/drafts/{id}/testruns); the per-decision comparison comes from the stored test run.
import { useState } from 'react';
import { utc } from '../../lib/api/gov';
import { CASE_OUTCOMES, ENVIRONMENTS, type ReplayedDecision, type TestRun } from '../../lib/api/policy';
import type { Run } from '../../lib/api/runs';
import { emptyCase, fieldError, PRINCIPAL_TYPE_VALUES, RISK_LEVEL_VALUES, rowError, type CaseForm, type PointerMap } from '../../lib/governance/policy-form';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import { DataTable } from '../ui/DataTable';
import { FormGrid, SelectField, TextAreaField, TextField } from '../ui/Form';
import { Alert } from '../ui/States';

function jsonProblem(text: string): string | undefined {
  if (text.trim() === '') return undefined;
  try {
    const v: unknown = JSON.parse(text);
    return v && typeof v === 'object' && !Array.isArray(v) ? undefined : 'This must be a JSON object.';
  } catch {
    return 'This is not valid JSON.';
  }
}

export function TestCaseFields({ value, onChange, placed }: { value: CaseForm[]; onChange: (next: CaseForm[]) => void; placed: PointerMap }) {
  return <div className="stack" data-testid="test-cases-form">
    {value.length === 0 ? <p className="muted">No test cases. The template&apos;s own tests always run; add cases to pin down what this overlay must allow or deny.</p> : null}
    {value.map((c, i) => {
      const update = (patch: Partial<CaseForm>) => onChange(value.map((x, j) => (j === i ? { ...x, ...patch } : x)));
      const knownType = PRINCIPAL_TYPE_VALUES.some(([v]) => v === c.principal_type);
      const knownRisk = RISK_LEVEL_VALUES.some(([v]) => v === c.risk_level);
      return <div key={i} className="layer-card" data-row={`test_cases/${i}`}>
        <div className="layer-card-head"><h4>Case {i + 1}</h4><Button size="sm" variant="ghost" onClick={() => onChange(value.filter((_, j) => j !== i))}>Remove</Button></div>
        {rowError(placed, 'test_cases', i) ? <p className="field-error" role="alert">{rowError(placed, 'test_cases', i)}</p> : null}
        <TextField id={`tc-name-${i}`} label="Name" value={c.name} maxLength={80} autoComplete="off" onChange={(e) => update({ name: e.target.value })}
          error={fieldError(placed, 'test_cases', i, 'name')} help="Unique, 1 to 80 letters, digits, spaces or ._,:/()+-" />
        <FormGrid>
          <SelectField id={`tc-ptype-${i}`} label="Caller type" value={c.principal_type} onChange={(e) => update({ principal_type: e.target.value })}>
            {PRINCIPAL_TYPE_VALUES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            {c.principal_type && !knownType ? <option value={c.principal_type}>{c.principal_type}</option> : null}
          </SelectField>
          <TextField id={`tc-pid-${i}`} label="Caller id" className="mono" value={c.principal_id} autoComplete="off" placeholder="UUID" onChange={(e) => update({ principal_id: e.target.value })} />
          <TextField id={`tc-cap-${i}`} label="Capability" className="mono" value={c.capability} autoComplete="off" placeholder="e.g. kb.search" onChange={(e) => update({ capability: e.target.value })} />
          <SelectField id={`tc-env-${i}`} label="Environment" value={c.environment} onChange={(e) => update({ environment: e.target.value })}>
            {ENVIRONMENTS.map((v) => <option key={v} value={v}>{v}</option>)}
            {c.environment && !ENVIRONMENTS.some((v) => v === c.environment) ? <option value={c.environment}>{c.environment}</option> : null}
          </SelectField>
          <SelectField id={`tc-risk-${i}`} label="Risk level" value={c.risk_level} onChange={(e) => update({ risk_level: e.target.value })}>
            {RISK_LEVEL_VALUES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            {c.risk_level && !knownRisk ? <option value={c.risk_level}>{c.risk_level}</option> : null}
          </SelectField>
        </FormGrid>
        <TextAreaField id={`tc-rest-${i}`} label="Rest of the input (JSON)" className="mono" rows={6} spellCheck={false} value={c.rest}
          onChange={(e) => update({ rest: e.target.value })} error={jsonProblem(c.rest) ?? fieldError(placed, 'test_cases', i, 'input')}
          help="Purpose, resource, classification, labels, risk score and delegation chain. The fields above are merged in when you save." />
        <FormGrid>
          <SelectField id={`tc-out-${i}`} label="Expected outcome" value={c.expected_outcome} onChange={(e) => update({ expected_outcome: e.target.value })}
            error={fieldError(placed, 'test_cases', i, 'expected_outcome')}>
            {CASE_OUTCOMES.map((o) => <option key={o} value={o}>{o.replace(/_/g, ' ')}</option>)}
            {c.expected_outcome && !CASE_OUTCOMES.some((o) => o === c.expected_outcome) ? <option value={c.expected_outcome}>{c.expected_outcome}</option> : null}
          </SelectField>
          <TextField id={`tc-reason-${i}`} label="Expected reason (optional)" className="mono" value={c.expected_reason} autoComplete="off" placeholder="e.g. capability_allowed"
            onChange={(e) => update({ expected_reason: e.target.value })} error={fieldError(placed, 'test_cases', i, 'expected_reason')} />
        </FormGrid>
      </div>;
    })}
    <div><Button size="sm" data-action="add-case" onClick={() => onChange([...value, emptyCase()])}>Add a test case</Button></div>
  </div>;
}

const NOT_EVALUATED: Readonly<Record<string, string>> = {
  input_unavailable: 'No stored input', input_invalid: 'Input not accepted', not_run: 'Not run (out of time)',
  unsigned: 'Not signed', signature_invalid: 'Signature does not verify', unknown_key: 'Signed with an unknown key',
  key_expired: "Signed after its key's not_after", verdict_key_unavailable: 'Cannot verify (no verdict key)',
};

function Outcome({ outcome, alternative, reason }: { outcome: string | null; alternative: string | null; reason?: string }) {
  if (!outcome) return <span className="muted">—</span>;
  return <span><code>{outcome}</code>{alternative ? <span className="cell-sub mono">to {alternative}</span> : null}{reason ? <span className="cell-sub mono">{reason}</span> : null}</span>;
}

function SameBadge({ d }: { d: ReplayedDecision }) {
  if (d.reason) return <Badge tone="warning" data-state={d.reason}>{NOT_EVALUATED[d.reason] ?? d.reason}</Badge>;
  return d.same ? <Badge tone="success" data-state="same">Same</Badge> : <Badge tone="danger" data-state="different">Different</Badge>;
}

function runLabel(r: Run): string {
  return [r.agent_name || 'Agent', r.purpose, utc(r.started_at), r.state].filter(Boolean).join(' · ');
}

/** replay a recorded agent run against the saved draft and show the per-decision comparison of the last replay. */
export function ReplayRecordedRun({ runs, testRun, onReplay, busy, denied, disabledReason }: {
  /** The tenant's newest runs; null when they could not be read. */
  runs: Run[] | null; testRun: TestRun | null; onReplay: (runId: string) => void; busy: boolean; denied: boolean; disabledReason?: string;
}) {
  const [runId, setRunId] = useState(testRun?.run_id ?? runs?.[0]?.id ?? '');
  const replay = testRun?.source === 'run' ? testRun.replay : null;
  return <div className="stack" data-testid="replay-run">
    <h3>Replay a recorded run</h3>
    <p className="muted small">Evaluate this draft against every policy decision an agent run recorded, and compare with what was decided then.
      Only decisions whose signature verifies are compared. The result is saved as the draft&apos;s test run, together with the template&apos;s tests and
      your cases, so the next test run replaces this comparison. A run of at most 500 decisions.</p>
    {runs === null ? <p className="muted" data-testid="replay-runs-unavailable">The agent runs could not be read right now, so there is no run to pick.</p>
      : runs.length === 0 ? <p className="muted" data-testid="replay-runs-none">No agent run has been recorded yet.</p>
        : <div className="button-row">
          <SelectField id="replay-run-id" label="Agent run" value={runId} onChange={(e) => setRunId(e.target.value)}>
            {runs.map((r) => <option key={r.id} value={r.id}>{runLabel(r)}</option>)}
            {runId && !runs.some((r) => r.id === runId) ? <option value={runId}>{runId}</option> : null}
          </SelectField>
          <Button data-action="replay-run" disabled={busy || !runId} denied={denied} disabledReason={disabledReason} onClick={() => onReplay(runId)}>
            {busy ? 'Working…' : 'Replay run'}</Button>
        </div>}
    {replay ? <div className="stack-tight" data-testid="replay-result">
      <div className="button-row">
        {replay.totals.different === 0 && replay.totals.not_evaluated === 0 ? <Badge tone="success">All the same</Badge>
          : replay.totals.different > 0 ? <Badge tone="danger">Some differ</Badge> : <Badge tone="warning">Some not evaluated</Badge>}
        {testRun && !testRun.current ? <Badge tone="warning">Stale</Badge> : null}
        <span className="muted small" data-testid="replay-totals">
          {testRun?.run_id ? <>Run <a href={`/agents/runs/${encodeURIComponent(testRun.run_id)}`}><code>{testRun.run_id}</code></a>, replayed {utc(testRun.ran_at)}: </> : null}
          {replay.totals.decisions} decision{replay.totals.decisions === 1 ? '' : 's'}, {replay.totals.same} the same, {replay.totals.different} different, {replay.totals.not_evaluated} not evaluated.</span>
      </div>
      {replay.timed_out ? <Alert tone="warning">The replay ran out of time; the decisions marked &quot;Not run&quot; were skipped.</Alert> : null}
      <DataTable label="Replayed decisions" rows={replay.decisions} rowKey={(d, i) => `${d.decision_id}-${i}`} rowAttrs={(d) => ({ 'data-same': String(d.same) })}
        empty={<p className="muted">The run recorded no policy decisions.</p>}
        columns={[
          { key: 'decision', header: 'Decision', cell: (d) => <code>{d.decision_id}</code> },
          { key: 'recorded', header: 'Recorded (policy)', cell: (d) => <Outcome outcome={d.recorded_outcome} alternative={d.recorded_alternative} /> },
          { key: 'draft', header: 'This draft', cell: (d) => <Outcome outcome={d.draft_outcome} alternative={d.draft_alternative} reason={d.draft_reason} /> },
          { key: 'same', header: 'Same', cell: (d) => <SameBadge d={d} /> },
        ]} />
    </div> : null}
  </div>;
}
