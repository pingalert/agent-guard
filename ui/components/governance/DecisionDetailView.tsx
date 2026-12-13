/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// S3: what one decision's stored policy input recorded: the history window the policy saw and
// the injection evidence. Server-renderable: no state, no browser calls.
import { VerifyDecision } from './VerifyDecision';
import { Badge, stateLabel } from '../ui/Badge';
import { DataTable } from '../ui/DataTable';
import { Panel } from '../ui/PageHeader';
import { EmptyState } from '../ui/States';
import type { DecisionDetail } from '../../lib/api/decisions';
import { outcomeTone, utcSeconds } from '../../lib/api/runs';

const ORIGINS: Readonly<Record<string, string>> = { tool_output: 'tool output', web: 'web text', file: 'file text' };
const METHODS: Readonly<Record<string, string>> = { heuristic: 'heuristic', 'heuristic+model': 'heuristic and model' };

export function DecisionDetailView({ detail }: { detail: DecisionDetail }) {
  const inj = detail.injection;
  return <div className="stack" data-testid="decision-detail">
    <Panel title="Signature" description="Check the stored verdict's signature against the workspace's signing keys.">
      <VerifyDecision id={detail.id} />
    </Panel>
    <Panel title="Injection">
      {inj ? <dl className="detail-list" data-testid="decision-detail-injection">
        <dt>Score</dt><dd className="mono">{inj.score}/100</dd>
        <dt>Method</dt><dd data-testid="injection-method">{inj.method ? (METHODS[inj.method] ?? inj.method) : '—'}</dd>
        <dt>Top signal</dt><dd className="mono">{inj.signal ?? '—'}</dd>
        <dt>Origin</dt><dd>{ORIGINS[inj.origin] ?? inj.origin}</dd>
      </dl> : <p className="muted" data-testid="decision-detail-no-injection">No injection was recorded for this decision.</p>}
    </Panel>
    <Panel title="History the policy saw" description="The agent's recent actions in the window the policy was given, oldest first.">
      <DataTable label="History window" testId="decision-detail-history" rows={detail.history} rowKey={(h) => String(h.seq)}
        empty={<EmptyState title="No history">This decision stored no history window.</EmptyState>}
        columns={[
          { key: 'seq', header: 'Seq', cell: (h) => <span className="mono">{h.seq}</span> },
          { key: 'tool', header: 'Tool', cell: (h) => <span className="mono">{h.tool}</span> },
          { key: 'outcome', header: 'Outcome', cell: (h) => <Badge tone={outcomeTone(h.outcome)} data-state={h.outcome}>{stateLabel(h.outcome)}</Badge> },
          { key: 'taint', header: 'Taint labels', cell: (h) => h.taint_labels.length > 0 ? <span className="mono">{h.taint_labels.join(', ')}</span> : <span className="muted">—</span> },
          { key: 'at', header: 'Time', cell: (h) => <span className="mono">{utcSeconds(h.at)}</span> },
          { key: 'run', header: 'Run', cell: (h) => h.run_id ? <span className="mono">{h.run_id}</span> : <span className="muted">—</span> },
        ]} />
    </Panel>
  </div>;
}
