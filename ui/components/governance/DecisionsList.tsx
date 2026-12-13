/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the policy decisions table with "load more" on next_cursor. The first page and the
// filters come from the server page; each further page is read in the browser (same origin) with
// the same fixed time range, so a page never shifts under the reader.
import { useState } from 'react';
import Link from 'next/link';
import { DataTable } from '../ui/DataTable';
import { Badge, stateLabel } from '../ui/Badge';
import { Alert, EmptyState } from '../ui/States';
import { fetchDecisionsPage, riskBand, type Decision, type DecisionFilter } from '../../lib/api/decisions';
import { outcomeTone, reasonWords, shortBundle, utcSeconds } from '../../lib/api/runs';
import { forbiddenCopy } from '../../lib/access';
import { useAccess } from '../access';

export function DecisionsList({ initial, nextCursor, filter, filtered }: { initial: Decision[]; nextCursor: string | null; filter: DecisionFilter; filtered: boolean }) {
  const [rows, setRows] = useState<Decision[]>(initial);
  const [cursor, setCursor] = useState<string | null>(nextCursor);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const role = useAccess()?.role;

  async function more() {
    if (!cursor || busy) return;
    setBusy(true);
    setProblem(null);
    const result = await fetchDecisionsPage({ ...filter, cursor });
    setBusy(false);
    if (result.status === 'ok') {
      const seen = new Set(rows.map((r) => r.id));
      setRows([...rows, ...result.value.items.filter((r) => !seen.has(r.id))]);
      setCursor(result.value.next_cursor);
    } else if (result.status === 'forbidden') setProblem(forbiddenCopy(role));
    else if (result.status === 'unauthorized') setProblem('Your session has ended. Sign in again to continue.');
    else setProblem('More decisions could not be loaded right now. Try again.');
  }

  return <div className="stack">
    <DataTable label="Policy decisions" testId="decisions-list" rows={rows} rowKey={(r) => r.id} rowAttrs={(r) => ({ 'data-outcome': r.outcome })}
      empty={<EmptyState title="No decisions found">{filtered ? 'No decision matches these filters in this time range.' : 'Decisions appear here when the gateway decides an agent tool call.'}</EmptyState>}
      columns={[
        { key: 'at', header: 'Time', cell: (r) => <span><span className="mono">{utcSeconds(r.at)}</span>
          <span className="cell-sub"><Link href={`/governance/policy/decisions/${encodeURIComponent(r.id)}`} data-testid="decision-detail-link">Details</Link></span></span> },
        { key: 'outcome', header: 'Outcome', cell: (r) => <Badge tone={outcomeTone(r.outcome)} data-state={r.outcome}>{stateLabel(r.outcome)}</Badge> },
        { key: 'capability', header: 'Capability', cell: (r) => <span><span className="mono">{r.capability || '—'}</span>
          <span className="cell-sub">{r.tool_version !== null ? `version ${r.tool_version}` : 'version —'}{r.environment ? ` · ${r.environment}` : ''}{r.dry_run ? ' · dry run' : ''}</span>
          {r.alternative_tool ? <span className="cell-sub" data-testid="decision-alternative">Steered to <span className="mono">{r.alternative_tool}</span></span> : null}</span> },
        { key: 'reason', header: 'Reason', cell: (r) => {
          const words = reasonWords(r.reason);
          return <span>{words ?? <span className="mono">{r.reason || '—'}</span>}
            {words ? <span className="cell-sub mono">{r.reason}</span> : null}
            {r.reasons.filter((x) => x !== r.reason).map((x) => <span key={x} className="cell-sub mono">{x}</span>)}
            {r.injection ? <span className="cell-sub" data-testid="decision-injection">Injection score {r.injection.score}/100 in {originLabel(r.injection.origin)}
              {r.injection.signal ? <> · <span className="mono">{r.injection.signal}</span></> : null}</span> : null}</span>;
        } },
        { key: 'stage', header: 'Stage', cell: (r) => <span className="mono">{r.stage || '—'}</span> },
        { key: 'risk', header: 'Risk', cell: (r) => r.risk_score === null && !r.risk_decision ? <span className="muted">—</span>
          : <span>{r.risk_score !== null ? <span className="mono">{r.risk_score}</span> : null}
            {r.risk_decision ? <span className="cell-sub"><Badge tone={riskBand(r.risk_decision).tone}>{riskBand(r.risk_decision).label}</Badge></span> : null}</span> },
        { key: 'policy', header: 'Policy bundle', cell: (r) => r.policy_bundle
          ? <span className="mono hover-hint" title={r.policy_bundle}>{shortBundle(r.policy_bundle)}</span> : <span className="muted">—</span> },
        { key: 'agent', header: 'Agent', cell: (r) => r.agent_id
          ? <Link href={`/agents/runs?agent_id=${encodeURIComponent(r.agent_id)}`}>{r.agent_name || 'unnamed agent'}</Link>
          : <span className="muted">{r.principal_type || '—'}</span> },
        { key: 'links', header: 'Related', cell: (r) => r.agent_run_id || r.approval_id || r.kill_id
          ? <span>
            {r.agent_run_id ? <span className="cell-sub"><Link href={`/agents/runs/${encodeURIComponent(r.agent_run_id)}`}>View run</Link></span> : null}
            {r.approval_id ? <span className="cell-sub"><Link href="/approvals/inbox">Approval</Link> <span className="mono">{r.approval_id}</span></span> : null}
            {r.kill_id ? <span className="cell-sub"><Link href={`/operator/kill?kill=${r.kill_id}`}>Kill</Link> <span className="mono">{r.kill_id}</span></span> : null}
          </span> : <span className="muted">—</span> },
      ]} />
    {problem ? <Alert tone="warning">{problem}</Alert> : null}
    {cursor ? <div className="button-row"><button type="button" className="btn btn-secondary" onClick={() => void more()} disabled={busy} data-testid="decisions-load-more">{busy ? 'Loading…' : 'Load more'}</button></div> : null}
  </div>;
}

// S3: where the untrusted text of a call came from, in words.
function originLabel(origin: string): string {
  if (origin === 'tool_output') return 'tool output';
  if (origin === 'web') return 'web text';
  if (origin === 'file') return 'file text';
  return origin;
}
