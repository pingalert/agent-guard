/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the agent runs table with "load more" on next_cursor. The first page and the
// filters come from the server page; each further page is read in the browser (same origin).
import { useState } from 'react';
import Link from 'next/link';
import { DataTable } from '../ui/DataTable';
import { StateBadge, Badge } from '../ui/Badge';
import { Alert, EmptyState } from '../ui/States';
import { fetchRunsPage, formatSpan, utcSeconds, type Run } from '../../lib/api/runs';
import { forbiddenCopy } from '../../lib/access';
import { useAccess } from '../access';

export function RunsList({ initial, nextCursor, agentId, state }: { initial: Run[]; nextCursor: string | null; agentId: string; state: string }) {
  const [rows, setRows] = useState<Run[]>(initial);
  const [cursor, setCursor] = useState<string | null>(nextCursor);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const role = useAccess()?.role;

  async function more() {
    if (!cursor || busy) return;
    setBusy(true);
    setProblem(null);
    const result = await fetchRunsPage({ agent_id: agentId, state, cursor });
    setBusy(false);
    if (result.status === 'ok') {
      const seen = new Set(rows.map((r) => r.id));
      setRows([...rows, ...result.value.items.filter((r) => !seen.has(r.id))]);
      setCursor(result.value.next_cursor);
    } else if (result.status === 'forbidden') setProblem(forbiddenCopy(role));
    else if (result.status === 'unauthorized') setProblem('Your session has ended. Sign in again to continue.');
    else setProblem('More runs could not be loaded right now. Try again.');
  }

  return <div className="stack">
    <DataTable label="Agent runs" testId="runs-list" rows={rows} rowKey={(r) => r.id} rowAttrs={(r) => ({ 'data-state': r.state })}
      empty={<EmptyState title="No runs found">{agentId || state ? 'No run matches these filters.' : 'Runs appear here once an agent starts one.'}</EmptyState>}
      columns={[
        { key: 'agent', header: 'Agent', cell: (r) => <span>{r.agent_name || <span className="muted">unnamed agent</span>}
          <span className="cell-sub">{r.agent_version_ordinal !== null ? `version ${r.agent_version_ordinal}` : 'version —'}{r.attached ? <> · <Badge tone="info">attached</Badge></> : null}</span></span> },
        { key: 'purpose', header: 'Purpose', cell: (r) => <span className="mono">{r.purpose || '—'}</span> },
        { key: 'env', header: 'Environment', cell: (r) => <span className="mono">{r.environment || '—'}</span> },
        { key: 'state', header: 'State', cell: (r) => <StateBadge state={r.state} /> },
        { key: 'started', header: 'Started', cell: (r) => <span className="mono">{utcSeconds(r.started_at)}</span> },
        { key: 'duration', header: 'Duration', cell: (r) => r.ended_at ? <span className="mono">{formatSpan(Date.parse(r.ended_at) - Date.parse(r.started_at))}</span>
          : r.state === 'running' ? <span className="muted">running</span> : <span className="muted">—</span> },
        { key: 'open', header: 'Timeline', cell: (r) => <Link href={`/agents/runs/${encodeURIComponent(r.id)}`} className="btn btn-secondary btn-sm">View timeline</Link> },
      ]} />
    {problem ? <Alert tone="warning">{problem}</Alert> : null}
    {cursor ? <div className="button-row"><button type="button" className="btn btn-secondary" onClick={() => void more()} disabled={busy} data-testid="runs-load-more">{busy ? 'Loading…' : 'Load more'}</button></div> : null}
  </div>;
}
