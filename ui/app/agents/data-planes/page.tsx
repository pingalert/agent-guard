import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead, isObj, itemsOf, param, text, utc, type SearchParams } from '../../../lib/api/gov';
import { getSessionIdentity } from '../../../lib/session';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { DataTable } from '../../../components/ui/DataTable';
import { Badge, StateBadge } from '../../../components/ui/Badge';
import { Alert, EmptyState } from '../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../components/governance/ReadState';
import { RowAction } from '../../../components/governance/RowAction';
import { RegisterDataPlane } from '../../../components/governance/DataPlaneForm';

// hybrid runtimes, the API's hybrid data planes (agp.hybrid; the human listener needs
// entitlement.manage, admin only).: the visible copy says "hybrid runtime"; the URL, API and ids stay. GET /v1/hybrid/dataplanes?limit=&cursor= lists them with heartbeat freshness; POST
// registers one; POST /{id}/retire retires it. Work pull, heartbeats, results, bundle fetch and
// the kill snapshot are the data plane's own mTLS listener, which the local stack does not run.
export const dynamic = 'force-dynamic';

const CURSOR = /^[A-Za-z0-9._~=-]{1,512}$/;

export default async function DataPlanes({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const cursor = param(params, 'cursor', CURSOR);
  const [read, identity] = await Promise.all([
    govRead(`/v1/hybrid/dataplanes?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`), getSessionIdentity(),
  ]);
  guardPrimary(read);
  const rows = read.status === 'ok' ? itemsOf(read.body) : [];
  const next = read.status === 'ok' && isObj(read.body) ? text(read.body.next_cursor) : '';
  return <main className="content">
    <PageHeader eyebrow="Agents / hybrid runtimes" title="Hybrid runtimes"
      subtitle="A hybrid runtime runs agent work inside the customer's network and checks in with this control plane. Register it here, watch its heartbeat, policy bundle and kill snapshot, and retire it when it is decommissioned." />
    <div className="stack">
      <Alert tone="info" title="Local limits">Hybrid runtimes pull work, send heartbeats and results, and fetch bundles and kill snapshots over their own mTLS listener. The local stack does not run that listener, so a hybrid runtime registered here never heartbeats and shows as stale.</Alert>
      <Panel title="Registered hybrid runtimes">
        <ReadProblem result={read} what="Hybrid runtimes" retryHref="/agents/data-planes" role={identity?.role} />
        {read.status === 'ok' ? <DataTable label="Hybrid runtimes" testId="dataplanes-list" rows={rows} rowKey={(r, i) => text(r.dataplane_id) || String(i)}
          rowAttrs={(r) => ({ 'data-state': text(r.state), 'data-stale': String(r.stale === true) })}
          empty={<EmptyState title="No hybrid runtimes registered">Register one below.</EmptyState>}
          columns={[
            { key: 'id', header: 'Runtime', cell: (r) => <span><code>{text(r.dataplane_id)}</code><span className="cell-sub">{text(r.display_name)}</span></span> },
            { key: 'state', header: 'State', cell: (r) => <span className="button-row"><StateBadge state={text(r.state) || 'unknown'} />
              {r.stale === true ? <StateBadge state="stale" /> : text(r.state) === 'active' ? <Badge tone="success">Fresh</Badge> : null}</span> },
            { key: 'hb', header: 'Last heartbeat', cell: (r) => <span className="mono">{r.last_heartbeat_at ? utc(r.last_heartbeat_at) : 'Never'}</span> },
            { key: 'bundle', header: 'Bundle / kill snapshot', cell: (r) => <span className="mono small">{text(r.bundle_digest) || '—'}<span className="cell-sub">{text(r.kill_snapshot_digest) || '—'}</span></span> },
            { key: 'act', header: 'Action', cell: (r) => text(r.state) === 'active'
              ? <RowAction label="Retire" busyLabel="Retiring…" path={`/v1/hybrid/dataplanes/${encodeURIComponent(text(r.dataplane_id))}/retire`} keyKind="dp-retire"
                capabilities={['entitlement.manage']} done="Hybrid runtime retired" />
              : <span className="muted">—</span> },
          ]} /> : null}
        {next && CURSOR.test(next) ? <p><a className="btn btn-secondary btn-sm" href={`/agents/data-planes?cursor=${encodeURIComponent(next)}`}>Next page</a></p> : null}
      </Panel>
      <Panel title="Register a hybrid runtime"><RegisterDataPlane /></Panel>
    </div>
  </main>;
}
