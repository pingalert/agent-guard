import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead, itemsOf, readAgents, text, utc } from '../../../lib/api/gov';
import { toA2ACoverage } from '../../../lib/api/a2a';
import { getSessionIdentity } from '../../../lib/session';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { DataTable } from '../../../components/ui/DataTable';
import { Badge, StateBadge } from '../../../components/ui/Badge';
import { EmptyState } from '../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../components/governance/ReadState';
import { ShortId, Who } from '../../../components/governance/shared';
import { RowAction } from '../../../components/governance/RowAction';
import { CreatePeerCall } from '../../../components/governance/PeerCallForm';
import { A2A_GRANT } from '../../../lib/access';

// A2A peer-call grants (agp.a2a, agent.manage). GET /v1/a2a/peer-calls lists them; POST
// creates one (the caller must be the root principal of the calling agent's authority: a
// delegation or an earlier peer call; 412 when the callee is not admitted or the chain is too
// deep, 403 without authority or when the trust tier would widen); POST /{id}/revoke ends it.
// GET /v1/a2a/coverage summarises how many live calls reach enforce-mode agents (full view: /a2a).
export const dynamic = 'force-dynamic';

export default async function PeerCalls() {
  if (authMode() === 'none') redirect('/login');
  const [read, coverageRead, { agents }, identity] = await Promise.all([
    govRead('/v1/a2a/peer-calls'), govRead('/v1/a2a/coverage'), readAgents(), getSessionIdentity(),
  ]);
  guardPrimary(read);
  const rows = read.status === 'ok' ? itemsOf(read.body) : [];
  const coverage = coverageRead.status === 'ok' ? toA2ACoverage(coverageRead.body) : null;
  const name = new Map(agents.map((a) => [a.id, a.name]));
  const agent = (id: unknown) => <span title={text(id)}>{name.get(text(id)) ?? <ShortId id={id} />}</span>;
  return <main className="content">
    <PageHeader eyebrow="Agents / peer calls" title="Peer calls"
      subtitle="A peer call lets one agent call another for one capability in one environment, at a trust tier no wider than its own, for a limited time. It must sit inside your delegation chain."
      actions={<a className="btn btn-secondary" href="/a2a">Open coverage</a>} />
    <div className="stack">
      <Panel title="Coverage" description="How many live peer calls reach agents in enforce mode.">
        {coverage ? <p className="button-row" data-testid="peer-coverage">
          <StateBadge state={coverage.status === 'enforced' ? 'verified' : coverage.status === 'unknown' ? 'unknown' : coverage.status === 'none' ? 'none' : 'degraded'}
            label={coverage.enforce_percent === null ? 'No live calls' : `${coverage.enforce_percent}% enforce`} />
          <span className="muted">{coverage.total} live · {coverage.enforce} enforce · {coverage.observe} observe · {coverage.unknown} unknown</span>
        </p> : <ReadProblem result={coverageRead} what="Coverage" retryHref="/agents/peer-calls" role={identity?.role} />}
      </Panel>
      <Panel title="Grants">
        <ReadProblem result={read} what="Peer calls" retryHref="/agents/peer-calls" role={identity?.role} />
        {read.status === 'ok' ? <DataTable label="Peer calls" testId="peer-calls-list" rows={rows} rowKey={(r, i) => text(r.id) || String(i)}
          rowAttrs={(r) => ({ 'data-state': text(r.state) })}
          empty={<EmptyState title="No peer calls yet">Create one below once the calling agent holds a delegation from you.</EmptyState>}
          columns={[
            { key: 'pair', header: 'Caller → callee', cell: (r) => <span>{agent(r.caller_agent_id)} → {agent(r.callee_agent_id)}<span className="cell-sub">id <ShortId id={r.id} /></span></span> },
            { key: 'cap', header: 'Capability', cell: (r) => <span><code>{text(r.capability)}</code><span className="cell-sub">{text(r.environment)}</span></span> },
            { key: 'tier', header: 'Trust tier', cell: (r) => <span><Badge tone={text(r.trust_tier) === 'prod-write' ? 'warning' : 'neutral'}>{text(r.trust_tier) || '—'}</Badge>
              <span className="cell-sub">depth {text(r.chain_depth) || '—'}</span></span> },
            { key: 'root', header: 'Root principal', cell: (r) => <Who id={r.root_principal_id} /> },
            { key: 'when', header: 'Created / expires', cell: (r) => <span className="mono">{utc(r.created_at)}<span className="cell-sub">expires {utc(r.expires_at)}</span></span> },
            { key: 'state', header: 'State', cell: (r) => <StateBadge state={text(r.state) || 'unknown'} /> },
            { key: 'act', header: 'Action', cell: (r) => text(r.state) === 'active'
              ? <RowAction label="Revoke" busyLabel="Revoking…" path={`/v1/a2a/peer-calls/${text(r.id)}/revoke`} keyKind="pc-revoke" action={A2A_GRANT} done="Peer call revoked" />
              : <span className="muted">—</span> },
          ]} /> : null}
      </Panel>
      <Panel title="Create a peer call" description="The registry side only: locally there is no gateway enforcing the call, so this records and checks the grant.">
        <CreatePeerCall agents={agents.map((a) => ({ id: a.id, name: a.name }))} />
      </Panel>
    </div>
  </main>;
}
