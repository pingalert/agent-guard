import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead, itemsOf, readAgents, strings, text, utc } from '../../../lib/api/gov';
import { getSessionIdentity } from '../../../lib/session';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { DataTable } from '../../../components/ui/DataTable';
import { Badge, StateBadge } from '../../../components/ui/Badge';
import { EmptyState } from '../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../components/governance/ReadState';
import { ShortId, Who } from '../../../components/governance/shared';
import { RowAction } from '../../../components/governance/RowAction';
import { CreateDelegation } from '../../../components/governance/DelegationForm';
import { DELEGATION_REVOKE } from '../../../lib/access';

// delegations (agp.identity, agent.manage). GET /v1/delegations lists the tenant's
// grants; POST creates one (a root grant's grantor is the caller; a sub-delegation names its
// parent and narrows it); POST /{id}/revoke ends an active grant. An agent acts only inside a
// delegation chain of at most three hops, so peer calls (/agents/peer-calls) start here.
export const dynamic = 'force-dynamic';

export default async function Delegations() {
  if (authMode() === 'none') redirect('/login');
  const [read, { agents }, identity] = await Promise.all([govRead('/v1/delegations'), readAgents(), getSessionIdentity()]);
  guardPrimary(read);
  const rows = read.status === 'ok' ? itemsOf(read.body) : [];
  const agentName = new Map(agents.map((a) => [a.id, a.name]));
  const party = (id: unknown) => {
    const name = agentName.get(text(id));
    return name ? <span title={text(id)}>{name} <Badge>agent</Badge></span> : <Who id={id} />;
  };
  return <main className="content">
    <PageHeader eyebrow="Agents / delegations" title="Delegations"
      subtitle="A delegation lets a grantee (usually an agent) act for its grantor with named capabilities, in named environments, inside a time window. Sub-delegations can only narrow their parent, and chains stop at three hops." />
    <div className="stack">
      <Panel title="Grants">
        <ReadProblem result={read} what="Delegations" retryHref="/agents/delegations" role={identity?.role} />
        {read.status === 'ok' ? <DataTable label="Delegations" testId="delegations-list" rows={rows} rowKey={(r, i) => text(r.id) || String(i)}
          rowAttrs={(r) => ({ 'data-state': text(r.state) })}
          empty={<EmptyState title="No delegations yet">Grant one below; agents need a delegation before they can call each other.</EmptyState>}
          columns={[
            { key: 'who', header: 'Grantor → grantee', cell: (r) => <span>{party(r.grantor_principal_id)} → {party(r.grantee_principal_id)}
              <span className="cell-sub">id <ShortId id={r.id} />{r.parent_delegation_id ? <> · parent <ShortId id={r.parent_delegation_id} /></> : null}</span></span> },
            { key: 'caps', header: 'Capabilities', cell: (r) => <span className="mono">{strings(r.capabilities).join(', ') || '—'}</span> },
            { key: 'envs', header: 'Environments', cell: (r) => <span className="mono">{strings(r.environments).join(', ') || '—'}</span> },
            { key: 'window', header: 'Window', cell: (r) => <span className="mono">{utc(r.not_before)}<span className="cell-sub">until {utc(r.expires_at)}</span></span> },
            { key: 'state', header: 'State', cell: (r) => <span className="button-row"><StateBadge state={text(r.state) || 'unknown'} />
              <span className="cell-sub">depth {text(r.chain_depth) || '—'}{r.sponsor_status ? ` · sponsor ${text(r.sponsor_status)}` : ''}</span></span> },
            { key: 'sponsor', header: 'Sponsor', cell: (r) => <Who id={r.sponsor_principal_id} /> },
            { key: 'act', header: 'Action', cell: (r) => text(r.state) === 'active'
              ? <RowAction label="Revoke" busyLabel="Revoking…" path={`/v1/delegations/${text(r.id)}/revoke`} keyKind="dg-revoke" action={DELEGATION_REVOKE} done="Delegation revoked" />
              : <span className="muted">—</span> },
          ]} /> : null}
      </Panel>
      <Panel title="Grant a delegation" description="A root grant is always granted by you. To extend a chain, name the parent delegation; the server checks it only narrows.">
        <CreateDelegation agents={agents.map((a) => ({ id: a.id, name: a.name }))} />
      </Panel>
    </div>
  </main>;
}
