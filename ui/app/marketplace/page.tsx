import { redirect } from 'next/navigation';
import { authMode } from '../../lib/api/transport';
import { govRead, isObj, itemsOf, list, param, readAgents, text, utc, UUID, type Json, type SearchParams } from '../../lib/api/gov';
import { getSessionIdentity } from '../../lib/session';
import { PageHeader, Panel } from '../../components/ui/PageHeader';
import { DataTable } from '../../components/ui/DataTable';
import { Badge, StateBadge } from '../../components/ui/Badge';
import { EmptyState } from '../../components/ui/States';
import { TextField } from '../../components/ui/Form';
import { guardPrimary, ReadProblem } from '../../components/governance/ReadState';
import { ShortId } from '../../components/governance/shared';
import { ApproveListing, CloneListing, SubmitListing } from '../../components/governance/MarketplaceForms';

// the agent marketplace (agp.marketplace, agent.manage). GET /v1/marketplace/listings
// returns approved listings; ?state=pending lists the ones awaiting approval, and any
// listing can also be opened by id (GET /{id}). POST submits
// an agent version (optional base64 SPDX SBOM); POST /{id}/approve needs a Cosign signature
// checked against CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE. The page has no signing step, so
// Approve is shown disabled with the reason that applies to the listing (: the local
// stack sets the verifier key and seeds one approved listing); POST /{id}/clone copies an
// approved listing.
export const dynamic = 'force-dynamic';

export default async function Marketplace({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const id = param(params, 'id', UUID);
  const [read, pendingRead, detailRead, { agents }, identity] = await Promise.all([
    govRead('/v1/marketplace/listings'),
    govRead('/v1/marketplace/listings?state=pending'),
    id ? govRead(`/v1/marketplace/listings/${id}`, { item: true }) : Promise.resolve(null),
    readAgents(), getSessionIdentity(),
  ]);
  guardPrimary(read);
  const rows = read.status === 'ok' ? itemsOf(read.body) : [];
  const pending = pendingRead.status === 'ok' ? itemsOf(pendingRead.body) : [];
  const detail = detailRead?.status === 'ok' && isObj(detailRead.body) ? detailRead.body : null;
  const name = new Map(agents.map((a) => [a.id, a.name]));
  return <main className="content">
    <PageHeader eyebrow="Agents / marketplace" title="Marketplace"
      subtitle="Signed agent listings the tenant can reuse. A listing pins an agent version's artifact and config digests and its SBOM; it becomes visible to everyone once approved with a verified signature, and can then be cloned as a new agent." />
    <div className="stack">
      <Panel title="Open a listing by id" description="Any listing, approved or pending, opens here by its id.">
        <form method="get" action="/marketplace" className="filter-bar" aria-label="Open a listing">
          <TextField id="mk-id" name="id" label="Listing id" className="mono" defaultValue={id} placeholder="UUID" />
          <button type="submit" className="btn btn-secondary">Open listing</button>
        </form>
        {detailRead ? <ReadProblem result={detailRead} what="The listing" retryHref={`/marketplace?id=${id}`} role={identity?.role} /> : null}
        {detail ? <ListingDetail listing={detail} agentName={name.get(text(detail.agent_id)) ?? ''} /> : null}
      </Panel>
      <Panel title="Approved listings">
        <ReadProblem result={read} what="Listings" retryHref="/marketplace" role={identity?.role} />
        {read.status === 'ok' ? <DataTable label="Approved listings" testId="listings-list" rows={rows} rowKey={(r, i) => text(r.id) || String(i)}
          empty={<EmptyState title="No approved listings">A listing appears here once it is approved: that takes an SBOM and a signature over its statement that verifies under the installation&apos;s verifier key. Submitted listings stay pending until then and are listed below.</EmptyState>}
          columns={[
            { key: 'agent', header: 'Agent', cell: (r) => <span>{name.get(text(r.agent_id)) ?? <ShortId id={r.agent_id} />}<span className="cell-sub">version <ShortId id={r.agent_version_id} /></span></span> },
            { key: 'kind', header: 'Kind', cell: (r) => <span><Badge>{text(r.kind) || '—'}</Badge><span className="cell-sub">{text(r.origin)} · {text(r.control_mode)}</span></span> },
            { key: 'state', header: 'State', cell: (r) => <StateBadge state={text(r.state) || 'unknown'} /> },
            { key: 'approved', header: 'Approved', cell: (r) => <span className="mono">{utc(r.approved_at)}</span> },
            { key: 'open', header: 'Detail', cell: (r) => <a className="btn btn-secondary btn-sm" href={`/marketplace?id=${text(r.id)}`}>Open</a> },
          ]} /> : null}
      </Panel>
      <Panel title="Pending listings" description="Submitted listings waiting for an SBOM and a verified signature.">
        <ReadProblem result={pendingRead} what="Pending listings" retryHref="/marketplace" role={identity?.role} />
        {pendingRead.status === 'ok' ? <DataTable label="Pending listings" testId="pending-listings-list" rows={pending} rowKey={(r, i) => text(r.id) || String(i)}
          empty={<EmptyState title="No pending listings">Nothing is waiting for approval.</EmptyState>}
          columns={[
            { key: 'agent', header: 'Agent', cell: (r) => <span>{name.get(text(r.agent_id)) ?? <ShortId id={r.agent_id} />}<span className="cell-sub">version <ShortId id={r.agent_version_id} /></span></span> },
            { key: 'state', header: 'State', cell: (r) => <StateBadge state={text(r.state) || 'unknown'} /> },
            { key: 'sbom', header: 'SBOM', cell: (r) => <span>{text(r.sbom_digest) ? 'attached' : 'none'}</span> },
            { key: 'created', header: 'Submitted', cell: (r) => <span className="mono">{utc(r.created_at)}</span> },
            { key: 'open', header: 'Detail', cell: (r) => <a className="btn btn-secondary btn-sm" href={`/marketplace?id=${text(r.id)}`}>Open</a> },
          ]} /> : null}
      </Panel>
      <Panel title="Submit a listing" description="Lists one agent version; the listing starts pending."><SubmitListing agents={agents.map((a) => ({ id: a.id, name: a.name }))} /></Panel>
    </div>
  </main>;
}

function ListingDetail({ listing, agentName }: { listing: Json; agentName: string }) {
  const state = text(listing.state);
  const components = list(listing.components);
  return <div className="stack-tight" data-testid="listing-detail">
    <dl className="meta-list">
      <dt>Listing</dt><dd><ShortId id={listing.id} /> <Badge>{text(listing.kind)}</Badge></dd>
      <dt>State</dt><dd><StateBadge state={state || 'unknown'} /></dd>
      <dt>Agent</dt><dd>{agentName || <ShortId id={listing.agent_id} />} <span className="muted">version <ShortId id={listing.agent_version_id} /></span></dd>
      <dt>Artifact digest</dt><dd className="mono">{text(listing.artifact_digest) || '—'}</dd>
      <dt>Config digest</dt><dd className="mono">{text(listing.config_digest) || '—'}</dd>
      <dt>Modes</dt><dd>{text(listing.origin)} · {text(listing.attachment_mode)} · {text(listing.control_mode)} · traces {text(listing.observation_traces)}</dd>
      <dt>SBOM digest</dt><dd className="mono">{text(listing.sbom_digest) || 'No SBOM'}</dd>
      <dt>Components</dt><dd>{components.length ? `${components.length} component${components.length === 1 ? '' : 's'}` : 'None'}</dd>
      <dt>Signing key</dt><dd className="mono">{text(listing.signing_key_id) || 'Not signed'}</dd>
      <dt>Created / approved</dt><dd className="mono">{utc(listing.created_at)} / {utc(listing.approved_at)}</dd>
    </dl>
    {state === 'pending' ? <ApproveListing hasSbom={text(listing.sbom_digest) !== ''} /> : null}
    {state === 'approved' ? <CloneListing listingId={text(listing.id)} /> : null}
  </div>;
}
