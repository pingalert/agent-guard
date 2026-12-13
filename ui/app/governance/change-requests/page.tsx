import { Fragment } from 'react';
import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead, isObj, itemsOf, param, text, utc, UUID, type Json, type SearchParams } from '../../../lib/api/gov';
import { CHANGE_KINDS, CHANGE_STATES, kindLabel, kindSpec, policyOverlayRows, rolePairText } from '../../../lib/governance/change-requests';
import { getSessionIdentity } from '../../../lib/session';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { DataTable } from '../../../components/ui/DataTable';
import { Badge, StateBadge } from '../../../components/ui/Badge';
import { EmptyState } from '../../../components/ui/States';
import { SelectField } from '../../../components/ui/Form';
import { guardPrimary, ReadProblem } from '../../../components/governance/ReadState';
import { JsonBlock, ShortId, Who } from '../../../components/governance/shared';
import { CreateChangeRequest, DecideChangeRequest, DecidedRows, DecisionProvider, ToolClassificationPayload } from '../../../components/governance/ChangeRequestActions';

// maker-checker change requests (agp.identity + exec.temporal). GET
// /v1/change-requests[?state=&kind=] lists them (read roles: admin, operator, agent-owner,
// adjudicator, auditor, security-lead); GET /{id} is the detail; POST creates one (the maker's
// role must be one of the kind's makers); POST /{id}/approve|reject is the checker's decision
// (empty body). The decision starts the ExecuteChange workflow: executed, failed or recorded.
export const dynamic = 'force-dynamic';

const KINDS = new RegExp(`^(${CHANGE_KINDS.map((k) => k.kind).join('|')})$`);
const STATES = new RegExp(`^(${CHANGE_STATES.join('|')})$`);

export default async function ChangeRequests({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const state = param(params, 'state', STATES);
  const kind = param(params, 'kind', KINDS);
  const id = param(params, 'id', UUID);
  const query = new URLSearchParams();
  if (state) query.set('state', state);
  if (kind) query.set('kind', kind);
  const qs = query.toString();
  const [read, detailRead, identity] = await Promise.all([
    govRead(`/v1/change-requests${qs ? `?${qs}` : ''}`),
    id ? govRead(`/v1/change-requests/${id}`, { item: true }) : Promise.resolve(null),
    getSessionIdentity(),
  ]);
  guardPrimary(read);
  const rows = read.status === 'ok' ? itemsOf(read.body) : [];
  const detail = detailRead?.status === 'ok' && isObj(detailRead.body) ? detailRead.body : null;
  const here = `/governance/change-requests${qs ? `?${qs}` : ''}`;
  const link = (rowId: string) => `/governance/change-requests?${new URLSearchParams({ ...(state ? { state } : {}), ...(kind ? { kind } : {}), id: rowId }).toString()}#detail`;

  return <main className="content">
    <PageHeader eyebrow="Governance / change requests" title="Change requests"
      subtitle="Sensitive changes need two people: a maker proposes, an independent checker with an allowed role approves or rejects, and the decision is written as evidence. The role pair depends on the kind." />
    <div className="stack">
      {detailRead ? <Panel title="Change request" id="detail" data-testid="change-request-detail">
        <ReadProblem result={detailRead} what="The change request" retryHref={link(id)} role={identity?.role} />
        {detail ? <Detail cr={detail} /> : null}
      </Panel> : null}

      <Panel title="All change requests" description="Oldest first. Filter by state and kind.">
        <form method="get" action="/governance/change-requests" className="filter-bar" aria-label="Filter change requests">
          <SelectField id="cr-state" name="state" label="State" defaultValue={state}>
            <option value="">Any state</option>
            {CHANGE_STATES.map((s) => <option key={s} value={s}>{s}</option>)}
          </SelectField>
          <SelectField id="cr-kind" name="kind" label="Kind" defaultValue={kind}>
            <option value="">Any kind</option>
            {CHANGE_KINDS.map((k) => <option key={k.kind} value={k.kind}>{k.kind}</option>)}
          </SelectField>
          <button type="submit" className="btn btn-secondary">Apply filters</button>
        </form>
        <ReadProblem result={read} what="Change requests" retryHref={here} role={identity?.role} />
        {read.status === 'ok' ? <DataTable label="Change requests" testId="change-requests-list" rows={rows} rowKey={(r, i) => text(r.id) || String(i)}
          rowAttrs={(r) => ({ 'data-state': text(r.state), 'data-kind': text(r.kind) })}
          empty={<EmptyState title="No change requests">{state || kind ? 'Nothing matches these filters.' : 'No one has proposed a change yet. Use the form below.'}</EmptyState>}
          columns={[
            { key: 'kind', header: 'Kind', cell: (r) => <span><code>{text(r.kind)}</code><span className="cell-sub">{text(r.subject)}</span></span> },
            { key: 'state', header: 'State', cell: (r) => <span className="button-row"><StateBadge state={text(r.state) || 'unknown'} /><StateBadge state={text(r.execution_state) || 'unknown'} /></span> },
            { key: 'maker', header: 'Maker', cell: (r) => <span><Who id={r.maker_principal_id} /><span className="cell-sub">{text(r.maker_role)}</span></span> },
            { key: 'checker', header: 'Checker', cell: (r) => r.checker_principal_id ? <span><Who id={r.checker_principal_id} /><span className="cell-sub">{text(r.checker_role)}</span></span> : <span className="muted">—</span> },
            { key: 'when', header: 'Created / expires', cell: (r) => <span className="mono">{utc(r.created_at)}<span className="cell-sub">expires {utc(r.expires_at)}</span></span> },
            { key: 'open', header: 'Detail', cell: (r) => <a className="btn btn-secondary btn-sm" href={link(text(r.id))}>Open</a> },
          ]} /> : null}
      </Panel>

      <Panel title="Propose a change" description="Pick a kind; the form asks for exactly the fields that kind needs.">
        <CreateChangeRequest />
      </Panel>
    </div>
  </main>;
}

function Detail({ cr }: { cr: Json }) {
  const spec = kindSpec(text(cr.kind));
  return <DecisionProvider><div className="stack-tight">
    <dl className="meta-list">
      <dt>Id</dt><dd><ShortId id={cr.id} /></dd>
      <dt>Kind</dt><dd><code>{text(cr.kind)}</code> {spec ? <span className="muted">{kindLabel(text(cr.kind), cr.payload)}</span> : null}</dd>
      <dt>Subject</dt><dd className="mono">{text(cr.subject) || '—'}</dd>
      <dt>Maker</dt><dd><Who id={cr.maker_principal_id} /> <span className="muted">as {text(cr.maker_role)}</span></dd>
      <DecidedRows cr={cr} />
      {cr.chain_reset === true ? <><dt>Chain</dt><dd><Badge tone="info">Chain reset</Badge></dd></> : null}
      <dt>Created</dt><dd className="mono">{utc(cr.created_at)}</dd>
      <dt>Expires</dt><dd className="mono">{utc(cr.expires_at)}</dd>
      <dt>Executed</dt><dd className="mono">{utc(cr.executed_at)}</dd>
      {cr.grant_expires_at ? <><dt>Grant expires</dt><dd className="mono">{utc(cr.grant_expires_at)}</dd></> : null}
      <dt>Payload digest</dt><dd className="mono">{text(cr.payload_digest) || '—'}</dd>
      <dt>Evidence</dt><dd className="mono">{text(cr.evidence_ref) || <span className="muted">Written when decided</span>}{cr.evidence_sha256 ? <span className="cell-sub">sha256 {text(cr.evidence_sha256)}</span> : null}</dd>
    </dl>
    {policyOverlayRows(cr.payload) ? <dl className="meta-list" aria-label="Policy overlay change" data-testid="policy-overlay-payload">
      {policyOverlayRows(cr.payload)?.map((row) => <Fragment key={row.label}><dt>{row.label}</dt>
        <dd className={row.href ? undefined : 'mono'} title={row.full}>{row.href ? <a href={row.href}>{row.value}</a> : row.value}</dd></Fragment>)}
    </dl> : null}
    <ToolClassificationPayload kind={text(cr.kind)} payload={cr.payload} />
    <JsonBlock value={cr.payload} label="Payload" />
    {spec ? <p className="rule-line"><strong>Role pair.</strong> {rolePairText(spec)} <span className="muted">{spec.execution}</span></p> : null}
    {text(cr.state) === 'pending' ? <DecideChangeRequest id={text(cr.id)} kind={text(cr.kind)} makerId={text(cr.maker_principal_id)} /> : null}
  </div></DecisionProvider>;
}
