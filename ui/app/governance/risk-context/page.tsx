import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead, isObj, itemsOf, param, readAgents, text, utc, UUID, type GovRead, type Json, type SearchParams } from '../../../lib/api/gov';
import { getSessionIdentity } from '../../../lib/session';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { Alert } from '../../../components/ui/States';
import { SelectField, TextField } from '../../../components/ui/Form';
import { ReadProblem } from '../../../components/governance/ReadState';
import { Who } from '../../../components/governance/shared';
import { RiskProposals } from '../../../components/governance/RiskContextActions';

// risk context (agp.identity, agent.manage, human principals only). An agent's trust
// score (GET /v1/risk/context/agents/{id}, 0..100) and a tool version's blast radius (GET
// /v1/risk/context/tools/{name}/versions/{v}, 1..5) change only through a proposal (POST
// /v1/risk/context/proposals) that someone else approves (POST .../{id}/approve; the proposer may
// reject their own).
// the page lists the tenant's proposals from GET /v1/risk/context/proposals (same roles as
// a decision): every pending one under "Decide proposals" (up to 200, the route's largest page) and the
// ten most recently decided below. The route filters one state at a time and orders by creation, so the
// decided ones are the newest ten of each of approved, rejected and expired, merged by decision time.
export const dynamic = 'force-dynamic';

const PROPOSALS = '/v1/risk/context/proposals';
const PENDING_PAGE = 200;
const DECIDED_SHOWN = 10;

function nextCursorOf(read: GovRead): boolean {
  return read.status === 'ok' && isObj(read.body) && typeof read.body.next_cursor === 'string' && read.body.next_cursor !== '';
}

const TOOL = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;

function lookupState(read: GovRead | null, what: string, retry: string, role: string) {
  if (!read || read.status === 'ok') return null;
  if (read.status === 'not_found') return <Alert tone="neutral" data-testid="risk-none">No {what} is recorded yet (revision 0). Propose one with base revision 0.</Alert>;
  return <ReadProblem result={read} what={what[0].toUpperCase() + what.slice(1)} retryHref={retry} role={role} />;
}

function Value({ body, field, label }: { body: Json; field: string; label: string }) {
  return <dl className="meta-list" data-testid={`risk-${field}`}>
    <dt>{label}</dt><dd><strong>{text(body[field]) || '—'}</strong></dd>
    <dt>Revision</dt><dd className="mono">{text(body.revision) || '0'}</dd>
    <dt>Updated</dt><dd className="mono">{utc(body.updated_at)}</dd>
    <dt>Proposed by</dt><dd><Who id={body.proposed_by} /></dd>
    <dt>Approved by</dt><dd><Who id={body.approved_by} /></dd>
  </dl>;
}

export default async function RiskContext({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const agentId = param(params, 'agent', UUID);
  const toolName = param(params, 'tool', TOOL);
  const toolVersion = param(params, 'tv', /^[1-9][0-9]{0,8}$/);
  const [{ read: agentsRead, agents }, toolsRead, identity, trustRead, blastRead, pendingRead, ...decidedReads] = await Promise.all([
    readAgents(),
    govRead('/v1/tools'),
    getSessionIdentity(),
    agentId ? govRead(`/v1/risk/context/agents/${agentId}`, { item: true }) : Promise.resolve(null),
    toolName && toolVersion ? govRead(`/v1/risk/context/tools/${encodeURIComponent(toolName)}/versions/${toolVersion}`, { item: true }) : Promise.resolve(null),
    govRead(`${PROPOSALS}?state=pending&limit=${PENDING_PAGE}`),
    ...['approved', 'rejected', 'expired'].map((state) => govRead(`${PROPOSALS}?state=${state}&limit=${DECIDED_SHOWN}`)),
  ]);
  if (agentsRead.status === 'unauthorized') redirect('/login');
  const role = identity?.role ?? '';
  const pending = pendingRead.status === 'ok' ? itemsOf(pendingRead.body) : [];
  const decided = decidedReads.flatMap((read) => (read.status === 'ok' ? itemsOf(read.body) : []))
    .sort((a, b) => text(b.decided_at).localeCompare(text(a.decided_at))).slice(0, DECIDED_SHOWN);
  // One refusal or outage is said once, for the first of the four reads that did not succeed.
  const failedRead = [pendingRead, ...decidedReads].find((read) => read.status !== 'ok');
  const tools = toolsRead.status === 'ok' ? itemsOf(toolsRead.body).map((t) => text(t.name)).filter(Boolean) : [];
  const trust = trustRead?.status === 'ok' && isObj(trustRead.body) ? trustRead.body : null;
  const blast = blastRead?.status === 'ok' && isObj(blastRead.body) ? blastRead.body : null;

  return <main className="content">
    <PageHeader eyebrow="Governance / risk context" title="Risk context"
      subtitle="Two numbers feed every approval risk score: how far an agent is trusted (0 to 100) and how much damage a tool version can do (blast radius 1 to 5). Each changes only when one person proposes a value and another approves it." />
    <div className="stack">
      <div className="gov-split">
        <Panel title="Agent trust score" description="Look up the current score and its revision.">
          <ReadProblem result={agentsRead} what="The agent registry" retryHref="/governance/risk-context" role={role} />
          <form method="get" action="/governance/risk-context" className="filter-bar" aria-label="Look up a trust score">
            <SelectField id="rc-agent" name="agent" label="Agent" defaultValue={agentId}>
              <option value="">Choose an agent</option>
              {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </SelectField>
            {toolName ? <><input type="hidden" name="tool" value={toolName} /><input type="hidden" name="tv" value={toolVersion} /></> : null}
            <button type="submit" className="btn btn-secondary">Look up</button>
          </form>
          {lookupState(trustRead, 'trust score', `/governance/risk-context?agent=${agentId}`, role)}
          {trust ? <Value body={trust} field="trust_score" label="Trust score" /> : null}
        </Panel>
        <Panel title="Tool blast radius" description="Look up a tool version's blast radius and its revision.">
          <form method="get" action="/governance/risk-context" className="filter-bar" aria-label="Look up a blast radius">
            {tools.length > 0 ? <SelectField id="rc-tool" name="tool" label="Tool" defaultValue={toolName}>
              <option value="">Choose a tool</option>
              {tools.map((t) => <option key={t} value={t}>{t}</option>)}
            </SelectField> : <TextField id="rc-tool" name="tool" label="Tool name" defaultValue={toolName} placeholder="payments.refund" />}
            <TextField id="rc-tv" name="tv" label="Version" type="number" min={1} defaultValue={toolVersion || '1'} />
            {agentId ? <input type="hidden" name="agent" value={agentId} /> : null}
            <button type="submit" className="btn btn-secondary">Look up</button>
          </form>
          {lookupState(blastRead, 'blast radius', `/governance/risk-context?tool=${toolName}&tv=${toolVersion}`, role)}
          {blast ? <Value body={blast} field="blast_radius" label="Blast radius" /> : null}
        </Panel>
      </div>
      <RiskProposals agents={agents.map((a) => ({ id: a.id, name: a.name }))} tools={tools}
        pending={pending} pendingMore={nextCursorOf(pendingRead)} decided={decided}
        listProblem={failedRead ? <ReadProblem result={failedRead} what="The proposal list" retryHref="/governance/risk-context" role={role} /> : null}
        prefill={{ agentId, trustRevision: trust ? Number(trust.revision) || 0 : 0, toolName, toolVersion, blastRevision: blast ? Number(blast.revision) || 0 : 0 }} />
    </div>
  </main>;
}
