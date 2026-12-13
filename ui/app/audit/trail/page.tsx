import { redirect } from 'next/navigation';
import { authMode, serverTransport } from '../../../lib/api/transport';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { TextField, FormActions, FormGrid } from '../../../components/ui/Form';
import { Button } from '../../../components/ui/Button';
import { DataTable } from '../../../components/ui/DataTable';
import { StateBadge } from '../../../components/ui/Badge';
import { Alert, EmptyState } from '../../../components/ui/States';
import { govRead, isObj, itemsOf, text, UUID } from '../../../lib/api/gov';
import { getSessionIdentity } from '../../../lib/session';
import { VerifyReport } from '../../../components/audit/VerifyReport';
import { ComplianceExport } from '../../../components/audit/ComplianceExport';

// lineage UI: the bounded 30-day agent evidence trail, read only through the
// public control-API route GET /api/v1/agents/{id}/evidence-trail. Tenant and identity are
// the control API's decision; this page never sends a tenant it chose itself.
// the page opened on an empty form that wanted an agent UUID and two RFC 3339 timestamps typed by hand,
// so a person saw no audit data at all. It now also shows the tenant's newest audit events (GET /api/v1/audit-events,
// which the roles holding audit.read may read, auditor and admin; every read of it is itself audited as audit.read), prefills the window with
// the last 7 days, and links the agents that have runs (GET /v1/agent-runs: audit.read or agent.manage), so a trail
// opens with one click. Nothing is invented: each panel is one public read, and a refusal is said in its panel.
export const dynamic = 'force-dynamic';

const MAX_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;
const AGENT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

type TrailItem = { sequence: number; id: string; occurred_at: string; action: string; resource: string; outcome: string; previous_hash: string; event_hash: string; hash_verified: boolean };
type Segment = { segment_index: number; object_key: string; sha256: string };
type Trail = { agent_id: string; from: string; to: string; items: TrailItem[]; archive_segments: Segment[]; truncated: boolean };

type AuditEvent = { id: string; occurred_at: string; actor: string; action: string; resource: string; outcome: string; event_hash: string };
type RecentEvents = { status: 'ok'; items: AuditEvent[]; next: string } | { status: 'forbidden' | 'unavailable' };
type AgentLink = { id: string; name: string };

type SearchParams = Promise<{ agent?: string; from?: string; to?: string; cursor?: string }>;

const DEFAULT_WINDOW_DAYS = 7;
const EVENT_PAGE = 50;

/** The window the form starts with: the last 7 days, ending now (whole seconds, UTC). */
function defaultWindow(now: Date = new Date()): { from: string; to: string } {
  const iso = (d: Date) => d.toISOString().slice(0, 19) + 'Z';
  return { from: iso(new Date(now.getTime() - DEFAULT_WINDOW_DAYS * 24 * 60 * 60 * 1000)), to: iso(now) };
}

/** The tenant's newest audit events (an audit.read read: auditor or admin). A page of 50; `cursor` is the last id of the page before. */
async function loadRecentEvents(cursor: string): Promise<RecentEvents> {
  const transport = await serverTransport('auditor');
  if (transport.status !== 'ok') return { status: transport.status === 'unauthorized' ? 'forbidden' : 'unavailable' };
  const query = new URLSearchParams({ limit: String(EVENT_PAGE) });
  if (cursor) query.set('cursor', cursor);
  try {
    const response = await fetch(`${transport.base}/api/v1/audit-events?${query.toString()}`, { cache: 'no-store', headers: transport.headers });
    if (response.status === 401 || response.status === 403) return { status: 'forbidden' };
    if (!response.ok) return { status: 'unavailable' };
    const body: unknown = await response.json();
    const items = itemsOf(body).map((e) => ({ id: text(e.id), occurred_at: text(e.occurred_at), actor: text(e.actor), action: text(e.action),
      resource: text(e.resource), outcome: text(e.outcome), event_hash: text(e.event_hash) })).filter((e) => UUID.test(e.id));
    return { status: 'ok', items, next: isObj(body) && UUID.test(text(body.next_cursor)) ? text(body.next_cursor) : '' };
  } catch {
    return { status: 'unavailable' };
  }
}

/** The agents that have at least one run, newest run first (their ids are what the trail form asks for). */
async function loadAgentsWithRuns(): Promise<AgentLink[]> {
  const read = await govRead('/v1/agent-runs?limit=100');
  if (read.status !== 'ok') return [];
  const seen = new Map<string, string>();
  for (const run of itemsOf(read.body)) {
    const id = text(run.agent_id);
    if (UUID.test(id) && !seen.has(id)) seen.set(id, text(run.agent_name) || id);
  }
  return [...seen].map(([id, name]) => ({ id, name }));
}

function validateTrailQuery(agent: string, from: string, to: string): string | null {
  if (!AGENT_ID.test(agent)) return 'Enter an agent ID (UUIDv7).';
  const start = Date.parse(from), end = Date.parse(to);
  if (Number.isNaN(start) || Number.isNaN(end)) return 'Enter the window as RFC 3339 timestamps.';
  if (start >= end) return 'The window start must be before its end.';
  if (end - start > MAX_WINDOW_MS) return 'The trail window is limited to 30 days.';
  return null;
}

async function loadTrail(agent: string, from: string, to: string): Promise<{ status: 'ok'; trail: Trail; link: string } | { status: 'not_found' | 'invalid' | 'forbidden' | 'unavailable'; link: string }> {
  const path = `/api/v1/agents/${encodeURIComponent(agent)}/evidence-trail?${new URLSearchParams({ from, to }).toString()}`;
  // the server transport decides the identity (local preview or session cookie).
  const transport = await serverTransport('auditor');
  if (transport.status === 'unauthorized') return { status: 'forbidden', link: path };
  if (transport.status === 'unavailable') return { status: 'unavailable', link: path };
  try {
    const response = await fetch(transport.base + path, { cache: 'no-store', headers: transport.headers });
    if (response.status === 404) return { status: 'not_found', link: path };
    if (response.status === 400) return { status: 'invalid', link: path };
    if (response.status === 401 || response.status === 403) return { status: 'forbidden', link: path };
    if (!response.ok) return { status: 'unavailable', link: path };
    return { status: 'ok', trail: (await response.json()) as Trail, link: path };
  } catch {
    return { status: 'unavailable', link: path };
  }
}

function short(hash: string): string {
  return hash.slice(0, 12) + '…';
}

export default async function AuditTrail({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const { agent = '', from = '', to = '', cursor = '' } = await searchParams;
  const submitted = agent !== '' || from !== '' || to !== '';
  const problem = submitted ? validateTrailQuery(agent, from, to) : null;
  const window = defaultWindow();
  const page = UUID.test(cursor) ? cursor : '';
  // An evidence trail is read by the auditor and admin roles: only they are offered the agent links.
  const role = (await getSessionIdentity())?.role;
  const mayReadTrail = role === 'auditor' || role === 'admin';
  const [result, recent, agents] = await Promise.all([
    submitted && !problem ? loadTrail(agent, from, to) : Promise.resolve(null),
    submitted ? Promise.resolve(null) : loadRecentEvents(page),
    mayReadTrail ? loadAgentsWithRuns() : Promise.resolve([] as AgentLink[]),
  ]);
  const trailHref = (id: string) => `/audit/trail?${new URLSearchParams({ agent: id, from: window.from, to: window.to }).toString()}`;
  // the query is a form panel; refusals are inline alerts; events and archive segments are tables.
  return <main className="content">
    <PageHeader eyebrow="Governance / audit" title="Evidence trail"
      subtitle="Each event carries its hash-chain proof and the archive segment that holds it. Windows are limited to 30 days. Retention: agent trail 30 days, audit 365 days." />
    <div className="stack">
      <Panel title="Load a trail">
        <form method="get" action="/audit/trail" aria-label="Trail query" className="form-panel">
          <FormGrid>
            <TextField id="trail-agent" name="agent" label="Agent ID" defaultValue={agent} required help="A UUIDv7." autoComplete="off" />
            <TextField id="trail-from" name="from" label="From" defaultValue={from || window.from} placeholder="2026-09-01T00:00:00Z" required help="RFC 3339, UTC. Starts at the last 7 days." />
            <TextField id="trail-to" name="to" label="To" defaultValue={to || window.to} placeholder="2026-09-28T00:00:00Z" required help="At most 30 days after From, and not in the future." />
          </FormGrid>
          <FormActions><Button type="submit" variant="primary">Load trail</Button>{submitted ? <a className="btn btn-secondary" href="/audit/trail">Recent audit events</a> : null}</FormActions>
        </form>
        {agents.length > 0 ? <div className="stack-tight" data-testid="trail-agents">
          <p className="muted small">Agents with runs. Open the last 7 days of one; an agent whose calls never went through the Tool Gateway has no trail.</p>
          <ul className="plain-list">
            {agents.map((a) => <li key={a.id}><a href={trailHref(a.id)}>{a.name}</a> <code className="mono small">{a.id}</code></li>)}
          </ul>
        </div> : null}
      </Panel>
      {mayReadTrail ? <Panel title="Export compliance report"
        description="Decision counts by outcome, approvals, kill events, attestation failures, the audit-chain check and the assurance evidence index for a window, with a manifest digest. Each export is recorded (audit.read).">
        <ComplianceExport defaultFrom={window.from} defaultTo={window.to} />
      </Panel> : null}
      {mayReadTrail ? <Panel title="Verify a report" description="Check that an exported compliance report is untouched and signed by a key of this workspace.">
        <VerifyReport />
      </Panel> : null}
      {recent ? <Panel title="Recent audit events" data-testid="recent-audit-events"
        description="The tenant's audit log, newest first: every governed action with its outcome and its place in the hash chain. Reading it is itself recorded (audit.read).">
        {recent.status === 'forbidden' ? <Alert tone="neutral" data-testid="recent-forbidden">The tenant audit log is read by the auditor and admin roles (audit.read).</Alert> : null}
        {recent.status === 'unavailable' ? <Alert tone="danger" title="Audit log unavailable">The control API could not serve the audit events. Nothing is shown rather than a partial list.</Alert> : null}
        {recent.status === 'ok' ? <>
          <DataTable label="Recent audit events" rows={recent.items} rowKey={(e) => e.id}
            empty={<EmptyState title="No audit events">Nothing has been recorded for this workspace yet.</EmptyState>}
            columns={[
              { key: 'time', header: 'Occurred', cell: (e) => <span className="mono">{e.occurred_at}</span> },
              { key: 'action', header: 'Action', cell: (e) => e.action },
              { key: 'resource', header: 'Resource', cell: (e) => e.resource || '—' },
              { key: 'outcome', header: 'Outcome', cell: (e) => <StateBadge state={e.outcome} /> },
              { key: 'actor', header: 'Actor', cell: (e) => <code title={e.actor}>{short(e.actor.replace(/^principal:/, ''))}</code> },
              { key: 'hash', header: 'Event hash', cell: (e) => <code title={e.event_hash}>{short(e.event_hash)}</code> },
            ]} />
          <div className="button-row">
            {page ? <a className="btn btn-secondary btn-sm" href="/audit/trail">Newest</a> : null}
            {recent.next ? <a className="btn btn-secondary btn-sm" href={`/audit/trail?cursor=${recent.next}`} data-testid="recent-older">Older events</a> : null}
          </div>
        </> : null}
      </Panel> : null}
      {problem ? <Alert tone="danger" title="Invalid window">{problem}</Alert> : null}
      {result && result.status === 'not_found' ? <Alert tone="warning" title="No evidence trail found">No trail is available for this agent in your workspace.</Alert> : null}
      {result && result.status === 'invalid' ? <Alert tone="danger" title="Invalid window">The control API rejected this window (30-day bound and retention).</Alert> : null}
      {result && result.status === 'forbidden' ? <Alert tone="danger" title="Not permitted">Reading the evidence trail needs the auditor or admin role.</Alert> : null}
      {result && result.status === 'unavailable' ? <Alert tone="danger" title="Trail unavailable">The control API could not serve the trail. Nothing is shown rather than a partial trail.</Alert> : null}
      {result && result.status === 'ok' ? <Panel title={`${result.trail.items.length} events${result.trail.truncated ? ' (truncated at 1000)' : ''}`}
        actions={<a className="btn btn-secondary btn-sm" href={result.link} data-testid="evidence-link">Evidence JSON (public API)</a>}>
        <DataTable label="Trail events" rows={result.trail.items} rowKey={(item) => item.id}
          empty={<EmptyState title="No events">No event falls in this window.</EmptyState>}
          columns={[
            { key: 'seq', header: '#', cell: (item) => <code>#{item.sequence}</code> },
            { key: 'time', header: 'Occurred', cell: (item) => <span className="mono">{item.occurred_at}</span> },
            { key: 'action', header: 'Action', cell: (item) => item.action },
            { key: 'outcome', header: 'Outcome', cell: (item) => <StateBadge state={item.outcome} /> },
            { key: 'hash', header: 'Event hash', cell: (item) => <code title={item.event_hash}>{short(item.event_hash)}</code> },
            { key: 'chain', header: 'Chain', cell: (item) => item.hash_verified ? <StateBadge state="verified" label="Chain verified" /> : <StateBadge state="unverified" label="Chain broken" /> },
          ]} />
        <h3>Archive segments</h3>
        <DataTable label="Archive segments" rows={result.trail.archive_segments} rowKey={(seg) => String(seg.segment_index)}
          empty={<p className="muted small">No archive segment yet.</p>}
          columns={[
            { key: 'index', header: 'Segment', cell: (seg) => seg.segment_index },
            { key: 'key', header: 'Object key', cell: (seg) => <code>{seg.object_key}</code> },
            { key: 'sha', header: 'SHA-256', cell: (seg) => <code title={seg.sha256}>{short(seg.sha256)}</code> },
          ]} />
      </Panel> : null}
    </div>
  </main>;
}
