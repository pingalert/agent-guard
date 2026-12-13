import { redirect } from 'next/navigation';
import { authMode } from '../../../../lib/api/transport';
import { govRead, param, readAgents, UUID, type SearchParams } from '../../../../lib/api/gov';
import {
  decisionsPath, decisionsSummaryPath, OUTCOMES, parsedBody, RANGES, STAGES, toDecisionPage, toDecisionSummary, type DecisionFilter, type DecisionGroup,
} from '../../../../lib/api/decisions';
import { reasonWords, utcSeconds } from '../../../../lib/api/runs';
import { stateLabel } from '../../../../components/ui/Badge';
import { getSessionIdentity } from '../../../../lib/session';
import { PageHeader, Panel } from '../../../../components/ui/PageHeader';
import { Alert, ErrorState } from '../../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../../components/governance/ReadState';
import { DecisionsList } from '../../../../components/governance/DecisionsList';

// policy decisions (audit.read or agent.manage). GET /v1/policy-decisions lists what the
// Tool Gateway decided, newest first; the filters are plain query parameters (a GET form), the time
// range is a preset resolved to from/to here so "load more" in the browser keeps the same window.
// A summary strip (GET /v1/policy-decisions/summary, grouped by capability and reason) links each
// group to the same page with that group's filters applied.
export const dynamic = 'force-dynamic';

const PATH = '/governance/policy/decisions';
const TOKEN = /^[A-Za-z0-9._:@/+=-]{1,256}$/;
const GROUPS_SHOWN = 8;

export default async function PolicyDecisions({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const range = RANGES.find((r) => r.key === param(params, 'range')) ?? RANGES[1];
  const f = {
    outcome: OUTCOMES.find((o) => o === param(params, 'outcome')) ?? '',
    reason: param(params, 'reason', TOKEN),
    capability: param(params, 'capability', TOKEN),
    agent_id: param(params, 'agent_id', UUID),
    run_id: param(params, 'run_id', UUID),
    stage: param(params, 'stage', TOKEN),
    policy_bundle: param(params, 'policy_bundle', TOKEN),
  };
  const now = Date.now();
  const filter: DecisionFilter = { ...f, from: new Date(now - range.ms).toISOString(), to: new Date(now).toISOString() };
  const filtered = Object.values(f).some(Boolean);

  const [read, summaryRead, { agents }, identity] = await Promise.all([
    govRead(decisionsPath(filter)), govRead(decisionsSummaryPath(filter)), readAgents(), getSessionIdentity(),
  ]);
  guardPrimary(read);
  const page = parsedBody(read, toDecisionPage);
  const summary = parsedBody(summaryRead, toDecisionSummary);

  const href = (extra: Record<string, string | null>): string => {
    const q = new URLSearchParams();
    q.set('range', range.key);
    for (const [k, v] of Object.entries({ ...f, ...extra })) if (v) q.set(k, v);
    return `${PATH}?${q.toString()}`;
  };
  const groupHref = (g: DecisionGroup): string => href({ capability: g.keys.capability ?? f.capability, reason: g.keys.reason ?? f.reason });
  const groupTitle = (g: DecisionGroup): string => [g.keys.capability, g.keys.reason].filter(Boolean).join(' / ') || 'ungrouped';

  return <main className="content">
    <PageHeader eyebrow="Governance / policy" title="Policy decisions"
      subtitle="Every decision the Tool Gateway made about an agent's tool call: allowed, denied, steered to an approved alternative tool, held for approval or stopped by a kill switch, with the reason, the risk score and the policy version that decided." />
    <div className="stack">
      <Panel title="Filters">
        <form method="get" action={PATH} className="filter-grid" data-testid="decisions-filters">
          <div className="field-cell">
            <label className="field-label" htmlFor="dec-range">Time range</label>
            <select id="dec-range" name="range" className="control" defaultValue={range.key}>
              {RANGES.map((r) => <option key={r.key} value={r.key}>{r.label}</option>)}
            </select>
          </div>
          <div className="field-cell">
            <label className="field-label" htmlFor="dec-outcome">Outcome</label>
            <select id="dec-outcome" name="outcome" className="control" defaultValue={f.outcome}>
              <option value="">Any outcome</option>
              {OUTCOMES.map((o) => <option key={o} value={o}>{stateLabel(o)}</option>)}
            </select>
          </div>
          <div className="field-cell">
            <label className="field-label" htmlFor="dec-reason">Reason</label>
            <input id="dec-reason" name="reason" className="control" defaultValue={f.reason} placeholder="e.g. policy_risk_high" />
          </div>
          <div className="field-cell">
            <label className="field-label" htmlFor="dec-capability">Capability</label>
            <input id="dec-capability" name="capability" className="control" defaultValue={f.capability} placeholder="e.g. tickets.create" />
          </div>
          <div className="field-cell">
            <label className="field-label" htmlFor="dec-agent">Agent</label>
            <select id="dec-agent" name="agent_id" className="control" defaultValue={f.agent_id}>
              <option value="">All agents</option>
              {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </select>
          </div>
          <div className="field-cell">
            <label className="field-label" htmlFor="dec-stage">Stage</label>
            <select id="dec-stage" name="stage" className="control" defaultValue={f.stage}>
              <option value="">Any stage</option>
              {STAGES.map((s) => <option key={s} value={s}>{stateLabel(s)}</option>)}
              {f.stage && !STAGES.some((s) => s === f.stage) ? <option value={f.stage}>{f.stage}</option> : null}
            </select>
          </div>
          <div className="field-cell">
            <label className="field-label" htmlFor="dec-bundle">Policy bundle</label>
            <input id="dec-bundle" name="policy_bundle" className="control" defaultValue={f.policy_bundle} placeholder="version@sha256:digest" />
          </div>
          {f.run_id ? <input type="hidden" name="run_id" value={f.run_id} /> : null}
          <div className="button-row">
            <button type="submit" className="btn btn-secondary">Apply</button>
            {filtered || range.key !== '24h' ? <a className="btn btn-secondary" href={PATH}>Clear</a> : null}
          </div>
        </form>
        {f.run_id ? <p className="muted">Showing decisions for one run. <a href={href({ run_id: null })}>Show all runs</a></p> : null}
      </Panel>

      <Panel title="Patterns">
        {summaryRead.status !== 'ok' ? <ReadProblem result={summaryRead} what="The decision summary" retryHref={href({})} role={identity?.role} /> : null}
        {summaryRead.status === 'ok' && !summary
          ? <Alert tone="warning">The decision summary was not in the expected shape.</Alert> : null}
        {summary && summary.groups.length === 0 ? <p className="muted" data-testid="decisions-summary-empty">No decisions in this range to group.</p> : null}
        {summary && summary.groups.length > 0 ? <>
          <p className="muted">{summary.total} decisions in this range, grouped by capability and reason. Select a group to filter to it.</p>
          <ul className="group-strip" data-testid="decisions-summary">
            {summary.groups.slice(0, GROUPS_SHOWN).map((g) => <li key={`${g.keys.capability}|${g.keys.reason}`}>
              <a className="group-card" href={groupHref(g)}>
                <span className="group-card__count">{g.count}</span>
                <span className="mono">{groupTitle(g)}</span>
                {g.keys.reason && reasonWords(g.keys.reason) ? <span className="cell-sub">{reasonWords(g.keys.reason)}</span> : null}
                <span className="cell-sub">{g.allowed} allowed · {g.denied} denied · last seen {utcSeconds(g.last_at)}</span>
              </a>
            </li>)}
          </ul>
          {summary.groups.length > GROUPS_SHOWN || summary.truncated
            ? <p className="muted">Showing the {Math.min(GROUPS_SHOWN, summary.groups.length)} largest groups{summary.truncated ? '; the summary itself is truncated, so narrow the filters to see the rest' : ''}.</p> : null}
        </> : null}
      </Panel>

      <Panel title="Decisions">
        <ReadProblem result={read} what="Policy decisions" retryHref={href({})} role={identity?.role} />
        {read.status === 'ok' && !page
          ? <ErrorState title="Connection interrupted" retryHref={href({})} retryLabel="Retry connection"><p>The decisions answer was not in the expected shape.</p></ErrorState> : null}
        {page ? <DecisionsList key={JSON.stringify(filter)} initial={page.items} nextCursor={page.next_cursor} filter={filter} filtered={filtered} /> : null}
      </Panel>
    </div>
  </main>;
}
