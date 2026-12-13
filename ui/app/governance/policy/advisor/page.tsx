import { redirect } from 'next/navigation';
import { authMode } from '../../../../lib/api/transport';
import { govRead, param, type SearchParams } from '../../../../lib/api/gov';
import {
  parsedBody, PROPOSAL_RULES, PROPOSAL_STATUSES, proposalsPath, relativeTime, ruleBadge, STATUS_PATH, toAdvisorStatus, toProposalPage, type AdvisorFilter,
} from '../../../../lib/api/advisor';
import { utcSeconds } from '../../../../lib/api/runs';
import { stateLabel } from '../../../../components/ui/Badge';
import { getSessionIdentity } from '../../../../lib/session';
import { PageHeader, Panel } from '../../../../components/ui/PageHeader';
import { Alert, ErrorState } from '../../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../../components/governance/ReadState';
import { AdvisorList } from '../../../../components/governance/AdvisorList';
import { AdvisorRunBar } from '../../../../components/governance/AdvisorRunBar';

// the policy advisor (audit.read or agent.manage to read, agent.manage to act). The server
// derives proposals from the policy decision log; this page lists them (GET
// /v1/policy/advisor/proposals), shows the advisor's status (GET /v1/policy/advisor/status) and
// lets a person dismiss one, add it to the policy draft or run the advisor now. The filters are a
// plain GET form. The advisor proposes; a person decides.
export const dynamic = 'force-dynamic';

const PATH = '/governance/policy/advisor';

export default async function PolicyAdvisor({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const status = PROPOSAL_STATUSES.find((s) => s === param(params, 'status')) ?? 'open';
  const rule = PROPOSAL_RULES.find((r) => r === param(params, 'rule')) ?? '';
  const filter: AdvisorFilter = { status, rule };
  const filtered = status !== 'open' || rule !== '';
  const retryHref = filtered ? `${PATH}?${new URLSearchParams({ status, ...(rule ? { rule } : {}) }).toString()}` : PATH;

  const [read, statusRead, identity] = await Promise.all([govRead(proposalsPath(filter)), govRead(STATUS_PATH), getSessionIdentity()]);
  guardPrimary(read);
  const page = parsedBody(read, toProposalPage);
  const advisor = parsedBody(statusRead, toAdvisorStatus);

  return <main className="content">
    <PageHeader eyebrow="Governance / policy" title="Policy advisor"
      subtitle="Proposals the server derives from the policy decision log: a permission that is always approved, denials that keep clustering, a permission nobody uses. The advisor proposes and a person decides; nothing changes until you act." />
    <div className="stack">
      <Panel title="Advisor">
        <ReadProblem result={statusRead} what="The advisor status" retryHref={retryHref} role={identity?.role} />
        {statusRead.status === 'ok' && !advisor ? <Alert tone="warning">The advisor status was not in the expected shape.</Alert> : null}
        {advisor ? <div className="stack-tight" data-testid="advisor-status">
          <p><strong>{advisor.enabled ? 'The advisor runs by itself.' : 'The advisor runs when a person starts it.'}</strong>{' '}
            {advisor.enabled ? 'Periodic runs are on in this installation; Run now adds one.' : 'Periodic runs are off in this installation: use Run now.'}{' '}
            It looks at the last {advisor.window_days} {advisor.window_days === 1 ? 'day' : 'days'} of decisions. {advisor.open} {advisor.open === 1 ? 'proposal is' : 'proposals are'} open.</p>
          <p className="muted">Last run: {advisor.last_run_at ? `${relativeTime(advisor.last_run_at)} (${utcSeconds(advisor.last_run_at)})` : 'never'}.</p>
        </div> : null}
        <AdvisorRunBar />
      </Panel>

      <Panel title="Filters">
        <form method="get" action={PATH} className="filter-grid" data-testid="advisor-filters">
          <div className="field-cell">
            <label className="field-label" htmlFor="adv-status">Status</label>
            <select id="adv-status" name="status" className="control" defaultValue={status}>
              {PROPOSAL_STATUSES.map((s) => <option key={s} value={s}>{stateLabel(s)}</option>)}
            </select>
          </div>
          <div className="field-cell">
            <label className="field-label" htmlFor="adv-rule">Rule</label>
            <select id="adv-rule" name="rule" className="control" defaultValue={rule}>
              <option value="">Any rule</option>
              {PROPOSAL_RULES.map((r) => <option key={r} value={r}>{ruleBadge(r).label}</option>)}
            </select>
          </div>
          <div className="button-row">
            <button type="submit" className="btn btn-secondary">Apply</button>
            {filtered ? <a className="btn btn-secondary" href={PATH}>Clear</a> : null}
          </div>
        </form>
      </Panel>

      <Panel title="Proposals">
        <ReadProblem result={read} what="Advisor proposals" retryHref={retryHref} role={identity?.role} />
        {read.status === 'ok' && !page
          ? <ErrorState title="Connection interrupted" retryHref={retryHref} retryLabel="Retry connection"><p>The proposals answer was not in the expected shape.</p></ErrorState> : null}
        {page ? <AdvisorList key={`${status}|${rule}|${advisor?.last_run_at ?? ''}|${advisor?.open ?? ''}`} initial={page.items} nextCursor={page.next_cursor} filter={filter}
          lastRunAt={advisor?.last_run_at ?? null} /> : null}
      </Panel>
    </div>
  </main>;
}
