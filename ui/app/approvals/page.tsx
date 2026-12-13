import { notFound, redirect } from 'next/navigation';
import { fetchApprovals } from '../../lib/api/approvals';
import { ApprovalRows } from '../../components/approvals/ApproveDeny';
import { PageHeader } from '../../components/ui/PageHeader';
import { Alert, ErrorState } from '../../components/ui/States';
import { getSessionIdentity } from '../../lib/session';
import { forbiddenCopy } from '../../lib/access';

// minimal HITL inbox. The route renders only when the approval API
// answers: fetchApprovals' 'not_entitled' result (agp.identity or exec.temporal off, or
// the route not mounted, an indistinguishable 404 per the P0 pack contract) renders an
// ordinary Next.js 404 rather than any approval data. HITL is not maker-checker: each row
// authorizes exactly one refused tool call. No arguments or risk breakdown are shown.
export const dynamic = 'force-dynamic';

// ?state= shows decided requests too (their token and resume states).
const STATES = ['pending', 'approved', 'denied', 'expired'] as const;
type Search = Promise<Record<string, string | string[] | undefined>>;

export default async function Approvals({ searchParams }: { searchParams: Search }) {
  const raw = (await searchParams).state;
  const state = STATES.find((s) => s === (Array.isArray(raw) ? raw[0] : raw)) ?? 'pending';
  const result = await fetchApprovals(state);
  if (result.status === 'unauthorized') redirect('/login');
  if (result.status === 'not_entitled') notFound();
  const header = <PageHeader eyebrow="Governance / approvals" title="Tool calls awaiting approval"
    subtitle="Each request is one tool call the gateway held back for a human decision. Approving lets that exact call run once; denying records a policy denial and nothing runs. Nobody approves their own request, and an undecided request expires."
    actions={<a className="btn btn-secondary" href="/approvals/inbox">Open the approval inbox</a>} />;
  // the role is refused (403): say so instead of reporting an outage.
  if (result.status === 'forbidden') {
    const identity = await getSessionIdentity();
    return (
      <main className="content">
        {header}
        <Alert tone="warning" data-testid="read-forbidden">{forbiddenCopy(identity?.role)} Reading the approval list needs agent.manage.</Alert>
      </main>
    );
  }
  if (result.status === 'unavailable') {
    return (
      <main className="content">
        {header}
        <ErrorState title="Connection interrupted" retryHref="/approvals" retryLabel="Retry connection"><p>The approval service is unavailable; no request can be decided right now.</p></ErrorState>
      </main>
    );
  }
  return (
    <main className="content">
        {header}
        <nav className="button-row" aria-label="Filter by state">
          {STATES.map((s) => <a key={s} href={`/approvals?state=${s}`} className={`btn btn-sm ${s === state ? 'btn-primary' : 'btn-secondary'}`}
            aria-current={s === state ? 'page' : undefined}>{s[0].toUpperCase() + s.slice(1)}</a>)}
        </nav>
        {state === 'approved' ? <p className="muted small">Approving issues a one-use token and resumes the held call at the Tool Gateway. Locally a call filed by a person is not resumed (the resume fails and the token is revoked); a call filed by an agent is.</p> : null}
        <ApprovalRows items={result.items} state={state} />
    </main>
  );
}
