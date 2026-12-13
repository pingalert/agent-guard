import { notFound, redirect } from 'next/navigation';
import { fetchInbox, InboxList, type InboxItem } from '../../../components/approvals/InboxList';
import { fetchApprovalArguments } from '../../../lib/api/approval-arguments';
import { PageHeader } from '../../../components/ui/PageHeader';
import { Alert, ErrorState } from '../../../components/ui/States';
import { getSessionIdentity } from '../../../lib/session';
import { forbiddenCopy } from '../../../lib/access';

// approval review inbox. Each pending request shows the exact call it would
// authorize (arguments digest, never argument values), the reported risk breakdown and the
// Approve/Deny control. The route exists only when the approval API answers: a 404 (agp.identity
// or exec.temporal off, or the API not mounted; indistinguishable per the P0 pack contract)
// renders an ordinary Next.js 404 and no approval data.: for every listed request
// the page also loads its server-redacted arguments; one request's failure affects only that
// request (unavailable).
export const dynamic = 'force-dynamic';

export default async function ApprovalInbox() {
  const result = await fetchInbox();
  if (result.status === 'unauthorized') redirect('/login');
  if (result.status === 'not_entitled') notFound();
  const header = <PageHeader eyebrow="Governance / approvals / review" title="Review each call before it runs"
    subtitle="Each request is one tool call the gateway held back. Check the exact call and why it scored high enough to need a person. Approving lets that call run once; denying records a policy denial and nothing runs." />;
  // the role is refused (403): say so instead of reporting an outage.
  if (result.status === 'forbidden') {
    const identity = await getSessionIdentity();
    return (
      <main className="content">
        {header}
        <Alert tone="warning" data-testid="read-forbidden">{forbiddenCopy(identity?.role)} Reading the approval inbox needs agent.manage.</Alert>
      </main>
    );
  }
  if (result.status === 'unavailable') {
    return (
      <main className="content">
        {header}
        <ErrorState title="Connection interrupted" retryHref="/approvals/inbox" retryLabel="Retry connection"><p>The approval service is unavailable or returned a request that could not be verified; nothing is shown and nothing can be decided right now.</p></ErrorState>
      </main>
    );
  }
  return (
    <main className="content">
        {header}
        <InboxList items={await withDetails(result.items)} />
    </main>
  );
}

/** Per-item arguments, fetched in parallel; the fetcher never throws. */
async function withDetails(items: InboxItem[]): Promise<InboxItem[]> {
  return Promise.all(items.map(async (item) => {
    const args = await fetchApprovalArguments(item.approval.id);
    return { ...item, args };
  }));
}
