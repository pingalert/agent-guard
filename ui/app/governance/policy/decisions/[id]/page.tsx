import { notFound, redirect } from 'next/navigation';
import { authMode } from '../../../../../lib/api/transport';
import { govRead, UUID } from '../../../../../lib/api/gov';
import { decisionPath, parsedBody, toDecisionDetail } from '../../../../../lib/api/decisions';
import { stateLabel } from '../../../../../components/ui/Badge';
import { getSessionIdentity } from '../../../../../lib/session';
import { PageHeader } from '../../../../../components/ui/PageHeader';
import { ErrorState } from '../../../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../../../components/governance/ReadState';
import { DecisionDetailView } from '../../../../../components/governance/DecisionDetailView';

// S3: one policy decision with its stored history window and injection evidence
// (GET /v1/policy-decisions/{id}; audit.read or agent.manage). Another tenant's id is the 404.
export const dynamic = 'force-dynamic';

export default async function PolicyDecision({ params }: { params: Promise<{ id: string }> }) {
  if (authMode() === 'none') redirect('/login');
  const { id } = await params;
  if (!UUID.test(id)) notFound();
  const [read, identity] = await Promise.all([govRead(decisionPath(id), { item: true }), getSessionIdentity()]);
  guardPrimary(read);
  if (read.status === 'not_found') notFound();
  const detail = parsedBody(read, toDecisionDetail);
  const back = '/governance/policy/decisions';
  return <main className="content">
    <PageHeader eyebrow="Governance / policy / decisions" title={detail ? `${stateLabel(detail.outcome)}: ${detail.capability || 'decision'}` : 'Policy decision'}
      subtitle={detail ? `Reason ${detail.reason || '—'}. The history and injection evidence the policy decided on.` : 'One decision of the Tool Gateway.'} />
    <p><a href={back}>Back to decisions</a></p>
    <ReadProblem result={read} what="The decision" retryHref={`${back}/${id}`} role={identity?.role} />
    {read.status === 'ok' && !detail
      ? <ErrorState title="Connection interrupted" retryHref={`${back}/${id}`} retryLabel="Retry connection"><p>The decision answer was not in the expected shape.</p></ErrorState> : null}
    {detail ? <DecisionDetailView detail={detail} /> : null}
  </main>;
}
