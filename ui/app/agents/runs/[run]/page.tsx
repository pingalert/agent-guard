import { notFound, redirect } from 'next/navigation';
import { authMode } from '../../../../lib/api/transport';
import { govRead } from '../../../../lib/api/gov';
import { parsedBody, timelinePath, toTimeline } from '../../../../lib/api/runs';
import { getSessionIdentity } from '../../../../lib/session';
import { PageHeader } from '../../../../components/ui/PageHeader';
import { ErrorState } from '../../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../../components/governance/ReadState';
import { RunTimeline } from '../../../../components/agents/RunTimeline';

// one run's timeline (agent.manage or audit.read): GET /v1/agent-runs/{run}/timeline.
// The first read is server-side; RunTimeline refreshes it while the run is running. A 403 is the
// usual "not allowed" state and a 404 the ordinary not-found page.
export const dynamic = 'force-dynamic';

const RUN_ID = /^[A-Za-z0-9._:-]{1,128}$/;

export default async function RunPage({ params }: { params: Promise<{ run: string }> }) {
  if (authMode() === 'none') redirect('/login');
  const { run } = await params;
  if (!RUN_ID.test(run)) notFound();
  const [read, identity] = await Promise.all([govRead(timelinePath(run), { item: true }), getSessionIdentity()]);
  guardPrimary(read);
  if (read.status === 'not_found') notFound();
  const timeline = parsedBody(read, toTimeline);
  const retryHref = `/agents/runs/${encodeURIComponent(run)}`;
  return <main className="content">
    <PageHeader eyebrow="Agents / runs" title="Run timeline"
      subtitle="Each governed event of this run in order: the tool calls the gateway allowed or denied and why, the model calls with their cost, approvals and kills."
      actions={<a className="btn btn-secondary" href="/agents/runs">All runs</a>} />
    <ReadProblem result={read} what="This run" retryHref={retryHref} role={identity?.role} />
    {read.status === 'ok' && !timeline
      ? <ErrorState title="Connection interrupted" retryHref={retryHref} retryLabel="Retry connection"><p>The timeline answer was not in the expected shape.</p></ErrorState> : null}
    {timeline ? <RunTimeline initial={timeline} /> : null}
  </main>;
}
