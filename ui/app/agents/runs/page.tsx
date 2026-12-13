import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead, param, readAgents, UUID, type SearchParams } from '../../../lib/api/gov';
import { parsedBody, RUN_STATES, runsPath, toRunPage } from '../../../lib/api/runs';
import { stateLabel } from '../../../components/ui/Badge';
import { getSessionIdentity } from '../../../lib/session';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { Alert, ErrorState } from '../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../components/governance/ReadState';
import { RunsList } from '../../../components/agents/RunsList';
import { DemoAgentPanel } from '../../../components/agents/DemoAgentPanel';
import { demoAgentConfig } from '../../../lib/demo-agent-server';

// agent runs (agent.manage or audit.read). GET /v1/agent-runs lists the tenant's runs,
// newest first; the filters are plain query parameters (a GET form), "load more" follows
// next_cursor in the browser. Each row opens the run's timeline (/agents/runs/[run]).
// on the plain local demo the page also offers "Run the demo agent" (the UI server's route
// /demo/agent; the server environment says whether it exists here, the route decides who may use
// it). Behind a public hostname one line says the control is off; anywhere else nothing is shown.
export const dynamic = 'force-dynamic';

export default async function AgentRuns({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const agentId = param(params, 'agent_id', UUID);
  const state = RUN_STATES.find((s) => s === param(params, 'state')) ?? '';
  const [read, { agents }, identity] = await Promise.all([govRead(runsPath({ agent_id: agentId, state })), readAgents(), getSessionIdentity()]);
  guardPrimary(read);
  const page = parsedBody(read, toRunPage);
  const demoAgent = demoAgentConfig();
  return <main className="content">
    <PageHeader eyebrow="Agents / runs" title="Agent runs"
      subtitle="Every run an agent started, newest first. Open one to see its tool calls, model calls, approvals and kills as a single timeline." />
    <div className="stack">
      {demoAgent.state === 'on' ? <DemoAgentPanel /> : demoAgent.reason === 'public-hostname'
        ? <Alert tone="neutral" data-testid="demo-agent-off">Run the demo agent: this control is off on a public demo (it exists only on a stack served at http://localhost:3000).</Alert>
        : null}
      <Panel title="Runs">
        <form method="get" action="/agents/runs" className="button-row" data-testid="runs-filters">
          <label className="field-label" htmlFor="runs-agent">Agent</label>
          <select id="runs-agent" name="agent_id" className="control" defaultValue={agentId}>
            <option value="">All agents</option>
            {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
          <label className="field-label" htmlFor="runs-state">State</label>
          <select id="runs-state" name="state" className="control" defaultValue={state}>
            <option value="">Any state</option>
            {RUN_STATES.map((s) => <option key={s} value={s}>{stateLabel(s)}</option>)}
          </select>
          <button type="submit" className="btn btn-secondary">Apply</button>
          {agentId || state ? <a className="btn btn-secondary" href="/agents/runs">Clear</a> : null}
        </form>
        <ReadProblem result={read} what="Agent runs" retryHref="/agents/runs" role={identity?.role} />
        {read.status === 'ok' && !page
          ? <ErrorState title="Connection interrupted" retryHref="/agents/runs" retryLabel="Retry connection"><p>The runs answer was not in the expected shape.</p></ErrorState> : null}
        {page ? <RunsList key={`${agentId}|${state}`} initial={page.items} nextCursor={page.next_cursor} agentId={agentId} state={state} /> : null}
      </Panel>
    </div>
  </main>;
}
