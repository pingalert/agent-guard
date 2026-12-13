/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// "Run the demo agent" on the Agent runs page of the plain local demo. Four buttons start
// the four scripted scenarios of the stack's LangGraph agent through the UI server's route
// /demo/agent (ui/lib/demo-agent-server.ts decides who may; this panel never does). The page
// renders the panel only when the server is configured for it. What the panel shows comes from the
// route's answers: 403 is the shared "Your role cannot do this" line, 409 a plain sentence, a
// started run a link to its timeline. While a run is in progress or waits for an approval the
// panel says which run and reads the state again every few seconds.
import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { Panel } from '../ui/PageHeader';
import { Button } from '../ui/Button';
import { Alert } from '../ui/States';
import { forbiddenCopy } from '../../lib/access';
import { shortId } from '../../lib/api/gov';
import { DEMO_SCENARIOS, readDemoAgent, startDemoScenario, type DemoAgentResult, type DemoScenario } from '../../lib/api/demo-agent';
import { useAccess } from '../access';

const POLL_MS = 4000;
const MAX_POLLS = 150; // ten minutes of automatic reads; a run may wait for an approval for longer

const SCENARIOS: Readonly<Record<DemoScenario, { label: string; what: string }>> = {
  allowed: { label: 'Allowed call', what: 'One kb.search call: the Tool Gateway allows it, the tool runs, and the agent summarises through the model gateway. The run ends Succeeded.' },
  denied: { label: 'Denied call', what: 'kb.search, then crm.export: policy refuses the export (risk is high), the agent says so and still summarises. The run ends Succeeded with one denied call.' },
  approval: { label: 'Held for approval', what: 'billing.lookup is held for a person. The run stays Running until someone approves or denies it in the Approval inbox.' },
  killed: { label: 'Killed loop', what: 'kb.search every 4 seconds, at most 15 times. Engage a kill for this agent on the Kill console within 40 seconds and the run ends Cancelled at the first refused call.' },
};

const SESSION_ENDED = 'Your session has ended. Sign in again to continue.';

export type Started = { scenario: DemoScenario; runId: string; agentId: string | null };

function RunLink({ id }: { id: string }) {
  return <Link href={`/agents/runs/${encodeURIComponent(id)}`} title={id} data-testid="demo-agent-run-link"><code>{shortId(id)}</code></Link>;
}

function CopyId({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return <>
    <code>{value}</code>{' '}
    <button type="button" className="btn btn-secondary btn-sm" aria-label={`Copy ${value}`} onClick={() => {
      void navigator.clipboard?.writeText(value).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); }, () => undefined);
    }}>{copied ? 'Copied' : 'Copy'}</button>
  </>;
}

/** What to do after a start, per scenario. */
function StartedNote({ started }: { started: Started }) {
  return <Alert tone="success" data-testid="demo-agent-started" title={`Started: ${SCENARIOS[started.scenario].label}`}>
    <p>Run <RunLink id={started.runId} /> was started. <Link href={`/agents/runs/${encodeURIComponent(started.runId)}`}>View timeline</Link>
      {' '}or <a href="/agents/runs">reload the list</a> to see it as the top row.</p>
    {started.scenario === 'approval'
      ? <p>The run pauses at the held call. Approve or deny it in the <Link href="/approvals/inbox">Approval inbox</Link> (as someone who can manage agents); the run then goes on or ends.</p> : null}
    {started.scenario === 'killed'
      ? <p data-testid="demo-agent-kill-hint">Within 40 seconds, engage a kill for this agent on the <Link href="/operator/kill">Kill console</Link> (an operator or admin):
        scope <code>agent</code>, scope ID {started.agentId ? <CopyId value={started.agentId} /> : 'the id of Support Copilot'}, any reason, then Engage kill.
        The run ends at the first refused call. Afterwards restore the agent there: Acknowledge kill, then Re-enable this scope. Until then every call of this agent is refused.</p> : null}
  </Alert>;
}

export function DemoAgentPanel() {
  const role = useAccess()?.role;
  const [view, setView] = useState<DemoAgentResult | null>(null);
  const [started, setStarted] = useState<Started | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [sending, setSending] = useState<DemoScenario | null>(null);
  const [polls, setPolls] = useState(0);

  const refresh = useCallback(async () => { setView(await readDemoAgent()); }, []);
  useEffect(() => { void refresh(); }, [refresh]);

  const status = view?.answer?.status ?? null;
  const occupied = status === 'busy' || status === 'waiting';
  useEffect(() => {
    if (!occupied || polls >= MAX_POLLS) return;
    const tick = () => { if (document.visibilityState === 'visible') { setPolls((n) => n + 1); void refresh(); } };
    const timer = setInterval(tick, POLL_MS);
    return () => clearInterval(timer);
  }, [occupied, refresh, polls >= MAX_POLLS]);

  async function start(scenario: DemoScenario) {
    if (sending) return;
    setSending(scenario);
    setProblem(null);
    const result = await startDemoScenario(scenario);
    setSending(null);
    const answer = result.answer;
    if (result.http === 202 && answer?.status === 'started' && answer.run_id) {
      setStarted({ scenario, runId: answer.run_id, agentId: answer.agent_id });
    } else if (result.http === 401) setProblem(SESSION_ENDED);
    else if (result.http === 403 && answer?.status === 'forbidden') setProblem(forbiddenCopy(role));
    else setProblem(answer?.error ?? 'The start got no answer. Check the state of the agent and try again.');
    setPolls(0);
    await refresh();
  }

  return <DemoAgentView view={view} started={started} problem={problem} sending={sending} role={role} pollsStopped={polls >= MAX_POLLS}
    onStart={(scenario) => void start(scenario)} onRefresh={() => { setPolls(0); void refresh(); }} />;
}

/** What the panel shows for one state; no fetch and no timer (the container above owns those). */
export function DemoAgentView({ view, started, problem, sending, role, pollsStopped, onStart, onRefresh }: {
  view: DemoAgentResult | null; started: Started | null; problem: string | null; sending: DemoScenario | null; role?: string;
  pollsStopped: boolean; onStart: (scenario: DemoScenario) => void; onRefresh: () => void;
}) {
  const status = view?.answer?.status ?? null;
  const occupied = status === 'busy' || status === 'waiting';
  const answer = view?.answer ?? null;
  // Refusals of the read: the panel then offers nothing to click.
  const refusal = view === null ? null
    : view.http === 401 ? SESSION_ENDED
      : view.http === 403 ? (answer?.status === 'forbidden' ? forbiddenCopy(role) : answer?.error ?? forbiddenCopy(role))
        : view.http === 404 ? 'This control is off in this deployment.' : null;
  const unreachable = view !== null && refusal === null && status !== 'ready' && !occupied;

  return <Panel title="Run the demo agent" data-testid="demo-agent-panel" data-state={status ?? (view === null ? 'loading' : 'unknown')}
    description="Start one scripted run of the local demo's LangGraph agent, Support Copilot. Each is a real run: its tool calls go through the Tool Gateway, and everything it does is on its timeline.">
    <div className="stack-tight">
      {view === null ? <p className="muted" role="status">Checking the demo agent…</p> : null}
      {refusal ? <Alert tone="neutral" data-testid="demo-agent-refused">{refusal}</Alert> : null}
      {unreachable ? <Alert tone="warning" data-testid="demo-agent-unreachable"
        actions={<button type="button" className="btn btn-secondary btn-sm" onClick={onRefresh}>Check again</button>}>
        {answer?.error ?? 'The state of the demo agent could not be read.'}</Alert> : null}
      {started ? <StartedNote started={started} /> : null}
      {status === 'busy' ? <Alert tone="info" data-testid="demo-agent-busy">
        The agent is busy with {answer?.scenario ? `the "${SCENARIOS[answer.scenario].label}" scenario` : 'a run'}
        {answer?.run_id ? <>: run <RunLink id={answer.run_id} /></> : ' that was started from the command line'}. It makes one run at a time; the buttons come back when the run is over.
      </Alert> : null}
      {status === 'waiting' ? <Alert tone="warning" data-testid="demo-agent-waiting">
        {answer?.run_id ? <>Run <RunLink id={answer.run_id} /> waits</> : 'A run waits'} for an approval{answer?.approval_id ? <> (<code title={answer.approval_id}>{shortId(answer.approval_id)}</code>)</> : null}.
        {' '}Approve or deny it in the <Link href="/approvals/inbox">Approval inbox</Link>. Until then the agent starts no other run.
      </Alert> : null}
      {occupied && pollsStopped ? <p className="muted">Automatic checks have stopped. <button type="button" className="btn btn-secondary btn-sm" onClick={onRefresh}>Check again</button></p> : null}
      {problem ? <Alert tone="warning" data-testid="demo-agent-problem">{problem}</Alert> : null}
      {status === 'ready' || occupied ? DEMO_SCENARIOS.map((scenario) => <div key={scenario} className="button-row" data-testid={`demo-agent-${scenario}`}>
        <Button variant="secondary" data-action={`demo-agent-${scenario}`} disabled={occupied || sending !== null} onClick={() => onStart(scenario)}>
          {sending === scenario ? 'Starting…' : SCENARIOS[scenario].label}
        </Button>
        <span className="muted">{SCENARIOS[scenario].what}</span>
      </div>) : null}
    </div>
  </Panel>;
}
