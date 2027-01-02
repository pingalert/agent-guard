import { DataTable, ErrorState, PermissionDenied, StatusBadge } from '../../../../../design';
import { PEER_CALL_STATE, RUN_STATE, badgeOf } from '../../../../../areas/operate/labels';
import { RunLive } from '../../../../../areas/operate/RunLive';
import {
  PART_OF_TREE_TEXT, RUN_READ_CAPABILITY, TREE_TRUNCATED_TEXT, isRunId, parseTimeline, parseTree, runHref, timelineQuery,
} from '../../../../../areas/operate/runs';
import { searchParamsOf } from '../../../../../areas/setup/roles';
import { type RunTreeView, type RunView, agentRun, agentRunTimeline, agentRunTree } from '../../../../../lib/api/calls';
import type { ApiOutcome } from '../../../../../lib/api/errors';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { type ConsoleSession, can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

type TreeRead = { kind: 'ok'; tree: RunTreeView } | { kind: 'part' } | { kind: 'failed'; outcome: Exclude<ApiOutcome<unknown>, { kind: 'ok' }> };

/** The tree is read from the root: its own read names the root to a person who can manage agents; others ask from this run. */
async function loadTree(session: ConsoleSession, run: RunView): Promise<TreeRead> {
  let root = run.id;
  if (can(session, 'agent.manage')) {
    const own = await request(agentRun, { id: run.agent_id, run: run.id });
    if (own.kind === 'ok' && typeof own.data?.root_run_id === 'string' && own.data.root_run_id !== '') root = own.data.root_run_id;
  }
  const outcome = await request(agentRunTree, { root });
  if (outcome.kind === 'conflict') return { kind: 'part' };
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  const tree = parseTree(outcome.data);
  return tree === null ? { kind: 'failed', outcome: { kind: 'retry' } } : { kind: 'ok', tree };
}

function TreeSection({ read, runId }: { read: TreeRead; runId: string }) {
  if (read.kind === 'part') return <><h2>Run tree</h2><p>{PART_OF_TREE_TEXT}</p></>;
  if (read.kind === 'failed') return <><h2>Run tree</h2><OutcomeState outcome={read.outcome} capability={RUN_READ_CAPABILITY} retryHref={runHref(runId)} /></>;
  return <>
    <h2>Run tree</h2>
    {read.tree.truncated ? <p>{TREE_TRUNCATED_TEXT}</p> : null}
    <DataTable caption="Run tree" basePath={runHref(runId)} page={{ filters: {}, invalid: false }} rows={read.tree.nodes} rowKey={node => node.id}
      columns={[
        { key: 'depth', header: 'Depth', numeric: true, cell: node => (node.depth === null ? 'Unknown' : String(node.depth)) },
        { key: 'run', header: 'Run', cell: node => (node.id === runId ? `${node.agent_name} (this run)` : <a href={runHref(node.id)}>{node.agent_name}</a>) },
        { key: 'version', header: 'Version', numeric: true, cell: node => String(node.agent_version_ordinal) },
        { key: 'state', header: 'State', cell: node => <StatusBadge {...badgeOf(RUN_STATE, node.state)} /> },
        { key: 'peer', header: 'Peer call', cell: node => (node.peer_call_state === null ? 'None' : <StatusBadge {...badgeOf(PEER_CALL_STATE, node.peer_call_state)} />) },
        { key: 'taint', header: 'Taint labels', cell: node => (node.taint_labels.length === 0 ? 'None'
          : node.taint_labels.map(label => <StatusBadge key={label} status="tainted" label={label} />)) },
      ]} />
  </>;
}

export default async function RunPage({ params, searchParams }: {
  params: Promise<{ id: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'runs');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  if (!isRunId(id)) return <ErrorState variant="not_found" />;
  const outcome = await request(agentRunTimeline, { run: id });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={RUN_READ_CAPABILITY} retryHref={runHref(id)} />;
  const timeline = parseTimeline(outcome.data);
  if (timeline === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: runHref(id) }} />;
  const tree = await loadTree(session, timeline.run);
  const links = {
    agent: gateFor(session, packs, 'agents').kind === 'ok',
    approval: gateFor(session, packs, 'approvals').kind === 'ok',
    kill: gateFor(session, packs, 'kills').kind === 'ok',
  };
  const recorded = tree.kind === 'ok' ? tree.tree.nodes.find(node => node.id === timeline.run.id)?.taint_labels ?? [] : [];
  return <>
    <h1>Run</h1>
    {timeline.run.state === 'running' ? null : <RefreshOnFocus />}
    <RunLive initial={timeline} query={timelineQuery(searchParamsOf(await searchParams))} capabilities={session.capabilities}
      recordedLabels={recorded} links={links} />
    <TreeSection read={tree} runId={timeline.run.id} />
  </>;
}
