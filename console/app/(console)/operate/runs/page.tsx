import { DataTable, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../design';
import { RUN_STATE, badgeOf } from '../../../../areas/operate/labels';
import { RUNS_BASE, RUN_FILTERS, RUN_READ_CAPABILITY, parseRunPage, runHref, runListPage, runListQuery } from '../../../../areas/operate/runs';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { type RunView, agentRuns } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function RunsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'runs');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = runListPage(searchParamsOf(await searchParams));
  let rows: RunView[] = [];
  let nextCursor: string | null = null;
  if (!page.invalid) {
    const outcome = await request(agentRuns, {}, { query: runListQuery(page) });
    if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={RUN_READ_CAPABILITY} retryHref={RUNS_BASE} />;
    const parsed = parseRunPage(outcome.data);
    if (parsed === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: RUNS_BASE }} />;
    rows = parsed.rows;
    nextCursor = parsed.nextCursor;
  }
  const agentLinks = gateFor(session, packs, 'agents').kind === 'ok';
  // The form keeps one agent's filter while it is in the address; All clears it.
  const agentId = page.filters.agent_id;
  const agentFilter = agentId ? [{ key: 'agent_id', label: 'Agent', options: [{ value: agentId, label: rows[0]?.agent_name ?? 'This agent' }] }] : [];
  return <>
    <h1>Runs</h1>
    <p>Every agent&apos;s runs, newest first.</p>
    {page.filters.agent_id ? <p>Showing one agent&apos;s runs. <a href={RUNS_BASE}>Show every agent&apos;s runs</a></p> : null}
    <RefreshOnFocus />
    <DataTable caption="Runs" basePath={RUNS_BASE} page={page} rows={rows} nextCursor={nextCursor} rowKey={row => row.id}
      filters={[{ key: 'state', label: 'State', options: RUN_FILTERS.state.map(value => ({ value, label: RUN_STATE[value].label })) }, ...agentFilter]}
      columns={[
        { key: 'run', header: 'Run', cell: row => <a href={runHref(row.id)}>{row.purpose}</a> },
        { key: 'agent', header: 'Agent', cell: row => (agentLinks ? <a href={`/operate/agents/${encodeURIComponent(row.agent_id)}`}>{row.agent_name}</a> : row.agent_name) },
        { key: 'version', header: 'Version', numeric: true, cell: row => String(row.agent_version_ordinal) },
        { key: 'environment', header: 'Environment', cell: row => row.environment },
        { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(RUN_STATE, row.state)} /> },
        { key: 'started', header: 'Started', cell: row => <Timestamp value={row.started_at} /> },
        { key: 'ended', header: 'Ended', cell: row => (row.ended_at ? <Timestamp value={row.ended_at} /> : 'Not yet') },
      ]} />
  </>;
}
