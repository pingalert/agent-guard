import {
  agentHref, canKill, canResponsor, CONTROL_TEXT, DIGEST_TEXT, DISCOVERED_TEXT, isAgentId, isDiscovered, killHref,
  loadAgentKills, loadAgentRuns, loadTrust, MODE_TEXT, MORE_KILLS_TEXT, NO_TRUST_TEXT, runHref, sponsorOptions,
  SUSPENDED_TEXT, TRACES_TEXT, trustText,
} from '../../../../../areas/operate/agents';
import { AGENT_STATE, badgeOf, KILL_STATUS, RUN_STATE, SCOPE_TEXT } from '../../../../../areas/operate/labels';
import { Responsor } from '../../../../../areas/operate/Responsor';
import { nameFor, principalNames } from '../../../../../areas/setup/bindings';
import { textOf } from '../../../../../areas/setup/roles';
import {
  type Column, CopyableId, DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp,
} from '../../../../../design';
import { agent as agentCall, agentVersions, type AgentVersionView, type RunView } from '../../../../../lib/api/calls';
import type { ApiOutcome } from '../../../../../lib/api/errors';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';

const page = { filters: {}, invalid: false };
const runColumns: Column<RunView>[] = [
  { key: 'started', header: 'Started', cell: row => <a href={runHref(row.id)}><Timestamp value={row.started_at} /></a> },
  { key: 'version', header: 'Version', cell: row => row.agent_version_ordinal },
  { key: 'purpose', header: 'Purpose', cell: row => row.purpose },
  { key: 'environment', header: 'Environment', cell: row => row.environment },
  { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(RUN_STATE, row.state)} /> },
];

function Runs({ outcome, caption, empty, href }: { outcome: ApiOutcome<RunView[]>; caption: string; empty: string; href: string }) {
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability="agent.manage" retryHref={href} />;
  return <DataTable caption={caption} basePath={href} page={page} columns={runColumns} rows={outcome.data}
    rowKey={row => row.id} empty={<EmptyState title={empty} />} />;
}

function digests(row: AgentVersionView) {
  return Object.keys(DIGEST_TEXT).map(key => {
    const value = row[key as keyof AgentVersionView];
    if (typeof value !== 'string' || !value) return null;
    const label = textOf(DIGEST_TEXT, key, key);
    return <div key={key}>{label} <CopyableId value={value} label={`${label} digest`} /></div>;
  });
}

export default async function AgentPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'agents');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  if (!isAgentId(id)) return <ErrorState variant="not_found" />;
  const [outcome, versions] = await Promise.all([request(agentCall, { id }), request(agentVersions, { id })]);
  const href = agentHref(id);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability="agent.manage" retryHref={href} />;
  const agent = outcome.data;
  const rows = versions.kind === 'ok' && Array.isArray(versions.data?.items)
    ? [...versions.data.items].sort((a, b) => b.ordinal - a.ordinal) : null;
  const killReader = can(session, 'kill.manage');
  const killable = canKill(session, agent);
  const [trust, tainted, recent, active, names] = await Promise.all([
    loadTrust(id, packs), loadAgentRuns(id, 'taint_lost'), loadAgentRuns(id),
    killReader ? loadAgentKills(id, rows?.map(row => row.id) ?? [], session.tenantId) : null,
    can(session, 'directory.read') ? principalNames() : new Map(),
  ]);
  const principal = (value: string) => nameFor(names, value, 'user') ?? <CopyableId label="principal ID" value={value} />;
  const columns: Column<AgentVersionView>[] = [
    { key: 'ordinal', header: 'Version', cell: row => row.ordinal },
    { key: 'created', header: 'Created', cell: row => <Timestamp value={row.created_at} /> },
    { key: 'digests', header: 'Digests', wrap: true, cell: digests },
  ];
  if (killable) columns.push({ key: 'kill', header: 'Actions', cell: row => <a href={killHref('agent_version', row.id)}>Kill this version</a> });

  return (
    <>
      <h1>Agent</h1>
      <RefreshOnFocus />
      <DetailPanel title={agent.name} subtitle={<CopyableId label="agent ID" value={agent.id} />}
        actions={(
          <>
            {killable ? <a className="ag-button ag-button-danger" href={killHref('agent', agent.id)}>Kill this agent</a> : null}
            {!isDiscovered(agent) ? <div key={agent.version}>
              {canResponsor(session, agent) ? <Responsor agent={agent} people={sponsorOptions(names, agent.sponsor_principal_id)} /> : null}
            </div> : null}
          </>
        )}
        fields={[
          { label: 'State', value: <StatusBadge {...badgeOf(AGENT_STATE, agent.state)} /> },
          ...(agent.sponsor_grace_until ? [{ label: 'Sponsor grace ends', value: <Timestamp value={agent.sponsor_grace_until} /> }] : []),
          { label: 'Origin', value: textOf(MODE_TEXT, agent.origin, agent.origin) },
          { label: 'Attachment', value: textOf(MODE_TEXT, agent.attachment_mode, agent.attachment_mode) },
          { label: 'Control mode', value: textOf(CONTROL_TEXT, agent.control_mode, agent.control_mode) },
          { label: 'Observation traces', value: textOf(TRACES_TEXT, agent.observation_traces, agent.observation_traces) },
          { label: 'Sponsor', value: principal(agent.sponsor_principal_id) },
          { label: 'Qualify eligible', value: agent.qualify_eligible ? 'Yes' : 'No' },
          { label: 'Created', value: <Timestamp value={agent.created_at} /> },
          { label: 'Updated', value: <Timestamp value={agent.updated_at} /> },
        ]}>
        {agent.sponsor_grace_until ? <p>{SUSPENDED_TEXT}</p> : null}
        {isDiscovered(agent) ? <p className="ag-home-muted">{DISCOVERED_TEXT}</p> : null}
      </DetailPanel>
      {rows ? <DataTable caption="Versions" basePath={href} page={page} columns={columns} rows={rows}
        rowKey={row => row.id} empty={<EmptyState title="No versions" />} />
        : <OutcomeState outcome={versions.kind === 'ok' ? { kind: 'retry' } : versions} capability="agent.manage" retryHref={href} />}
      {trust.kind !== 'off' ? (
        <DetailPanel title="Trust score" fields={trust.kind === 'score' ? [
          { label: 'Score', value: trustText(trust.score) },
          { label: 'Revision', value: trust.revision },
          { label: 'Approved', value: <Timestamp value={trust.updatedAt} /> },
          { label: 'Approved by', value: principal(trust.approvedBy) },
        ] : []}>
          {trust.kind === 'none' ? <p>{NO_TRUST_TEXT}</p> : null}
          {trust.kind === 'failed' ? <OutcomeState outcome={trust.outcome} capability="agent.manage" retryHref={href} /> : null}
        </DetailPanel>
      ) : null}
      <Runs caption="Tainted runs" empty="No taint-lost runs" outcome={tainted} href={href} />
      <Runs caption="Recent runs" empty="No recent runs" outcome={recent} href={href} />
      <p><a href={`/operate/runs?${new URLSearchParams({ agent_id: agent.id })}`}>All runs of this agent</a></p>
      {active?.kind === 'ok' ? (
        <>
          <DataTable caption="Active kills" basePath={href} page={page} rows={active.data.items} rowKey={row => row.id}
            empty={<EmptyState title="No active kills on this agent" />} columns={[
              { key: 'status', header: 'Status', cell: row => <StatusBadge {...badgeOf(KILL_STATUS, row.status)} /> },
              { key: 'scope', header: 'Applies to', cell: row => <a href={`/operate/kills/${encodeURIComponent(row.id)}`}>{textOf(SCOPE_TEXT, row.scope, row.scope)}</a> },
            ]} />
          {active.data.more ? <p>{MORE_KILLS_TEXT} <a href="/operate/kills">Open the kill switch</a></p> : null}
        </>
      ) : active ? <OutcomeState outcome={active} capability="kill.manage" retryHref={href} /> : null}
    </>
  );
}
