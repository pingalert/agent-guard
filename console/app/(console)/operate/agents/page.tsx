import {
  agentHref, agentListPage, agentPage, CONNECTOR_TEXT, CONTROL_TEXT, DISCOVERED_TEXT, isDiscovered, MODE_TEXT, orNone,
} from '../../../../areas/operate/agents';
import { AGENT_STATE, badgeOf } from '../../../../areas/operate/labels';
import { nameFor, principalNames } from '../../../../areas/setup/bindings';
import { textOf } from '../../../../areas/setup/roles';
import { type Column, CopyableId, DataTable, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../design';
import { agents, type AgentView } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../lib/shell/reads';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';

export default async function AgentsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'agents');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = agentListPage(await searchParams);
  if (page.invalid) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: '/operate/agents' }} />;
  const outcome = await request(agents, {});
  if (outcome.kind !== 'ok' || !Array.isArray(outcome.data?.items)) {
    return <OutcomeState outcome={outcome.kind === 'ok' ? { kind: 'retry' } : outcome} capability="agent.manage" retryHref="/operate/agents" />;
  }
  const discovered = page.filters.view === 'discovered';
  const { rows, nextCursor } = agentPage(outcome.data.items.filter(item => isDiscovered(item) === discovered), page);
  const names = !discovered && can(session, 'directory.read') ? await principalNames() : new Map();
  const columns: Column<AgentView>[] = [
    { key: 'name', header: 'Name', cell: row => <a href={agentHref(row.id)}>{row.name}</a> },
  ];
  if (discovered) {
    columns.push(
      { key: 'connector', header: 'Connector', cell: row => orNone(textOf(CONNECTOR_TEXT, row.connector_kind, row.connector_kind ?? '')) },
      { key: 'region', header: 'Region', cell: row => orNone(row.region) },
      { key: 'account', header: 'Account', cell: row => orNone(row.account) },
    );
  } else {
    columns.push(
      { key: 'origin', header: 'Origin', cell: row => textOf(MODE_TEXT, row.origin, row.origin) },
      { key: 'attachment', header: 'Attachment', cell: row => textOf(MODE_TEXT, row.attachment_mode, row.attachment_mode) },
      { key: 'control', header: 'Control mode', cell: row => textOf(CONTROL_TEXT, row.control_mode, row.control_mode) },
      { key: 'sponsor', header: 'Sponsor', cell: row => nameFor(names, row.sponsor_principal_id, 'user')
        ?? <CopyableId label="principal ID" value={row.sponsor_principal_id} /> },
    );
  }
  columns.push(
    { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(AGENT_STATE, row.state)} /> },
    { key: 'created', header: discovered ? 'First seen' : 'Created', cell: row => <Timestamp value={row.created_at} /> },
  );
  return (
    <>
      <h1>Agents</h1>
      <RefreshOnFocus />
      <nav aria-label="Agents">
        <ul className="ag-tabs">
          <li><a className="ag-rail-link" href="/operate/agents" aria-current={!discovered ? 'page' : undefined}>Registered</a></li>
          <li><a className="ag-rail-link" href="/operate/agents?view=discovered" aria-current={discovered ? 'page' : undefined}>Discovered</a></li>
        </ul>
      </nav>
      {discovered ? <p className="ag-home-muted">{DISCOVERED_TEXT}</p> : null}
      <DataTable caption={discovered ? 'Discovered agents' : 'Registered agents'} basePath="/operate/agents" columns={columns}
        rows={rows} rowKey={row => row.id} page={page} nextCursor={nextCursor}
        empty={<EmptyState title={discovered ? 'No discovered agents' : 'No registered agents'} />} />
    </>
  );
}
