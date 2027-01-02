import { nameFor, principalNames } from '../../../../../areas/setup/bindings';
import { ConnectorSettings, DeleteConnector, SyncConnector } from '../../../../../areas/setup/ConnectorActions';
import {
  CONNECTORS_PATH, DELETED_CONNECTOR_TEXT, FIXED_TEXT, MANAGE_CAPABILITY, READ_CAPABILITY, connectorHref, connectorState, isId, readConnector,
} from '../../../../../areas/setup/connectors';
import { textOf } from '../../../../../areas/setup/roles';
import { secretNameOf } from '../../../../../areas/setup/secret-name';
import { CONNECTOR_KIND_TEXT } from '../../../../../areas/setup/setup-labels';
import { CopyableId, DetailPanel, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../design';
import { connectorConfig } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function ConnectorPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'connectors');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  if (!isId(id)) return <ErrorState variant="not_found" />;
  const href = connectorHref(id);
  const [outcome, names] = await Promise.all([request(connectorConfig, { id }), principalNames()]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={href} />;
  const row = readConnector(outcome.data);
  if (row === null) return <ErrorState variant="retry" action={{ label: 'Try again', href }} />;
  const deleted = row.deleted_at !== undefined;
  const facts = { id: row.id, kind: row.kind, name: row.name, enabled: row.enabled, deleted, updatedAt: row.updated_at };
  const who = (person: string) => nameFor(names, person, 'user') ?? <CopyableId value={person} label="person ID" />;
  const canManage = can(session, MANAGE_CAPABILITY);
  return <>
    <h1>{row.name}</h1>
    <p><a href={CONNECTORS_PATH}>All connectors</a></p>
    <RefreshOnFocus />
    <DetailPanel title="Details" fields={[
      { label: 'Kind', value: textOf(CONNECTOR_KIND_TEXT, row.kind, row.kind) },
      { label: 'State', value: <StatusBadge {...connectorState(row)} /> },
      { label: 'Address', value: row.config.endpoint },
      ...(row.config.region ? [{ label: 'Region', value: row.config.region }] : []),
      ...(row.config.project ? [{ label: 'Project', value: row.config.project }] : []),
      ...(row.config.location ? [{ label: 'Location', value: row.config.location }] : []),
      { label: 'Credential name', value: secretNameOf(row.auth_ref) },
      { label: 'Added', value: <Timestamp value={row.created_at} /> },
      { label: 'Added by', value: who(row.created_by) },
      { label: 'Last changed', value: <Timestamp value={row.updated_at} /> },
      { label: 'Changed by', value: who(row.updated_by) },
      ...(row.deleted_at === undefined ? [] : [{ label: 'Deleted', value: <Timestamp value={row.deleted_at} /> }]),
      { label: 'ID', value: <CopyableId value={row.id} label="connector ID" /> },
    ]}>
      <p>{deleted ? DELETED_CONNECTOR_TEXT : FIXED_TEXT}</p>
    </DetailPanel>
    <SyncConnector connector={facts} />
    {canManage ? <ConnectorSettings connector={facts} /> : null}
    {canManage ? <DeleteConnector connector={facts} /> : null}
  </>;
}
