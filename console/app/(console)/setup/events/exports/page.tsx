import { badgeOf } from '../../../../../areas/operate/labels';
import { EventTabs } from '../../../../../areas/setup/EventFields';
import { AUDIT_CAPABILITY, EXPORTS_PATH, MANAGE_CAPABILITY, SIEM_FEATURE, countText, readAll } from '../../../../../areas/setup/events';
import { EXPORTS_TEXT, NEWEST_TEXT, OFF_TEXT, OFF_TITLE, TRUNCATED_TEXT, readExport } from '../../../../../areas/setup/exports';
import { searchParamsOf, textOf } from '../../../../../areas/setup/roles';
import { secretNameOf } from '../../../../../areas/setup/secret-name';
import { EXPORT_FAILURE_TEXT, EXPORT_STATE } from '../../../../../areas/setup/setup-labels';
import { StartExport } from '../../../../../areas/setup/StartExport';
import { DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../design';
import { type AuditExportView, auditExports } from '../../../../../lib/api/calls';
import { LICENCE_REQUIRED } from '../../../../../lib/api/errors';
import { pageQuery } from '../../../../../lib/api/paging';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { LicenceRequired } from '../../../../../lib/shell/LicenceRequired';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks, readEdition } from '../../../../../lib/shell/reads';

function resultText(row: AuditExportView): string {
  if (row.failure_reason !== undefined) return textOf(EXPORT_FAILURE_TEXT, row.failure_reason, row.failure_reason);
  if (row.truncated) return TRUNCATED_TEXT;
  return row.state === 'succeeded' ? 'Every event recorded in the window when the export was requested was sent.' : 'None yet';
}

export default async function ExportsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'events');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const canManage = can(session, MANAGE_CAPABILITY);
  const { features } = await readEdition();
  if (!features.includes(SIEM_FEATURE)) return <><h1>SIEM exports</h1><LicenceRequired feature={SIEM_FEATURE} canManage={canManage} /></>;
  const page = pageQuery(searchParamsOf(await searchParams), {});
  // The API returns the newest 50 and no more, so a cursor in the address is not valid.
  if (page.invalid || page.cursor !== undefined) return <ErrorState variant="bad_address" action={{ label: 'Show the exports', href: EXPORTS_PATH }} />;
  const outcome = await request(auditExports, {});
  const heading = <><h1>SIEM exports</h1><RefreshOnFocus /><EventTabs current="exports" /></>;
  // An installation without exports answers Not found on the list itself, which can mean nothing else.
  if (outcome.kind === 'not_found') return <>{heading}<EmptyState title={OFF_TITLE}><p>{OFF_TEXT}</p></EmptyState></>;
  const failure = outcome.kind === 'ok' ? null : <OutcomeState outcome={outcome} capability={MANAGE_CAPABILITY} retryHref={EXPORTS_PATH} canManageLicence={canManage} />;
  // A licence the API does not accept leaves nothing to start.
  if (outcome.kind === 'forbidden' && outcome.reason === LICENCE_REQUIRED) return failure;
  const rows = outcome.kind === 'ok' ? readAll(outcome.data?.items, readExport) : null;
  const now = Date.now();
  // The form stays in this place when the list cannot be read, so that a refresh keeps what it holds, its notice and its retry key.
  return <>
    {heading}
    {rows === null ? failure ?? <ErrorState variant="retry" action={{ label: 'Try again', href: EXPORTS_PATH }} /> : <>
      <p>{EXPORTS_TEXT}</p>
      <DataTable caption="Exports, newest first" basePath={EXPORTS_PATH} page={page} rows={rows} rowKey={row => row.id} empty={<EmptyState title="No exports yet" />}
        columns={[
          { key: 'created', header: 'Requested', cell: row => <Timestamp value={row.created_at} /> },
          { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(EXPORT_STATE, row.state)} /> },
          { key: 'result', header: 'Result', wrap: true, cell: resultText },
          { key: 'events', header: 'Events sent', numeric: true, cell: row => countText(row.events_exported) },
          { key: 'window', header: 'Window (UTC)', wrap: true, cell: row => `${row.from} to ${row.to}` },
          { key: 'address', header: 'Address', wrap: true, cell: row => row.endpoint },
          { key: 'index', header: 'Index', wrap: true, cell: row => row.index },
          { key: 'secrets', header: 'Secret names', wrap: true, cell: row => `${secretNameOf(row.hec_token_ref)} (HEC token), ${secretNameOf(row.signing_secret_ref)} (signing)` },
        ]} />
      <p className="ag-home-muted">{NEWEST_TEXT}</p>
    </>}
    {canManage && can(session, AUDIT_CAPABILITY) ? <DetailPanel title="Start an export" fields={[]}>
      <StartExport tenantId={session.tenantId} initial={{ from: new Date(now - 86_400_000).toISOString(), to: new Date(now).toISOString() }} />
    </DetailPanel> : null}
  </>;
}
