import {
  APPROVALS_OFF_TEXT, FULL_TEXT, GATEWAY_TEXT, IDS_TEXT, INTRO_TEXT, ISSUERS_PATH, MANAGE_CAPABILITY, MAX_ISSUERS, NEW_ISSUER_PATH, TWO_PEOPLE_TEXT, WAITING_PATH, agentName,
  agentOptions, issuerHref, readAll, readIssuer, requestHref,
} from '../../../../areas/setup/issuers';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { CopyableId, DataTable, EmptyState, ErrorState, PermissionDenied, Timestamp } from '../../../../design';
import { agents, trustedIssuers } from '../../../../lib/api/calls';
import { pageQuery } from '../../../../lib/api/paging';
import { request } from '../../../../lib/api/request';
import { changeRequestsOn, gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function TrustedIssuersPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'issuers');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = pageQuery(searchParamsOf(await searchParams), {});
  // The API returns every issuer at once, so a cursor in the address is not valid.
  if (page.invalid || page.cursor !== undefined) return <ErrorState variant="bad_address" action={{ label: 'Show all trusted issuers', href: ISSUERS_PATH }} />;
  const [outcome, listed] = await Promise.all([request(trustedIssuers, {}), request(agents, {})]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={MANAGE_CAPABILITY} retryHref={ISSUERS_PATH} />;
  const rows = readAll(outcome.data?.items, readIssuer);
  if (rows === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: ISSUERS_PATH }} />;
  const known = listed.kind === 'ok' ? agentOptions(listed.data?.items) : null;
  const approvalsOn = changeRequestsOn(packs);
  return <>
    <h1>Trusted issuers</h1>
    <RefreshOnFocus />
    <p>{INTRO_TEXT}</p>
    <p>{GATEWAY_TEXT}</p>
    {approvalsOn ? <p>{TWO_PEOPLE_TEXT} <a href={WAITING_PATH}>Requests that are waiting</a></p> : <p>{APPROVALS_OFF_TEXT}</p>}
    {!approvalsOn ? null : rows.length >= MAX_ISSUERS ? <p>{FULL_TEXT}</p> : <p><a className="ag-button" href={NEW_ISSUER_PATH}>New trusted issuer</a></p>}
    {known === null && rows.length > 0 ? <p className="ag-home-muted">{IDS_TEXT}</p> : null}
    <DataTable caption="Trusted issuers" basePath={ISSUERS_PATH} page={page} rows={rows} rowKey={row => row.id}
      empty={<EmptyState title="No trusted issuers yet"><p>Agents need a platform certificate to call tools until one is approved.</p></EmptyState>}
      columns={[
        { key: 'name', header: 'Name', cell: row => { const href = issuerHref(row.name); return href === null ? row.name : <a href={href}>{row.name}</a>; } },
        { key: 'issuer', header: 'Issuer', wrap: true, cell: row => <span className="ag-issuer-text">{row.issuer}</span> },
        { key: 'agents', header: 'Agents', wrap: true, cell: row => <span className="ag-issuer-text">{[...new Set(Object.values(row.subjects))].map(id => agentName(known, id)).join(', ')}</span> },
        { key: 'changed', header: 'Last changed', cell: row => <Timestamp value={row.updated_at} /> },
        { key: 'request', header: 'Changed by request', wrap: true, cell: row => (approvalsOn ? <a href={requestHref(row.change_request_id)}>View the change request</a>
          : <CopyableId value={row.change_request_id} label="change request ID" />) },
      ]} />
  </>;
}
