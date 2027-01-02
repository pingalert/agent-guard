import { DataTable, EmptyState, ErrorState, StatusBadge, Timestamp } from '../../../../design';
import {
  OFF_TITLE, OFF_TEXT,
  CHANGE_REQUEST_FILTERS, type ChangeRequestRow, DECIDE_CAPABILITY, KIND_TEXT, STATE_TEXT, approvalsText, changeRequestHref, changeRequestPage,
  changeRequestRows, kindText,
} from '../../../../areas/govern/change-requests';
import { CHANGE_STATE } from '../../../../areas/govern/labels';
import { type Names, Person, Subject, readNames } from '../../../../areas/govern/names';
import { badgeOf } from '../../../../areas/operate/labels';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { changeRequests } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { changeRequestsOn } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../lib/shell/reads';

const BASE = '/govern/change-requests';

export default async function ChangeRequestsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const page = changeRequestPage(searchParamsOf(await searchParams));
  let rows: ChangeRequestRow[] = [];
  let names: Names = {};
  if (!page.invalid) {
    const outcome = await request(changeRequests, {}, Object.keys(page.filters).length > 0 ? { query: page.filters } : undefined);
    if (outcome.kind === 'not_found' && !changeRequestsOn(await enabledPacks())) return <EmptyState title={OFF_TITLE}><p>{OFF_TEXT}</p></EmptyState>;
    if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={DECIDE_CAPABILITY} retryHref={BASE} />;
    const parsed = changeRequestRows(outcome.data.items);
    if (parsed === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: BASE }} />;
    rows = parsed;
    names = readNames(outcome.data.names);
  }
  return <>
    <h1>Change requests</h1>
    <p>Each change here needs a second person to approve it. Oldest first.</p>
    <DataTable caption="Change requests" basePath={BASE} page={page} rows={rows} rowKey={row => row.id}
      filters={[
        { key: 'state', label: 'State', options: CHANGE_REQUEST_FILTERS.state.map(value => ({ value, label: STATE_TEXT[value] })) },
        { key: 'kind', label: 'Kind', options: CHANGE_REQUEST_FILTERS.kind.map(value => ({ value, label: KIND_TEXT[value] })) },
      ]}
      columns={[
        { key: 'kind', header: 'Change', cell: row => <a href={changeRequestHref(row.id)}>{kindText(row.kind)}</a> },
        { key: 'subject', header: 'Subject', wrap: true, cell: row => <Subject kind={row.kind} subject={row.subject} payload={row.payload} names={names} /> },
        { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(CHANGE_STATE, row.state)} /> },
        { key: 'approvals', header: 'Approvals', cell: row => (row.state === 'pending' ? approvalsText(row.approverPrincipalIds.length, row.approvalsRequired) : null) },
        { key: 'maker', header: 'Requested by', cell: row => <Person id={row.makerPrincipalId} names={names} me={session.principalId} /> },
        { key: 'created', header: 'Requested', cell: row => <Timestamp value={row.createdAt} /> },
        { key: 'expires', header: 'Expires', cell: row => <Timestamp value={row.expiresAt} /> },
      ]} />
  </>;
}
