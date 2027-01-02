import { EventTabs } from '../../../../areas/setup/EventFields';
import {
  AUDIT_TYPE, CAP_TEXT, EVENTS_PATH, LIST_TEXT, MANAGE_CAPABILITY, MAX_SUBSCRIPTIONS, NEW_EVENTS_PATH, SIEM_FEATURE, readAll, readSubscription, subscriptionHref,
} from '../../../../areas/setup/events';
import { searchParamsOf, textOf } from '../../../../areas/setup/roles';
import { FORMAT_TEXT } from '../../../../areas/setup/setup-labels';
import { DataTable, EmptyState, ErrorState, PermissionDenied, Timestamp } from '../../../../design';
import { eventSubscriptions } from '../../../../lib/api/calls';
import { pageQuery } from '../../../../lib/api/paging';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks, readEdition } from '../../../../lib/shell/reads';

export default async function EventSubscriptionsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'events');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = pageQuery(searchParamsOf(await searchParams), {});
  // The API returns every subscription at once, so a cursor in the address is not valid.
  if (page.invalid || page.cursor !== undefined) return <ErrorState variant="bad_address" action={{ label: 'Show all subscriptions', href: EVENTS_PATH }} />;
  const [outcome, { features }] = await Promise.all([request(eventSubscriptions, {}), readEdition()]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={MANAGE_CAPABILITY} retryHref={EVENTS_PATH} />;
  const rows = readAll(outcome.data?.items, readSubscription);
  if (rows === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: EVENTS_PATH }} />;
  const full = rows.length >= MAX_SUBSCRIPTIONS;
  return <>
    <h1>Event subscriptions</h1>
    <RefreshOnFocus />
    {features.includes(SIEM_FEATURE) ? <EventTabs current="subscriptions" /> : null}
    <p>{LIST_TEXT}</p>
    {!can(session, MANAGE_CAPABILITY) ? null : full ? <p>{CAP_TEXT}</p> : <p><a className="ag-button" href={NEW_EVENTS_PATH}>New subscription</a></p>}
    <DataTable caption="Event subscriptions" basePath={EVENTS_PATH} page={page} rows={rows} rowKey={row => row.id}
      empty={<EmptyState title="No event subscriptions yet"><p>A subscription sends events to your own systems as they happen.</p></EmptyState>}
      columns={[
        { key: 'address', header: 'Address', wrap: true, cell: row => <a href={subscriptionHref(row.id)}>{row.endpoint}</a> },
        { key: 'format', header: 'Format', wrap: true, cell: row => textOf(FORMAT_TEXT, row.format, row.format) },
        { key: 'types', header: 'Event types', wrap: true, cell: row => (row.event_types.includes(AUDIT_TYPE) ? 'Every audit event' : row.event_types.join(', ')) },
        { key: 'created', header: 'Created', cell: row => <Timestamp value={row.created_at} /> },
      ]} />
  </>;
}
